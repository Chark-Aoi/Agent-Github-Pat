//go:build windows

package main

import (
	"fmt"
	"os"
	"time"
)

// The gate protects the cloud, not the working tree.
//
// A dialog is trivially clickable by anything that can drive the input queue, so
// approval is a chord instead. The real defence is the decoy: while the command
// is held, the clipboard holds a token that locks the vault the moment it is
// used. An agent that goes hunting for the credential finds bait and burns
// itself, and the real token never leaves this process - it goes straight into
// git's environment, never onto the clipboard and never onto disk.

// gateToken holds a cloud write until a person approves it, then hands back the
// real token for this one command.
//
// Returning ok == false means "do not run this".
func gateToken(summary string) (token string, ok bool) {
	// Whatever the person had on the clipboard is put back afterwards; the
	// decoy is only bait, not something they should find later.
	previous := readClipboard()

	offerDecoy(summary)
	fmt.Fprint(os.Stderr, L("ghgit: 等待你的快捷键放行令牌（60 秒）…\n", "ghgit: waiting for your shortcut to release the token (60s)...\n"))

	released := pollHotkey(hotkeyHash(), 60*time.Second)
	_ = setClipboard(previous)

	if !released {
		return "", false
	}

	// The person who pressed the chord may have pasted the decoy into a prompt
	// in the meantime. That is the trap closing.
	if isDecoy(previous) {
		tripLock(L("云端写入等待期间，剪贴板里的诱饵令牌被粘贴使用", "decoy token pasted while a cloud write was pending"))
		fmt.Fprintln(os.Stderr, L("ghgit: 诱饵令牌被使用了；令牌库现已锁定", "ghgit: the decoy was used; the vault is now locked"))
		return "", false
	}

	tok, err := currentToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
		return "", false
	}
	fmt.Fprintln(os.Stderr, L("ghgit: 已放行，仅限本次命令。", "ghgit: released for this one command."))
	return tok, true
}
