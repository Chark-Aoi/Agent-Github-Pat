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

// gateToken holds a cloud operation until a person approves it, then hands back
// the real token for this one command.
//
// Returning ok == false means "do not run this".
func gateToken(summary string) (token string, ok bool) {
	// Only one gate may hold the clipboard at a time. A pile of queued pushes
	// waits here instead of taking turns overwriting each other's bait. The
	// wait covers one full approval window plus the vault lock timeout.
	release, err := acquireStateMutex("gate", vaultMutexTimeout+50*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: %v\n", "ghgit: %v\n", err))
		return "", false
	}
	defer release()

	if locked, _ := isLocked(); locked {
		return "", false
	}

	// Whatever the person had on the clipboard is put back afterwards; the
	// decoy is only bait, not something they should find later.
	previous := readClipboard()
	decoy, offered := offerDecoy(summary)
	if !offered {
		return "", false
	}
	fmt.Fprint(os.Stderr, L("ghgit: 等待你的快捷键放行令牌（60 秒）…\n", "ghgit: waiting for your shortcut to release the token (60s)...\n"))

	released := pollHotkey(hotkeyHash(), 60*time.Second)

	// Put the clipboard back only if it still holds the bait. If something
	// else replaced it meanwhile, that content belongs to whoever put it there.
	// A previous clipboard that was itself the decoy is cleared instead of
	// being restored as bait.
	if current := readClipboard(); current == decoy {
		if isDecoy(previous) {
			_ = setClipboard("")
		} else {
			_ = setClipboard(previous)
		}
	}

	if !released {
		return "", false
	}

	// The bait may have been pasted into another ghgit invocation while this
	// one waited. That invocation locks the vault; do not release a token now.
	if locked, _ := isLocked(); locked {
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
