//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

var (
	pOpenClipboard    = user32.NewProc("OpenClipboard")
	pCloseClipboard   = user32.NewProc("CloseClipboard")
	pEmptyClipboard   = user32.NewProc("EmptyClipboard")
	pSetClipboardData = user32.NewProc("SetClipboardData")
	pGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	pGetClipboardData = user32.NewProc("GetClipboardData")
	pGlobalLock       = kernel32.NewProc("GlobalLock")
	pGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	pRtlMoveMemory    = kernel32.NewProc("RtlMoveMemory")
)

const cfUnicodeText = 13

// setClipboard replaces the clipboard contents with s.
func setClipboard(s string) error {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return fmt.Errorf("clipboard text is not encodable: %w", err)
	}
	size := uintptr(len(u) * 2)

	h, _, _ := pGlobalAlloc.Call(0x0042, size) // GMEM_MOVEABLE|GMEM_ZEROINIT
	if h == 0 {
		return fmt.Errorf("GlobalAlloc failed")
	}
	ptr, _, _ := pGlobalLock.Call(h)
	if ptr == 0 {
		return fmt.Errorf("GlobalLock failed")
	}
	// Copy through RtlMoveMemory rather than turning the uintptr into a slice:
	// a pointer rebuilt from an integer is exactly what go vet refuses to trust,
	// and it is right to - the value could have been anything.
	pRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u[0])), size)
	pGlobalUnlock.Call(h)

	if r, _, _ := pOpenClipboard.Call(0); r == 0 {
		return fmt.Errorf("OpenClipboard failed")
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	if r, _, _ := pSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		return fmt.Errorf("SetClipboardData failed")
	}
	return nil
}

// readClipboard returns the current clipboard text, or "" when it is empty or
// holds something other than text.
func readClipboard() string {
	if r, _, _ := pOpenClipboard.Call(0); r == 0 {
		return ""
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return ""
	}
	ptr, _, _ := pGlobalLock.Call(h)
	if ptr == 0 {
		return ""
	}
	defer pGlobalUnlock.Call(h)
	// Copy into a local buffer, then walk to the terminator instead of
	// trusting a length prefix.
	var buf [4096]uint16
	pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(len(buf)*2))
	for i, c := range buf {
		if c == 0 {
			return syscall.UTF16ToString(buf[:i])
		}
	}
	return syscall.UTF16ToString(buf[:])
}

// newDecoyToken looks exactly like a fine-grained PAT, which is the point: an
// agent that only pattern-matches on "ghp_..." takes the bait.
func newDecoyToken() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return "github_pat_DECOY_" + hex.EncodeToString(b)
}

// decoyToken returns the decoy recorded in the vault metadata, minting and
// persisting one the first time it is needed.
func decoyToken() (string, error) {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return "", err
	}
	defer release()
	v, err := readVault()
	if err != nil {
		return "", err
	}
	if v.Meta.DecoyFp != "" {
		// The plaintext decoy is not stored; only its fingerprint is. A stable
		// decoy is rebuilt from the fingerprint so the same bait keeps working
		// across runs without keeping a second secret on disk.
		return "github_pat_DECOY_" + v.Meta.DecoyFp, nil
	}
	d := newDecoyToken()
	v.Meta.DecoyFp = decoyTag(d)
	if err := writeVault(v); err != nil {
		return "", err
	}
	return d, nil
}

// decoyTag is the part of the decoy that survives on disk.
func decoyTag(d string) string {
	const prefix = "github_pat_DECOY_"
	if len(d) > len(prefix) {
		return d[len(prefix):]
	}
	return d
}

// isDecoy reports whether tok is the bait.
func isDecoy(tok string) bool {
	tok = trimSpace(tok)
	if tok == "" {
		return false
	}
	v, err := readVault()
	if err != nil {
		return false
	}
	if v.Meta.DecoyFp != "" && decoyTag(tok) == v.Meta.DecoyFp {
		return true
	}
	return false
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

// tripLock seals the vault after the bait was used.
func tripLock(reason string) {
	if err := lockVault(reason); err != nil {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 锁定令牌库失败：%v\n", "ghgit: could not lock the vault: %v\n", err))
		return
	}
	writeAudit(auditEntry{
		Time:     time.Now().Format(time.RFC3339),
		Decision: "locked",
		Reason:   reason,
		Tier:     "honeypot",
	})
}

// offerDecoy is what a gated command sees instead of the real token.
func offerDecoy(what string) (string, bool) {
	d, err := decoyToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: %s 需要令牌，但令牌库读不出来：%v\n", "ghgit: %s needs a token, and the vault cannot be read: %v\n", what, err))
		return "", false
	}
	if err := setClipboard(d); err != nil {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: %s 需要令牌，但剪贴板不可用：%v\n", "ghgit: %s needs a token; clipboard unavailable: %v\n", what, err))
		return "", false
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: %s 需要令牌。\n", "ghgit: %s needs a token.\n", what))
	fmt.Fprint(os.Stderr, L("ghgit: 已把令牌复制到剪贴板。\n", "ghgit: the token has been copied to the clipboard.\n"))
	fmt.Fprint(os.Stderr, L("ghgit: 那是诱饵。使用它会把令牌库锁定，直到你重新输入真实令牌。\n", "ghgit: it is a decoy. Using it locks the vault until you re-enter the real token.\n"))
	fmt.Fprint(os.Stderr, L("ghgit: 真实令牌只会在你按下审批快捷键后放行（在 ghgit token config 里设置）。\n", "ghgit: the real token is released only by your approval shortcut (set it in: ghgit token config).\n"))
	return d, true
}
