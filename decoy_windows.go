//go:build windows

package main

import (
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
	pGlobalSize       = kernel32.NewProc("GlobalSize")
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
	// Copy exactly the allocation the clipboard handed us. The handle is
	// usually only big enough for the text it carries; copying a fixed buffer
	// from it reads past the allocation and crashes on the next clipboard read
	// (a short prior clipboard was enough to do it).
	size, _, _ := pGlobalSize.Call(h)
	if size < 2 {
		return ""
	}
	buf := make([]uint16, int(size/2))
	pRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, uintptr(len(buf)*2))
	for i, c := range buf {
		if c == 0 {
			return syscall.UTF16ToString(buf[:i])
		}
	}
	return syscall.UTF16ToString(buf)
}

// newDecoyToken returns a realistic-looking fake key. It has the same shape as
// the approval key and a real fine-grained PAT, so pattern matching cannot tell
// them apart.
func newDecoyToken() string {
	d, err := newApprovalKey()
	if err != nil {
		return ""
	}
	return d
}

// decoyToken returns the current bait recorded in vault metadata. The fake key
// is not a secret, so it is stored in the clear; only its use is booby-trapped.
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
	if v.Meta.Decoy != "" {
		return v.Meta.Decoy, nil
	}
	d := newDecoyToken()
	if d == "" {
		return "", fmt.Errorf("could not generate a decoy key")
	}
	v.Meta.Decoy = d
	if err := writeVault(v); err != nil {
		return "", err
	}
	return d, nil
}

// retireDecoy invalidates the current bait without waiting for a lock. It is
// called when the shortcut was pressed with no text input focused: that round's
// bait must not stay useful. Old bait values remain in history so a delayed use
// of one is still caught.
func retireDecoy(decoy string) {
	if decoy == "" {
		return
	}
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return
	}
	defer release()
	v, err := readVault()
	if err != nil {
		return
	}
	if v.Meta.Decoy != decoy {
		return
	}
	history := make([]string, 0, len(v.Meta.DecoyHistory)+1)
	history = append(history, decoy)
	history = append(history, v.Meta.DecoyHistory...)
	if len(history) > approvalMaxDecoyHistory {
		history = history[:approvalMaxDecoyHistory]
	}
	v.Meta.DecoyHistory = history
	v.Meta.Decoy = ""
	_ = writeVault(v)
}

// isDecoy reports whether tok is the current bait, one of the retired baits, or
// the legacy bait shape, each optionally with one inserted rune.
func isDecoy(tok string) bool {
	tok = trimSpace(tok)
	if tok == "" {
		return false
	}
	v, err := readVault()
	if err != nil {
		return false
	}
	if v.Meta.Decoy != "" && decoyLike(tok, v.Meta.Decoy) {
		return true
	}
	for _, d := range v.Meta.DecoyHistory {
		if d != "" && decoyLike(tok, d) {
			return true
		}
	}
	if v.Meta.DecoyFp != "" && decoyLike(tok, "github_pat_DECOY_"+v.Meta.DecoyFp) {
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
	fmt.Fprint(os.Stderr, L("ghgit: 已把一个假密钥复制到剪贴板。\n", "ghgit: a fake key has been copied to the clipboard.\n"))
	fmt.Fprint(os.Stderr, L("ghgit: 那是诱饵。使用它（包括插入字符后再用）会把令牌库锁定，直到你重新输入真实令牌。\n", "ghgit: it is bait. Using it (even after inserting a character) locks the vault until you re-enter the real token.\n"))
	fmt.Fprint(os.Stderr, L("ghgit: 真实令牌不会出现在剪贴板；审批快捷键只会把另一个密钥注入当前输入框，拿到后插入一个字符并用 ghgit -k 核对。\n", "ghgit: the real token never appears on the clipboard; the approval shortcut only injects another key into the focused input, where you insert one character and verify it with ghgit -k.\n"))
	return d, true
}
