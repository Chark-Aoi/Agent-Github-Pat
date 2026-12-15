//go:build windows

package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	pGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	pGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	pGetGUIThreadInfo         = user32.NewProc("GetGUIThreadInfo")
	pApprovalGetClassNameW    = user32.NewProc("GetClassNameW")
	pSendMessageTimeoutW      = user32.NewProc("SendMessageTimeoutW")
)

const (
	wmChar          = 0x0102
	smtoAbortIfHung = 0x0002
)

type guiThreadInfo struct {
	cbSize        uint32
	flags         uint32
	hwndActive    uintptr
	hwndFocus     uintptr
	hwndCapture   uintptr
	hwndMenuOwner uintptr
	hwndMoveSize  uintptr
	hwndCaret     uintptr
	rcCaret       struct {
		Left   int32
		Top    int32
		Right  int32
		Bottom int32
	}
}

func isTextInputClass(class string) bool {
	c := strings.ToUpper(class)
	return strings.Contains(c, "EDIT") || strings.Contains(c, "RICHEDIT") ||
		strings.Contains(c, "SCINTILLA") || strings.Contains(c, "TEXTBOX")
}

// focusedTextInput returns the focused control when it is a text input in
// another process. We deliberately reject controls in this process: the token
// field is write-only and injecting an approval key into it would only hide the
// key from the person who needs to read it.
func focusedTextInput() (uintptr, bool) {
	fg, _, _ := pGetForegroundWindow.Call()
	if fg == 0 {
		return 0, false
	}
	var pid uint32
	tid, _, _ := pGetWindowThreadProcessId.Call(fg, uintptr(unsafe.Pointer(&pid)))
	if tid == 0 || uint32(pid) == uint32(os.Getpid()) {
		return 0, false
	}
	var info guiThreadInfo
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, _ := pGetGUIThreadInfo.Call(tid, uintptr(unsafe.Pointer(&info)))
	if r == 0 || info.hwndFocus == 0 {
		return 0, false
	}
	buf := make([]uint16, 256)
	n, _, _ := pApprovalGetClassNameW.Call(info.hwndFocus, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return 0, false
	}
	if !isTextInputClass(syscall.UTF16ToString(buf[:n])) {
		return 0, false
	}
	return info.hwndFocus, true
}

// injectApprovalText writes text into the focused edit control. WM_CHAR is
// used instead of SendInput so that modifiers still held from the approval
// chord cannot turn the approval key into control characters or accelerators.
func injectApprovalText(hwnd uintptr, text string) error {
	if hwnd == 0 {
		return errors.New("no input control")
	}
	for _, unit := range utf16.Encode([]rune(text)) {
		var result uintptr
		r, _, err := pSendMessageTimeoutW.Call(
			hwnd, wmChar, uintptr(unit), 0,
			smtoAbortIfHung, 1000, uintptr(unsafe.Pointer(&result)),
		)
		if r == 0 {
			if err != nil {
				return err
			}
			return errors.New("text injection failed")
		}
	}
	return nil
}
