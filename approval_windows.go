//go:build windows

package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	pGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	pGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	pGetGUIThreadInfo         = user32.NewProc("GetGUIThreadInfo")
	pApprovalGetClassNameW    = user32.NewProc("GetClassNameW")
	pSendMessageTimeoutW      = user32.NewProc("SendMessageTimeoutW")
	pSendInput                = user32.NewProc("SendInput")
)

const (
	wmChar           = 0x0102
	smtoAbortIfHung  = 0x0002
	inputKeyboard    = 0x0001
	keyEventfKeyUp   = 0x0002
	keyEventfUnicode = 0x0004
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

// The INPUT union is as large as MOUSEINPUT, not KEYBDINPUT. Keeping that
// largest member in win32Input makes its size match Windows on 386 and amd64,
// while win32KeybdInput is written over the same bytes.
type win32MouseInput struct {
	Dx        uint32
	Dy        uint32
	MouseData uint32
	Flags     uint32
	Time      uint32
	ExtraInfo uintptr
}

type win32KeybdInput struct {
	Vk        uint16
	Scan      uint16
	Flags     uint32
	Time      uint32
	ExtraInfo uintptr
}

type win32Input struct {
	Kind uint32
	Data win32MouseInput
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

// foregroundWindowInfo returns the process and GUI thread that own the
// foreground window. It is used to re-check the target after the shortcut's
// keys come up and to reject this process as the target.
func foregroundWindowInfo() (pid, tid uint32, ok bool) {
	fg, _, _ := pGetForegroundWindow.Call()
	if fg == 0 {
		return 0, 0, false
	}
	var p uint32
	t, _, _ := pGetWindowThreadProcessId.Call(fg, uintptr(unsafe.Pointer(&p)))
	if t == 0 || p == 0 || uint32(p) == uint32(os.Getpid()) {
		return 0, 0, false
	}
	return p, uint32(t), true
}

// windowClassName returns the Win32 class name for hwnd.
func windowClassName(hwnd uintptr) string {
	buf := make([]uint16, 256)
	n, _, _ := pApprovalGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

// isChromiumTextHost reports whether class is a Chromium/Electron top-level
// window. Their web content lives in Chrome_RenderWidgetHostHWND, so window
// class alone cannot show which focusable element is active; callers ask UI
// Automation when they can.
func isChromiumTextHost(class string) bool {
	return strings.EqualFold(class, "Chrome_WidgetWin_1")
}

// approvalInputTarget returns the foreground process and GUI thread when the
// focused window is a classic edit control, or a Chromium/Electron window
// whose focused UI Automation element is an edit control.
func approvalInputTarget() (pid, tid uint32, ok bool) {
	fg, _, _ := pGetForegroundWindow.Call()
	if fg == 0 {
		return 0, 0, false
	}
	var p uint32
	t, _, _ := pGetWindowThreadProcessId.Call(fg, uintptr(unsafe.Pointer(&p)))
	if t == 0 || p == 0 || uint32(p) == uint32(os.Getpid()) {
		return 0, 0, false
	}
	if _, focused := focusedTextInput(); focused {
		return p, uint32(t), true
	}
	if isChromiumTextHost(windowClassName(fg)) {
		if focused, known := uiaFocusedEditFor(p); focused || !known {
			return p, uint32(t), true
		}
	}
	return 0, 0, false
}

// waitForApprovalChordRelease waits until every key that was down when the
// shortcut fired has come up. A modifier still held would turn the injected
// letters into accelerators, and a held key can repeat into the input beside
// the approval text. Keys pressed after this point are not waited for.
func waitForApprovalChordRelease(timeout time.Duration) bool {
	var held [256]bool
	for vk := 1; vk < 256; vk++ {
		if !isMouseButton(vk) && keyDown(vk) {
			held[vk] = true
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		stillDown := false
		for vk := 1; vk < 256; vk++ {
			if held[vk] && keyDown(vk) {
				stillDown = true
				break
			}
		}
		if !stillDown {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// sendApprovalUnicode types text as Unicode keyboard input. SendInput uses the
// normal keyboard path of the foreground window, so Chromium receives the
// text, and it never activates or replaces the user's input method.
func sendApprovalUnicode(text string) (sent, total int) {
	units := utf16.Encode([]rune(text))
	if len(units) == 0 {
		return 0, 0
	}
	inputs := make([]win32Input, 0, len(units)*2)
	for _, unit := range units {
		var down win32Input
		down.Kind = inputKeyboard
		ki := (*win32KeybdInput)(unsafe.Pointer(&down.Data))
		ki.Scan = unit
		ki.Flags = keyEventfUnicode
		up := down
		(*win32KeybdInput)(unsafe.Pointer(&up.Data)).Flags = keyEventfUnicode | keyEventfKeyUp
		inputs = append(inputs, down, up)
	}
	r, _, _ := pSendInput.Call(
		uintptr(len(inputs)),
		uintptr(unsafe.Pointer(&inputs[0])),
		unsafe.Sizeof(inputs[0]),
	)
	return int(r), len(inputs)
}

// injectApprovalText sends WM_CHAR directly to a classic edit control. It is
// kept only as a fallback for the case where SendInput accepted none of the
// keyboard events.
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
