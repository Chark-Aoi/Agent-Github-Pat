//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

func allControls() []syscall.Handle {
	return []syscall.Handle{
		hwndStatus, hwndPassphraseLabel, hwndPassphrase, hwndOpen,
		hwndTokenLabel, hwndToken, hwndSave, hwndUnlock,
		hwndLock, hwndForget, hwndHint, hwndHotkeyL, hwndHotkey,
		hwndLangLabel, hwndLang,
	}
}

// createControls builds the children once. Their positions are assigned by
// layoutControls so a later DPI change can move the same controls instead of
// rebuilding the window.
func createControls() {
	hwndStatus = createChild("STATIC", "", wsChild|wsVisible|ssLeft, 0, 0, 10, 10, 0)
	hwndPassphraseLabel = createChild("STATIC", L("口令（可选；留空由 Windows 自动解锁）", "Passphrase (optional; blank uses Windows unlock)"),
		wsChild|wsVisible|ssLeft, 0, 0, 10, 10, 0)
	hwndPassphrase = createChild("EDIT", "", wsChild|wsVisible|wsBorder|wsTabStop|esPassword|esAutoHScroll,
		0, 0, 10, 10, 0)
	hwndOpen = createChild("BUTTON", L("打开令牌库", "Open vault"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idOpen)
	hwndTokenLabel = createChild("STATIC", L("令牌（只写：保存后加密，不再显示）", "Token (write-only: encrypted on save, never shown again)"),
		wsChild|wsVisible|ssLeft, 0, 0, 10, 10, 0)
	hwndToken = createChild("EDIT", "", wsChild|wsVisible|wsBorder|wsTabStop|esPassword|esAutoHScroll,
		0, 0, 10, 10, 0)
	hwndSave = createChild("BUTTON", L("保存令牌", "Save token"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idSave)
	hwndUnlock = createChild("BUTTON", L("解锁", "Unlock"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idUnlock)
	hwndLock = createChild("BUTTON", L("立即锁定", "Lock now"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idLock)
	hwndForget = createChild("BUTTON", L("移除令牌", "Remove token"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idForget)
	hwndHint = createChild("STATIC",
		L("保存会替换已存的令牌。口令留空：Windows 自动解锁；填写口令：用该口令解锁。", "Saving replaces the stored token. Blank passphrase: automatic Windows unlock; filled: unlock with that passphrase."),
		wsChild|wsVisible|ssLeft, 0, 0, 10, 10, 0)
	hwndHotkeyL = createChild("STATIC", "", wsChild|wsVisible|ssLeft, 0, 0, 10, 10, 0)
	hwndHotkey = createChild("BUTTON", L("设置快捷键", "Set shortcut"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idHotkey)
	hwndLangLabel = createChild("STATIC", L("界面语言 / Language", "Language / 界面语言"),
		wsChild|wsVisible|ssLeft, 0, 0, 10, 10, 0)
	hwndLang = createChild("BUTTON", L("English", "中文"), wsChild|wsVisible|wsTabStop, 0, 0, 10, 10, idLang)
}

func moveChild(h syscall.Handle, x, y, w, hh int32) {
	if h == 0 {
		return
	}
	pMoveWindow.Call(uintptr(h), uintptr(x), uintptr(y), uintptr(w), uintptr(hh), 1)
}

// setUIFont recreates the font for the new DPI and hands it to every control.
// The old font is deleted only after no control references it any more.
func setUIFont(dpi int32) {
	old := uiFont
	uiFont = makeFont(9, false, dpi)
	for _, h := range allControls() {
		if h != 0 {
			pSendMessageW.Call(uintptr(h), wmSetFont, uiFont, 1)
		}
	}
	if old != 0 && old != uiFont {
		pDeleteObject.Call(old)
	}
}

// layoutControls positions every child from the actual client width and DPI.
// All fixed numbers below are the 96-DPI design values; scaleForDPI turns them
// into physical pixels. The layout is called on create and again whenever
// Windows moves the window to a monitor with a different scale factor.
func layoutControls(hwnd syscall.Handle, dpi int32) {
	currentDPI = dpi
	setUIFont(dpi)

	var cr rect
	pGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&cr)))
	s := func(v int32) int32 { return scaleForDPI(v, dpi) }
	margin, gap := s(20), s(12)
	w := cr.right - 2*margin
	if w < s(200) {
		w = s(200)
	}

	y := s(16)
	moveChild(hwndStatus, margin, y, w, s(20))
	y += s(34)
	bw, bh := s(110), s(32)
	moveChild(hwndPassphraseLabel, margin, y, w, s(18))
	y += s(24)
	pw := w - bw - gap
	if pw < s(160) {
		pw = s(160)
	}
	moveChild(hwndPassphrase, margin, y, pw, s(26))
	moveChild(hwndOpen, margin+pw+gap, y, bw, bh)
	y += s(42)
	moveChild(hwndTokenLabel, margin, y, w, s(18))
	y += s(24)
	moveChild(hwndToken, margin, y, w, s(26))
	y += s(42)
	moveChild(hwndSave, margin, y, bw, bh)
	moveChild(hwndUnlock, margin+bw+gap, y, bw, bh)
	moveChild(hwndLock, margin+2*(bw+gap), y, bw, bh)
	moveChild(hwndForget, margin+3*(bw+gap), y, bw+s(15), bh)
	y += s(44)
	moveChild(hwndHint, margin, y, w, s(34))
	y += s(46)
	moveChild(hwndHotkeyL, margin, y+s(6), w-s(120), s(18))
	moveChild(hwndHotkey, margin+w-s(110), y, s(110), bh)
	y += s(44)
	moveChild(hwndLangLabel, margin, y+s(6), w-s(120), s(18))
	moveChild(hwndLang, margin+w-s(110), y, s(110), s(28))
}
