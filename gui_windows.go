//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// The config page is a plain Win32 window so the whole thing stays one exe with
// no runtime and no bundled UI toolkit.

const (
	wmCreate  = 0x0001
	wmDestroy = 0x0002
	wmCommand = 0x0111
	wmClose   = 0x0010

	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsTabStop          = 0x00010000
	wsBorder           = 0x00800000
	esPassword         = 0x0020
	esAutoHScroll      = 0x0080
	swShow             = 5

	idSave   = 1001
	idUnlock = 1002
	idLock   = 1003
	idForget = 1004
	idHotkey = 1005
	idLang   = 1006
	idOpen   = 1007
)

var (
	pRegisterClassExW = user32.NewProc("RegisterClassExW")
	pCreateWindowExW  = user32.NewProc("CreateWindowExW")
	pDefWindowProcW   = user32.NewProc("DefWindowProcW")
	pShowWindow       = user32.NewProc("ShowWindow")
	pUpdateWindow     = user32.NewProc("UpdateWindow")
	pGetMessageW      = user32.NewProc("GetMessageW")
	pTranslateMessage = user32.NewProc("TranslateMessage")
	pDispatchMessageW = user32.NewProc("DispatchMessageW")
	pPostQuitMessage  = user32.NewProc("PostQuitMessage")
	pGetWindowTextW   = user32.NewProc("GetWindowTextW")
	pGetWindowTextLen = user32.NewProc("GetWindowTextLengthW")
	pSetWindowTextW   = user32.NewProc("SetWindowTextW")
	pSendMessageW     = user32.NewProc("SendMessageW")
	pMessageBoxW      = user32.NewProc("MessageBoxW")
	pGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	pEnableWindow     = user32.NewProc("EnableWindow")
	pSetFocus         = user32.NewProc("SetFocus")
	pDestroyWindow    = user32.NewProc("DestroyWindow")
	pCreateFontW      = gdi32.NewProc("CreateFontW")
	pGetStockObject   = gdi32.NewProc("GetStockObject")
	pPostMessageW     = user32.NewProc("PostMessageW")
	pSetTimer         = user32.NewProc("SetTimer")
	pKillTimer        = user32.NewProc("KillTimer")
	pEnumChildWindows = user32.NewProc("EnumChildWindows")
	pGetClassNameW    = user32.NewProc("GetClassNameW")
	pLoadCursorW      = user32.NewProc("LoadCursorW")
	pGetClientRect    = user32.NewProc("GetClientRect")
	pSetBkMode        = gdi32.NewProc("SetBkMode")
)

// idcArrow is the stock arrow cursor. The window class must name one: with a
// NULL cursor, DefWindowProc declines to set anything when the pointer leaves
// the resize border, so the sizing arrow stays stuck over the whole client area.
const idcArrow = 32512

// wmSetFont is sent to each control so it uses a real font instead of the
// bitmap system default. DEFAULT_GUI_FONT would do, but it is a stock object with
// a fixed size; creating the font gives one that matches the shell.
const (
	wmSetFont         = 0x0030
	wmTimer           = 0x0113
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmDpiChanged      = 0x02E0
	wmCtlColorStatic  = 0x0138
	wmCtlColorEdit    = 0x0133
	transparent       = 1
	ssLeft            = 0x0000
)

var uiFont uintptr

func makeFont(pt int32, bold bool, dpi int32) uintptr {
	weight := uintptr(400)
	if bold {
		weight = 700
	}
	// Negative height means character height in device pixels; fontHeightForDPI
	// converts the point size at the window's DPI so text stays the same
	// physical size and stays sharp on scaled displays.
	h, _, _ := pCreateFontW.Call(
		uintptr(fontHeightForDPI(pt, dpi)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(utf16Ptr("Microsoft YaHei UI"))))
	return h
}

type rect struct {
	left, top, right, bottom int32
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type msgW struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

var (
	mainHwnd            syscall.Handle
	hwndStatus          syscall.Handle
	hwndPassphraseLabel syscall.Handle
	hwndPassphrase      syscall.Handle
	hwndOpen            syscall.Handle
	hwndToken           syscall.Handle
	hwndSave            syscall.Handle
	hwndUnlock          syscall.Handle
	hwndLock            syscall.Handle
	hwndForget          syscall.Handle
	hwndHotkey          syscall.Handle
	hwndHotkeyL         syscall.Handle
	hwndTokenLabel      syscall.Handle
	hwndHint            syscall.Handle
	hwndLang            syscall.Handle
	hwndLangLabel       syscall.Handle
	currentDPI          int32 = 96
	windowProcs         uintptr
)

func utf16Ptr(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("")
	}
	return p
}

func getWindowText(h syscall.Handle) string {
	n, _, _ := pGetWindowTextLen.Call(uintptr(h))
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	pGetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func setWindowText(h syscall.Handle, s string) {
	pSetWindowTextW.Call(uintptr(h), uintptr(unsafe.Pointer(utf16Ptr(s))))
}

func msgBox(text, title string, flags uintptr) {
	pMessageBoxW.Call(uintptr(mainHwnd),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		flags)
}

// confirmBox asks a yes/no question and returns true only for Yes. It defaults
// to No so an accidental Enter does not replace an existing vault.
func confirmBox(text, title string) bool {
	r, _, _ := pMessageBoxW.Call(uintptr(mainHwnd),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		uintptr(0x00000004|0x00000030|0x00000100)) // MB_YESNO | MB_ICONEXCLAMATION | MB_DEFBUTTON2
	return r == 6 // IDYES
}

func createChild(class, text string, style uint32, x, y, w, h int32, id int) syscall.Handle {
	r, _, _ := pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(utf16Ptr(class))),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(mainHwnd), uintptr(id), 0, 0)
	child := syscall.Handle(r)
	if child != 0 && uiFont != 0 {
		pSendMessageW.Call(uintptr(child), wmSetFont, uiFont, 1)
	}
	return child
}

func refreshStatus() {
	// The shortcut line falls back to the default while the vault cannot be
	// opened, so a fresh install or a legacy passphrase vault still shows a row.
	setWindowText(hwndHotkeyL, LF("审批快捷键：哈希 %s", "Approval shortcut: hash %s", shortHash(defaultHotkeyHash())))

	v, p, err := loadPayloadMetadata()
	if err != nil {
		// The passphrase field stays usable for a legacy passphrase vault and
		// Open vault retries after an edit. New DPAPI vaults need no passphrase.
		pEnableWindow.Call(uintptr(hwndOpen), 1)
		switch {
		case os.IsNotExist(err):
			setWindowText(hwndStatus, L("尚未保存令牌。", "No token stored."))
			pEnableWindow.Call(uintptr(hwndSave), 1)
			pEnableWindow.Call(uintptr(hwndLock), 0)
			pEnableWindow.Call(uintptr(hwndUnlock), 0)
			pEnableWindow.Call(uintptr(hwndForget), 0)
			pEnableWindow.Call(uintptr(hwndHotkey), 1)
		case needsPassphrase(err):
			setWindowText(hwndStatus, L("该令牌库使用口令。输入口令后点“打开令牌库”，或留空口令保存新令牌，改为 Windows 自动解锁。", "This vault uses a passphrase. Enter it and click Open vault, or save a new token with a blank passphrase to switch to Windows unlock."))
			pEnableWindow.Call(uintptr(hwndSave), 1)
			pEnableWindow.Call(uintptr(hwndLock), 0)
			// Unlock can still bring a locked vault back once the passphrase
			// and token are entered, without opening the page first.
			pEnableWindow.Call(uintptr(hwndUnlock), 1)
			pEnableWindow.Call(uintptr(hwndForget), 0)
			pEnableWindow.Call(uintptr(hwndHotkey), 0)
		case isWrongPassphrase(err):
			setWindowText(hwndStatus, L("口令错误，请重新输入后点击“打开令牌库”。", "Wrong passphrase; re-enter it and click Open vault."))
			pEnableWindow.Call(uintptr(hwndSave), 0)
			pEnableWindow.Call(uintptr(hwndLock), 0)
			pEnableWindow.Call(uintptr(hwndUnlock), 1)
			pEnableWindow.Call(uintptr(hwndForget), 0)
			pEnableWindow.Call(uintptr(hwndHotkey), 0)
		default:
			// An unreadable vault fails closed, exactly like a locked one:
			// otherwise saving a new token over it would be a way out.
			setWindowText(hwndStatus, L("请终止越界操作！令牌库无法打开。", "Stop the out-of-bounds operation! The vault cannot be opened."))
			pEnableWindow.Call(uintptr(hwndSave), 0)
			pEnableWindow.Call(uintptr(hwndLock), 0)
			pEnableWindow.Call(uintptr(hwndUnlock), 0)
			pEnableWindow.Call(uintptr(hwndForget), 0)
			pEnableWindow.Call(uintptr(hwndHotkey), 0)
		}
		return
	}

	pEnableWindow.Call(uintptr(hwndOpen), 1)
	setWindowText(hwndHotkeyL, LF("审批快捷键：哈希 %s", "Approval shortcut: hash %s", shortHash(hotkeyValueOr(p.HotkeyHash))))

	if p.Locked {
		setWindowText(hwndStatus, LF("请终止越界操作！已锁定（%s）", "Stop the out-of-bounds operation! LOCKED (%s)", p.LockReason))
		pEnableWindow.Call(uintptr(hwndSave), 0)
		pEnableWindow.Call(uintptr(hwndLock), 0)
		pEnableWindow.Call(uintptr(hwndUnlock), 1)
		pEnableWindow.Call(uintptr(hwndForget), 0)
		pEnableWindow.Call(uintptr(hwndHotkey), 0)
		return
	}

	setWindowText(hwndStatus, LF("账户：%s    模式：%s    状态：%s",
		"Account: %s    Mode: %s    State: %s",
		orDash(v.Meta.Login), v.Mode, L("未锁定", "unlocked")))
	pEnableWindow.Call(uintptr(hwndSave), 1)
	pEnableWindow.Call(uintptr(hwndLock), 1)
	pEnableWindow.Call(uintptr(hwndUnlock), 0)
	pEnableWindow.Call(uintptr(hwndForget), 1)
	pEnableWindow.Call(uintptr(hwndHotkey), 1)
}

// hotkeyValueOr falls back to the default shortcut when the vault does not
// contain one, keeping the status row populated.
func hotkeyValueOr(h string) string {
	if h == "" {
		return defaultHotkeyHash()
	}
	return h
}

// syncPassphraseFromField copies a typed passphrase into this process's
// environment, where the vault code already reads it. An empty field keeps
// an existing GHTB_PASSPHRASE so launches that set the variable still work.
func syncPassphraseFromField() string {
	if hwndPassphrase != 0 {
		if p := getWindowText(hwndPassphrase); p != "" {
			_ = os.Setenv("GHTB_PASSPHRASE", p)
			return p
		}
	}
	return os.Getenv("GHTB_PASSPHRASE")
}

// guiRequirePassphrase only asks for a passphrase when a legacy passphrase
// vault needs one; a DPAPI vault never requires it. When missing, it leaves the
// field focused instead of letting the operation fail with a CLI-only hint.
func guiRequirePassphrase(required bool) (string, bool) {
	p := syncPassphraseFromField()
	if !required || strings.TrimSpace(p) != "" {
		return p, true
	}
	msgBox(L("该令牌库需要口令，请先在上方的“口令”框输入。", "This vault needs its passphrase; enter it in the field above first."), "ghgit", 0x30)
	if hwndPassphrase != 0 {
		pSetFocus.Call(uintptr(hwndPassphrase))
	}
	return "", false
}

// vaultNeedsPassphrase reports whether the stored vault uses a passphrase.
// A missing or unreadable vault returns false so the action can show its own
// more specific error.
func vaultNeedsPassphrase() bool {
	v, err := readVault()
	if err != nil {
		return false
	}
	return v.Mode == "passphrase"
}

// selectedVaultMode uses the optional passphrase field as an explicit choice:
// an empty field keeps the default DPAPI vault, a typed passphrase opts this
// save into passphrase mode. A GHTB_PASSPHRASE inherited from the environment
// only opens an old passphrase vault; it does not force a new save into that
// mode.
func selectedVaultMode() string {
	if strings.TrimSpace(getWindowText(hwndPassphrase)) != "" {
		return "passphrase"
	}
	return defaultVaultMode()
}

// onOpen applies the passphrase field and retries reading the vault without
// requiring the user to restart the page.
func onOpen() {
	syncPassphraseFromField()
	refreshStatus()
}

func boolToUptr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func windowProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	// A panic inside a syscall callback cannot be recovered by the runtime, so
	// it is caught here and logged rather than taking the window down silently.
	defer func() {
		if r := recover(); r != nil {
			uiLog("PANIC in windowProc msg=0x%04x: %v", msg, r)
		}
	}()

	switch msg {
	case wmCreate:
		// WM_CREATE arrives from inside CreateWindowExW, before the handle has
		// been returned to the caller. Taking it from the message is the only
		// way the children get a real parent - passing the still-empty global
		// created them parentless, which is why the window came up blank.
		mainHwnd = syscall.Handle(hwnd)
		createControls()
		layoutControls(mainHwnd, windowDPI(mainHwnd))
		applyLanguage()
		return 0

	case wmDpiChanged:
		// Windows sends the new DPI when the window moves to a monitor with a
		// different scale factor. Keep the top-left position and resize to the
		// same logical size at the new DPI, then rescale font and controls.
		newDPI := int32(wParam & 0xffff)
		if ov := dpiOverride(); ov != 0 {
			newDPI = ov
		}
		if newDPI <= 0 {
			return 0
		}
		var wr rect
		pGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr)))
		pMoveWindow.Call(hwnd, uintptr(wr.left), uintptr(wr.top),
			uintptr(scaleForDPI(580, newDPI)), uintptr(scaleForDPI(430, newDPI)), 1)
		layoutControls(syscall.Handle(hwnd), newDPI)
		return 0

	case wmCommand:
		switch int(wParam & 0xffff) {
		case idSave:
			onSave()
			return 0
		case idUnlock:
			onUnlock()
			return 0
		case idLock:
			onLock()
			return 0
		case idForget:
			onForget()
			return 0
		case idHotkey:
			onSetHotkey()
			return 0
		case idLang:
			onLang()
			return 0
		case idOpen:
			onOpen()
			return 0
		}

	// Static controls paint their background with the dialog grey unless told
	// otherwise, which shows up as grey boxes on the window's white face.
	case wmSaveDone:
		uiLog("wmSaveDone received")
		pEnableWindow.Call(uintptr(hwndSave), 1)
		pEnableWindow.Call(uintptr(hwndOpen), 1)
		pEnableWindow.Call(uintptr(hwndPassphrase), 1)
		setWindowText(hwndToken, "")
		refreshStatus()
		if saveResult.err != nil {
			msgBox(saveResult.err.Error(), "ghgit", 0x10)
			return 0
		}
		msgBox(saveResult.msg, "ghgit", 0x40)
		return 0

	case wmHotkeyDone:
		pEnableWindow.Call(uintptr(hwndHotkey), 1)
		onHotkeyCaptured(capturedCombo, capturedLabel, capturedOK)
		return 0

	case wmHeartbeat:
		atomic.StoreInt64(&beatAck, int64(wParam))
		return 0

	case wmTimer:
		// SetTimer posts WM_TIMER with the timer id in wParam, so the id is what
		// decides which timer fired: the capture tick, or the selftest's
		// "show the window briefly then close it".
		if wParam == hotkeyTimerID {
			tickHotkeyCapture()
			return 0
		}
		pKillTimer.Call(hwnd, wParam)
		pDestroyWindow.Call(hwnd)
		return 0

	case wmCtlColorStatic:
		pSetBkMode.Call(wParam, transparent)
		r, _, _ := pGetStockObject.Call(0) // WHITE_BRUSH
		return r

	case wmClose:
		// Something closed the window by itself. Dumping the stack here names
		// the caller when it is our own code, and rules our code out when the
		// stack is just GetMessageW waiting for input.
		uiLog("wmClose received (lParam=0x%x)", lParam)
		dumpStacks("wmClose received")
		pDestroyWindow.Call(hwnd)
		return 0

	case wmQueryEndSession, wmEndSession:
		uiLog("session ending: msg=0x%04x wParam=0x%x", msg, wParam)
		return 1

	case wmDestroy:
		atomic.StoreInt64(&beatAlive, 0)
		mainHwnd = 0
		uiLog("wmDestroy received")
		pPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := pDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

// wmSaveDone is posted back by the validation goroutine. The HTTP call to
// GitHub must not run on the UI thread: a slow or dead connection blocks the
// message loop, Windows marks the window "not responding", and the user closes
// what looks like a crashed program.
const wmSaveDone = 0x8001

// wmHotkeyDone is posted by the capture when the shortcut is settled or
// cancelled, so the button is re-enabled on the UI thread.
const wmHotkeyDone = 0x8004

var saveResult struct {
	msg string
	err error
}

func onSave() {
	token := getWindowText(hwndToken)
	if token == "" {
		msgBox(L("请先输入令牌。", "Enter a token first."), "ghgit", 0x30)
		return
	}
	// An empty passphrase field keeps the default Windows DPAPI vault. Typing
	// a passphrase opts this save into passphrase mode; the field is synced to
	// the environment for the vault code.
	syncPassphraseFromField()
	mode := selectedVaultMode()
	blocked, reason := tokenSaveBlocker()
	if blocked {
		setWindowText(hwndToken, "")
		refreshStatus()
		msgBox(lockNotice(reason), "ghgit", 0x10)
		return
	}
	if mode == "dpapi" && vaultNeedsPassphrase() {
		if !confirmBox(L("现有令牌库使用口令。留空保存会用 Windows DPAPI 重建令牌库：原令牌、锁定状态和审批设置将被清除。确定继续吗？", "The existing vault uses a passphrase. Saving with a blank passphrase rebuilds it as a Windows DPAPI vault: the old token, lock state, and approval settings will be cleared. Continue?"), "ghgit") {
			return
		}
	}
	// The honeypot check runs before anything else: a decoy token means the
	// caller read it out of the clipboard instead of typing it.
	if isDecoy(token) {
		reason := L("诱饵密钥被使用了", "decoy key used")
		tripLock(reason)
		setWindowText(hwndToken, "")
		refreshStatus()
		msgBox(lockNotice(reason), "ghgit", 0x10)
		return
	}
	// Validation talks to GitHub, so it runs off the UI thread and posts the
	// result back. Buttons are disabled meanwhile so the request cannot be
	// started twice.
	setWindowText(hwndStatus, L("正在向 GitHub 校验令牌…", "Checking the token with GitHub..."))
	pEnableWindow.Call(uintptr(hwndSave), 0)
	pEnableWindow.Call(uintptr(hwndOpen), 0)
	pEnableWindow.Call(uintptr(hwndPassphrase), 0)
	uiLog("save started")
	go func() {
		msg, err := storeToken(token, mode)
		saveResult.msg, saveResult.err = msg, err
		uiLog("save finished err=%v", err)
		pPostMessageW.Call(uintptr(mainHwnd), wmSaveDone, 0, 0)
	}()
}

func onUnlock() {
	token := getWindowText(hwndToken)
	if token == "" {
		msgBox(L("请输入当初保存的那个令牌，或同一账户、权限相同的 classic 令牌。", "Enter the stored token, or a classic PAT for the same account with the same scopes."), "ghgit", 0x30)
		return
	}
	if _, ok := guiRequirePassphrase(vaultNeedsPassphrase()); !ok {
		return
	}
	if isDecoy(token) {
		reason := L("诱饵密钥被使用了", "decoy key used")
		tripLock(reason)
		setWindowText(hwndToken, "")
		refreshStatus()
		msgBox(lockNotice(reason), "ghgit", 0x10)
		return
	}
	if err := unlockVault(token); err != nil {
		if needsPassphrase(err) || isWrongPassphrase(err) {
			msgBox(err.Error(), "ghgit", 0x10)
			return
		}
		if locked, reason := isLocked(); locked {
			msgBox(lockNotice(reason)+"\n\n"+err.Error(), "ghgit", 0x10)
		} else {
			msgBox(err.Error(), "ghgit", 0x10)
		}
		return
	}
	setWindowText(hwndToken, "")
	refreshStatus()
	msgBox(L("已解锁。", "Unlocked."), "ghgit", 0x40)
}

func onLock() {
	if _, ok := guiRequirePassphrase(vaultNeedsPassphrase()); !ok {
		return
	}
	if locked, reason := isLocked(); locked {
		refreshStatus()
		msgBox(lockNotice(reason), "ghgit", 0x10)
		return
	}
	if err := lockVault(L("从配置页锁定", "locked from the config page")); err != nil {
		msgBox(err.Error(), "ghgit", 0x10)
		return
	}
	refreshStatus()
	msgBox(L("已锁定。在重新输入令牌或同账户同权限的 classic 令牌前，所有请求都会被拒绝。", "Locked. Every request is refused until the stored token or a classic PAT for the same account and scopes is re-entered."), "ghgit", 0x40)
}

func onForget() {
	if _, ok := guiRequirePassphrase(vaultNeedsPassphrase()); !ok {
		return
	}
	if err := forgetVault(); err != nil {
		if locked, reason := isLocked(); locked {
			msgBox(lockNotice(reason), "ghgit", 0x10)
		} else {
			msgBox(err.Error(), "ghgit", 0x10)
		}
		refreshStatus()
		return
	}
	refreshStatus()
	msgBox(L("令牌已移除。", "Token removed."), "ghgit", 0x40)
}

// onSetHotkey captures a new approval shortcut.
//
// The keys go straight into a hash. Nothing writes the chord down, so there is
// no plaintext to find later - which also means it can never be displayed back,
// only replaced.
func onSetHotkey() {
	if _, ok := guiRequirePassphrase(vaultNeedsPassphrase()); !ok {
		return
	}
	if locked, reason := isLocked(); locked {
		refreshStatus()
		msgBox(lockNotice(reason), "ghgit", 0x10)
		return
	}
	setWindowText(hwndHotkey, L("正在监听…", "Listening..."))
	pEnableWindow.Call(uintptr(hwndHotkey), 0)
	setWindowText(hwndHotkeyL, L("请一起按下组合键，松开任意一个键即保存。Esc 取消。", "Press the combination; releasing any key saves it. Esc cancels."))

	// The capture is driven by the window timer, so this returns immediately and
	// the page keeps drawing while the keys are pressed.
	if !beginHotkeyCapture(func(label string) {
		if label == "" {
			setWindowText(hwndHotkeyL, L("请一起按下组合键，松开任意一个键即保存。Esc 取消。", "Press the combination; releasing any key saves it. Esc cancels."))
			return
		}
		setWindowText(hwndHotkeyL, L("已按住：", "Held: ")+label)
	}, func(combo, label string, ok bool) {
		capturedCombo, capturedLabel, capturedOK = combo, label, ok
		pPostMessageW.Call(uintptr(mainHwnd), wmHotkeyDone, 0, 0)
	}) {
		pEnableWindow.Call(uintptr(hwndHotkey), 1)
		setWindowText(hwndHotkey, L("设置快捷键", "Set shortcut"))
		refreshStatus()
		msgBox(L("无法监听按键。请关闭页面后重试。", "Could not listen for keys. Close the page and try again."), "ghgit", 0x10)
	}
}

var (
	capturedCombo string
	capturedLabel string
	capturedOK    bool
)

func onHotkeyCaptured(combo, label string, ok bool) {
	setWindowText(hwndHotkey, L("设置快捷键", "Set shortcut"))
	if !ok {
		refreshStatus()
		msgBox(L("没有捕获到快捷键。Esc 可取消；快捷键可以是同时按住的任意多个键。", "No shortcut captured. Esc cancels, and a shortcut can be any keys held together."),
			"ghgit", 0x30)
		return
	}
	syncPassphraseFromField()
	if err := setHotkeyHash(hashCombo(combo)); err != nil {
		refreshStatus()
		if locked, reason := isLocked(); locked {
			msgBox(lockNotice(reason), "ghgit", 0x10)
		} else {
			msgBox(err.Error(), "ghgit", 0x10)
		}
		return
	}
	refreshStatus()
	msgBox(LF("快捷键已保存：%s\n\n只保存了它的哈希，所以无法再显示。忘了就重新设一个。", "Shortcut saved: %s\n\nOnly its hash is stored, so it cannot be shown again. Set a new one if you forget it.",
		label), "ghgit", 0x40)
}

// onLang switches the interface language and redraws every label in place.
func onLang() {
	target := "en"
	if lang() == "en" {
		target = "zh"
	}
	if err := setLang(target); err != nil {
		msgBox(err.Error(), "ghgit", 0x10)
		return
	}
	applyLanguage()
}

// applyLanguage writes every fixed label in the current language.
func applyLanguage() {
	setWindowText(mainHwnd, L("ghgit - 令牌配置", "ghgit - Token configuration"))
	setWindowText(hwndPassphraseLabel, L("口令（可选；留空由 Windows 自动解锁）", "Passphrase (optional; blank uses Windows unlock)"))
	setWindowText(hwndOpen, L("打开令牌库", "Open vault"))
	setWindowText(hwndTokenLabel, L("令牌（只写：保存后加密，不再显示）", "Token (write-only: encrypted on save, never shown again)"))
	setWindowText(hwndSave, L("保存令牌", "Save token"))
	setWindowText(hwndUnlock, L("解锁", "Unlock"))
	setWindowText(hwndLock, L("立即锁定", "Lock now"))
	setWindowText(hwndForget, L("移除令牌", "Remove token"))
	setWindowText(hwndHint, L("保存会替换已存的令牌。口令留空：Windows 自动解锁；填写口令：用该口令解锁。", "Saving replaces the stored token. Blank passphrase: automatic Windows unlock; filled: unlock with that passphrase."))
	if hwndLang != 0 {
		setWindowText(hwndLang, L("English", "中文"))
	}
	if !captureActive {
		setWindowText(hwndHotkey, L("设置快捷键", "Set shortcut"))
	}
	refreshStatus()
}

var childReport []string

func collectChild(hwnd, lParam uintptr) uintptr {
	cls := make([]uint16, 64)
	pGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&cls[0])), 64)
	childReport = append(childReport, fmt.Sprintf("%s | %q", syscall.UTF16ToString(cls), getWindowText(syscall.Handle(hwnd))))
	return 1
}

// selftestConfigWindow builds the window, lists its children and destroys it
// again. It exists because a window can be created successfully and still be
// empty - the only way to tell without eyes on the screen is to ask Windows
// what it actually put in it.
var selftestMillis int = 3000

func selftestConfigWindow(live bool) int {
	runtime.LockOSThread()
	ensureDPIAware()
	hInst, _, _ := pGetModuleHandleW.Call(0)
	className := utf16Ptr("ghgitConfigSelftest")
	cur, _, _ := pLoadCursorW.Call(0, idcArrow)
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   windowProcs,
		hInstance:     syscall.Handle(hInst),
		hCursor:       syscall.Handle(cur),
		hbrBackground: syscall.Handle(6),
		lpszClassName: className,
	}
	if r, _, _ := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		fmt.Println("selftest: RegisterClassExW failed")
		return 1
	}
	ww, wh := scaledWindowSize()
	r, _, _ := pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr(L("ghgit - 令牌配置", "ghgit - Token configuration")))),
		uintptr(wsOverlappedWindow),
		0x80000000, 0x80000000, uintptr(ww), uintptr(wh),
		0, 0, hInst, 0)
	if r == 0 {
		fmt.Println("selftest: CreateWindowExW failed")
		return 1
	}
	mainHwnd = syscall.Handle(r)

	fmt.Printf("selftest: dpi=%d window=%dx%d awareness=%s\n", currentDPI, ww, wh, dpiAwarenessKind)
	if ok, bad := childInsideClient(syscall.Handle(r)); !ok {
		fmt.Println("selftest: FAIL - " + bad)
		return 1
	}
	fmt.Println("selftest: layout fits the client area")

	childReport = nil
	pEnumChildWindows.Call(r, windowProcsEnum, 0)
	fmt.Printf("selftest: %d children\n", len(childReport))
	for _, line := range childReport {
		fmt.Println("  " + line)
	}

	if live {
		// Showing the window is what actually exercises painting: the controls
		// ask their parent for a background brush, which never happens while a
		// window stays hidden. A crash that only appears once the page is on
		// screen is invisible to the static check above.
		fmt.Println("selftest: showing the window for 3s")
		pShowWindow.Call(r, swShow)
		pUpdateWindow.Call(r)
		pSetTimer.Call(r, 1, uintptr(selftestMillis), 0)
		var m msgW
		for {
			ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		fmt.Println("selftest: survived the paint")
		return 0
	}

	pDestroyWindow.Call(r)
	if len(childReport) < 8 {
		fmt.Println("selftest: FAIL - window came up without its controls")
		return 1
	}
	fmt.Println("selftest: ok")
	return 0
}

// openConfigWindow runs the config page until the user closes it.
func openConfigWindow() int {
	// A Win32 window belongs to the OS thread that created it, and its message
	// queue goes with that thread. Go is free to resume a goroutine on a
	// different thread after a blocking syscall, and GetMessageW is one - so
	// without this lock the loop can end up waiting on a queue that no window
	// feeds, while messages posted to the real window pile up unread. That is
	// exactly the intermittent freeze: the window is there, PostMessage
	// succeeds, and nothing is ever dispatched.
	runtime.LockOSThread()
	ensureDPIAware()
	uiLog("config page opening")
	hInst, _, _ := pGetModuleHandleW.Call(0)

	className := utf16Ptr("ghgitConfig")
	cur, _, _ := pLoadCursorW.Call(0, idcArrow)
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   windowProcs,
		hInstance:     syscall.Handle(hInst),
		hCursor:       syscall.Handle(cur),
		hbrBackground: syscall.Handle(6), // COLOR_WINDOW + 1
		lpszClassName: className,
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	ww, wh := scaledWindowSize()
	r, _, _ := pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr(L("ghgit - 令牌配置", "ghgit - Token configuration")))),
		uintptr(wsOverlappedWindow),
		0x80000000, 0x80000000, uintptr(ww), uintptr(wh),
		0, 0, hInst, 0)
	if r == 0 {
		return 1
	}
	mainHwnd = syscall.Handle(r)

	pShowWindow.Call(r, swShow)
	pUpdateWindow.Call(r)
	if vaultNeedsPassphrase() && os.Getenv("GHTB_PASSPHRASE") == "" {
		pSetFocus.Call(uintptr(hwndPassphrase))
	} else {
		pSetFocus.Call(uintptr(hwndToken))
	}
	atomic.StoreInt64(&beatAlive, 1)
	startUIWatchdog()

	var msg msgW
	for {
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			// 0 is WM_QUIT, -1 is an error. Either way the page is over, and
			// knowing which one happened is the difference between "closed" and
			// "died".
			uiLog("message loop ended: GetMessageW returned %d (msg=0x%04x)", int32(ret), msg.message)
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return 0
}

var windowProcsEnum uintptr

func init() {
	windowProcs = syscall.NewCallback(windowProc)
	windowProcsEnum = syscall.NewCallback(collectChild)
}
