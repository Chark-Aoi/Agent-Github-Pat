//go:build windows

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var (
	pSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	pSetProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	pGetDpiForWindow               = user32.NewProc("GetDpiForWindow")
	pGetDpiForSystem               = user32.NewProc("GetDpiForSystem")
	pMoveWindow                    = user32.NewProc("MoveWindow")
	pGetWindowRect                 = user32.NewProc("GetWindowRect")
	pScreenToClient                = user32.NewProc("ScreenToClient")
	pDeleteObject                  = gdi32.NewProc("DeleteObject")
	pSetProcessDpiAwareness        = syscall.NewLazyDLL("shcore.dll").NewProc("SetProcessDpiAwareness")
)

var (
	dpiAwarenessSet  bool
	dpiAwarenessKind = "unaware"
)

// ensureDPIAware must run before any window is created. Without it Windows
// treats the process as 96-DPI and bitmap-stretches the whole page on a scaled
// display. Per-monitor v2 is preferred; older systems fall back to system DPI
// awareness.
func ensureDPIAware() {
	if dpiAwarenessSet {
		return
	}
	dpiAwarenessSet = true
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 is (HANDLE)-4.
	if r, _, _ := pSetProcessDpiAwarenessContext.Call(^uintptr(3)); r != 0 {
		dpiAwarenessKind = "per-monitor-v2"
		return
	}
	// PROCESS_PER_MONITOR_DPI_AWARE = 2 for the Windows 8.1 shcore API.
	if r, _, _ := pSetProcessDpiAwareness.Call(2); r == 0 {
		if r2, _, _ := pSetProcessDPIAware.Call(); r2 != 0 {
			dpiAwarenessKind = "system-aware"
			return
		}
		return
	}
	dpiAwarenessKind = "per-monitor"
}

// dpiOverride lets the layout be exercised at another scale in a 96-DPI
// sandbox: GHTB_DPI=192 makes every measurement run as if the monitor were
// 200%. It only affects sizing, not the actual display.
func dpiOverride() int32 {
	v := strings.TrimSpace(os.Getenv("GHTB_DPI"))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 48 || n > 768 {
		return 0
	}
	return int32(n)
}

func systemDPI() int32 {
	if d := dpiOverride(); d != 0 {
		return d
	}
	if r, _, _ := pGetDpiForSystem.Call(); r != 0 {
		return int32(r)
	}
	return 96
}

func windowDPI(hwnd syscall.Handle) int32 {
	if d := dpiOverride(); d != 0 {
		return d
	}
	if r, _, _ := pGetDpiForWindow.Call(uintptr(hwnd)); r != 0 {
		return int32(r)
	}
	return systemDPI()
}

func scaledWindowSize() (int32, int32) {
	dpi := systemDPI()
	return scaleForDPI(580, dpi), scaleForDPI(430, dpi)
}

// childInsideClient reports whether every control lies inside the client area
// and names the first one that does not. A layout that fits at 96 DPI can
// still overflow at 150% if a coordinate or a font height is left unscaled.
func childInsideClient(hwnd syscall.Handle) (bool, string) {
	var cr rect
	if r, _, _ := pGetClientRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&cr))); r == 0 {
		return false, "GetClientRect failed"
	}
	for _, h := range allControls() {
		if h == 0 {
			continue
		}
		var wr rect
		if r, _, _ := pGetWindowRect.Call(uintptr(h), uintptr(unsafe.Pointer(&wr))); r == 0 {
			continue
		}
		pt := struct{ x, y int32 }{wr.left, wr.top}
		pScreenToClient.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&pt)))
		ww, hh := wr.right-wr.left, wr.bottom-wr.top
		if pt.x < 0 || pt.y < 0 || pt.x+ww > cr.right || pt.y+hh > cr.bottom {
			return false, LF("控件 %q 位于 (x=%d y=%d w=%d h=%d)，客户区只有 %dx%d",
				"control %q at x=%d y=%d w=%d h=%d, client is %dx%d",
				getWindowText(h), pt.x, pt.y, ww, hh, cr.right, cr.bottom)
		}
	}
	return true, ""
}
