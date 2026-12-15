//go:build windows

package main

import (
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// selftestHotkeyCapture drives the real capture path with synthetic keys.
//
// The sandbox has no window station worth the name, so this is the only way to
// find out whether the timer tick and the release rule actually agree on what a
// shortcut is. It injects numpad digits one at a time - exactly the ten-finger
// case the feature exists for - and prints what came back.
//
// The injection is stepped from this loop rather than from a goroutine: when a
// goroutine raced with the commit, the process returned while it was still
// pressing the remaining keys and left them logically down for the next run.
func selftestHotkeyCapture(digits int) int {
	runtime.LockOSThread()

	pKeybdEvent := user32.NewProc("keybd_event")
	const keyup = 0x0002

	hInst, _, _ := pGetModuleHandleW.Call(0)
	className := utf16Ptr("ghgitHotkeySelftest")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   windowProcs,
		hInstance:     syscall.Handle(hInst),
		hbrBackground: syscall.Handle(6),
		lpszClassName: className,
	}
	if r, _, _ := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		fmt.Println("hotkey selftest: RegisterClassExW failed")
		return 1
	}
	r, _, _ := pCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr("ghgit hotkey selftest"))),
		uintptr(wsOverlappedWindow), 0x80000000, 0x80000000, 400, 200, 0, 0, hInst, 0)
	if r == 0 {
		fmt.Println("hotkey selftest: CreateWindowExW failed")
		return 1
	}
	mainHwnd = syscall.Handle(r)
	pShowWindow.Call(r, swShow)

	var (
		gotCombo, gotLabel string
		gotOK              bool
		finished           = make(chan struct{})
		labels             []string
	)

	started := beginHotkeyCapture(func(label string) {
		if label != "" {
			labels = append(labels, label)
		}
	}, func(combo, label string, ok bool) {
		gotCombo, gotLabel, gotOK = combo, label, ok
		close(finished)
	})
	if !started {
		fmt.Println("hotkey selftest: capture did not arm (hook install failed)")
		return 1
	}
	fmt.Println("hotkey selftest: capture armed")

	releaseAll := func() {
		for i := 0; i < digits; i++ {
			pKeybdEvent.Call(uintptr(0x60+i), 0, keyup, 0)
		}
	}
	pump := func() {
		var m msgW
		ret, _, _ := pPeekMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0, 1)
		if ret != 0 {
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}

	nextPress := time.Now().Add(300 * time.Millisecond)
	pressed := 0
	holding := false
	holdStart := time.Time{}
	released := false
	finishedSeen := false
	deadline := time.Now().Add(8 * time.Second)

	for !finishedSeen && time.Now().Before(deadline) {
		pump()
		select {
		case <-finished:
			finishedSeen = true
		default:
		}
		if finishedSeen {
			break
		}
		now := time.Now()
		if !released && !holding && now.After(nextPress) && pressed < digits {
			pKeybdEvent.Call(uintptr(0x60+pressed), 0, 0, 0)
			pressed++
			nextPress = now.Add(60 * time.Millisecond)
			if pressed == digits {
				holding = true
				holdStart = now
			}
		}
		// Release before the old 500ms settle window would have elapsed: the
		// capture must save on the key-up now.
		if holding && !released && time.Since(holdStart) >= 300*time.Millisecond {
			releaseAll()
			released = true
		}
		time.Sleep(10 * time.Millisecond)
	}
	endHotkeyCapture()
	if !released {
		releaseAll()
		released = true
	}
	// Let the injected key-up events reach the hook before the window goes.
	for i := 0; i < 5; i++ {
		pump()
		time.Sleep(20 * time.Millisecond)
	}

	if !finishedSeen {
		fmt.Println("hotkey selftest: timed out waiting for a chord")
		pDestroyWindow.Call(r)
		return 1
	}

	fmt.Printf("hotkey selftest: captured=%v combo=%q label=%q\n", gotOK, gotCombo, gotLabel)
	fmt.Printf("hotkey selftest: progress labels=%v\n", labels)
	pDestroyWindow.Call(r)

	if !gotOK {
		fmt.Println("hotkey selftest: FAIL - no chord captured")
		return 1
	}
	if want := comboFromKeys(false, false, false, false, numpadRange(digits)); gotCombo != want {
		fmt.Printf("hotkey selftest: FAIL - want %q\n", want)
		return 1
	}
	fmt.Println("hotkey selftest: ok")
	return 0
}

func numpadRange(n int) []int {
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, 0x60+i)
	}
	return out
}
