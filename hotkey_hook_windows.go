//go:build windows

package main

import (
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// The approval gate installs a low-level keyboard hook only while it waits for
// the shortcut. The hook sees the whole chord as it happens instead of relying
// on a sampler that can miss a quick press. It is removed as soon as the gate
// closes. The shortcut configuration page still uses the timer sampler.
var (
	pHotkeyHookSetWindowsHookExW   = user32.NewProc("SetWindowsHookExW")
	pHotkeyHookUnhookWindowsHookEx = user32.NewProc("UnhookWindowsHookEx")
	pHotkeyHookCallNextHookEx      = user32.NewProc("CallNextHookEx")
	pHotkeyHookMsgWaitForMultiples = user32.NewProc("MsgWaitForMultipleObjects")
	pHotkeyHookCreateEventW        = kernel32.NewProc("CreateEventW")
	pHotkeyHookSetEvent            = kernel32.NewProc("SetEvent")
	pHotkeyHookRtlMoveMemory       = kernel32.NewProc("RtlMoveMemory")
)

const (
	hotkeyHookKeyboardLL   = 13
	hotkeyHookWMKeyDown    = 0x0100
	hotkeyHookWMKeyUp      = 0x0101
	hotkeyHookWMSysKeyDown = 0x0104
	hotkeyHookWMSysKeyUp   = 0x0105
	hotkeyHookPMRemove     = 0x0001
	hotkeyHookQSAllInput   = 0x04FF
	hotkeyHookWaitFailed   = 0xFFFFFFFF
	// MsgWaitForMultipleObjects only wakes for messages in this thread's queue.
	// Input for another process still has to reach the low-level hook callback,
	// which only runs while this thread pumps messages. Keep the waits short and
	// pump between them.
	hotkeyHookWaitSliceMS = 20
)

var (
	hotkeyHookTarget       string
	hotkeyHookEvent        syscall.Handle
	hotkeyHookMatched      bool
	hotkeyHookHeld         [256]bool
	hotkeyHookIgnore       [256]bool
	hotkeyHookGenericCtrl  bool
	hotkeyHookGenericAlt   bool
	hotkeyHookGenericShift bool
	hotkeyHookProc         = syscall.NewCallback(hotkeyHookCallback)
)

// waitForApprovalHotkey waits for the hashed shortcut. The hook is the normal
// path. If this process cannot install one, fall back to the older sampler so
// approval still works instead of making the gate unusable.
func waitForApprovalHotkey(target string, timeout time.Duration) bool {
	matched, hookInstalled := waitForApprovalHook(target, timeout)
	if hookInstalled {
		return matched
	}
	return pollHotkey(target, timeout)
}

// waitForApprovalHook installs the hook on this OS thread and pumps its message
// queue until a match or the deadline. The second result is false only when the
// hook could not be installed; a timeout with an installed hook returns
// (false, true) so the caller does not spend the whole timeout twice.
func waitForApprovalHook(target string, timeout time.Duration) (matched, hookInstalled bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	rawEvent, _, _ := pHotkeyHookCreateEventW.Call(0, 0, 0, 0)
	if rawEvent == 0 {
		return false, false
	}
	event := syscall.Handle(rawEvent)
	defer syscall.CloseHandle(event)

	hotkeyHookTarget = target
	hotkeyHookEvent = event
	hotkeyHookMatched = false
	hotkeyHookGenericCtrl = false
	hotkeyHookGenericAlt = false
	hotkeyHookGenericShift = false
	// Keys already down when the wait starts do not count. They stay ignored
	// until released, so leaning on a key while the gate opens cannot complete
	// the shortcut for the person.
	var ignore [256]bool
	for vk := 1; vk < 255; vk++ {
		switch vk {
		case vkLContrl, vkRContrl, vkLMenu, vkRMenu, vkLShift, vkRShift, vkLWin, vkRWin:
			ignore[vk] = keyDown(vk)
		case vkShift, vkControl, vkMenu:
			// The low-level hook reports the left/right modifier virtual keys.
			// Generic modifier bits are handled separately so they cannot stick.
		default:
			if !isMouseButton(vk) {
				ignore[vk] = keyDown(vk)
			}
		}
	}
	hotkeyHookIgnore = ignore
	hotkeyHookHeld = [256]bool{}

	hook, _, _ := pHotkeyHookSetWindowsHookExW.Call(hotkeyHookKeyboardLL, hotkeyHookProc, 0, 0)
	if hook == 0 {
		instance, _, _ := pGetModuleHandleW.Call(0)
		hook, _, _ = pHotkeyHookSetWindowsHookExW.Call(hotkeyHookKeyboardLL, hotkeyHookProc, instance, 0)
	}
	if hook == 0 {
		return false, false
	}
	defer func() {
		pHotkeyHookUnhookWindowsHookEx.Call(hook)
		hotkeyHookEvent = 0
	}()

	deadline := time.Now().Add(timeout)
	var msg msgW
	for {
		for {
			r, _, _ := pPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, hotkeyHookPMRemove)
			if r == 0 {
				break
			}
			pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
		if hotkeyHookMatched {
			return true, true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false, true
		}
		ms := uint32(remaining / time.Millisecond)
		if ms == 0 {
			ms = 1
		}
		if ms > hotkeyHookWaitSliceMS {
			ms = hotkeyHookWaitSliceMS
		}
		r, _, _ := pHotkeyHookMsgWaitForMultiples.Call(1, uintptr(unsafe.Pointer(&event)), 0, uintptr(ms), hotkeyHookQSAllInput)
		if r == 0 {
			return true, true
		}
		if r == hotkeyHookWaitFailed {
			return false, true
		}
		// WAIT_TIMEOUT just means this short slice ended. Pump again so a
		// low-level hook callback can run even when the key went to another
		// process and nothing was queued in this thread's own message queue.
		// WAIT_OBJECT_0+1 means input is queued; the next pump services it.
	}
}

func hotkeyHookCallback(nCode, wParam, lParam uintptr) uintptr {
	if int32(nCode) >= 0 && lParam != 0 {
		var vkCode uint32
		pHotkeyHookRtlMoveMemory.Call(uintptr(unsafe.Pointer(&vkCode)), lParam, 4)
		vk := int(vkCode)
		down := wParam == hotkeyHookWMKeyDown || wParam == hotkeyHookWMSysKeyDown
		up := wParam == hotkeyHookWMKeyUp || wParam == hotkeyHookWMSysKeyUp
		if (down || up) && vk > 0 && vk < 256 {
			switch vk {
			case vkControl:
				hotkeyHookGenericCtrl = down
				if up {
					// If a generic release is reported, the matching left/right
					// state cannot be trusted anymore. Clear both so it cannot stick.
					hotkeyHookHeld[vkLContrl] = false
					hotkeyHookHeld[vkRContrl] = false
					hotkeyHookIgnore[vkLContrl] = false
					hotkeyHookIgnore[vkRContrl] = false
				}
			case vkMenu:
				hotkeyHookGenericAlt = down
				if up {
					hotkeyHookHeld[vkLMenu] = false
					hotkeyHookHeld[vkRMenu] = false
					hotkeyHookIgnore[vkLMenu] = false
					hotkeyHookIgnore[vkRMenu] = false
				}
			case vkShift:
				hotkeyHookGenericShift = down
				if up {
					hotkeyHookHeld[vkLShift] = false
					hotkeyHookHeld[vkRShift] = false
					hotkeyHookIgnore[vkLShift] = false
					hotkeyHookIgnore[vkRShift] = false
				}
			default:
				if up {
					hotkeyHookIgnore[vk] = false
					hotkeyHookHeld[vk] = false
				} else if !hotkeyHookIgnore[vk] {
					hotkeyHookHeld[vk] = true
				}
			}
			if !hotkeyHookMatched {
				c := chordFromHeld(&hotkeyHookHeld)
				if !c.empty() && hashCombo(c.combo()) == hotkeyHookTarget {
					hotkeyHookMatched = true
					if hotkeyHookEvent != 0 {
						pHotkeyHookSetEvent.Call(uintptr(hotkeyHookEvent))
					}
				}
			}
		}
	}
	result, _, _ := pHotkeyHookCallNextHookEx.Call(0, nCode, wParam, lParam)
	return result
}

func chordFromHeld(held *[256]bool) chordState {
	var c chordState
	c.ctrl = hotkeyHookGenericCtrl || held[vkLContrl] || held[vkRContrl]
	c.alt = hotkeyHookGenericAlt || held[vkLMenu] || held[vkRMenu]
	c.shift = hotkeyHookGenericShift || held[vkLShift] || held[vkRShift]
	c.win = held[vkLWin] || held[vkRWin]
	for vk := 1; vk < 255; vk++ {
		if isModifier(vk) || isMouseButton(vk) {
			continue
		}
		if held[vk] {
			c.keys = append(c.keys, vk)
		}
	}
	return c
}
