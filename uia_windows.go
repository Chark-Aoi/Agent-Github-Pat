//go:build windows

package main

import (
	"runtime"
	"syscall"
	"unsafe"
)

// The approval gate asks UI Automation which control in a Chromium window has
// keyboard focus. Window classes cannot distinguish a web input from a button,
// and injecting into the wrong element would lose the one-time approval key.

var (
	uiaOle32            = syscall.NewLazyDLL("ole32.dll")
	uiaCoInitializeEx   = uiaOle32.NewProc("CoInitializeEx")
	uiaCoUninitialize   = uiaOle32.NewProc("CoUninitialize")
	uiaCoCreateInstance = uiaOle32.NewProc("CoCreateInstance")
)

type uiaGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	uiaCLSIDCUIAutomation = uiaGUID{0xff48dba4, 0x60ef, 0x4201, [8]byte{0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e}}
	uiaIIDIUIAutomation   = uiaGUID{0x30cbe57d, 0xd9d0, 0x452a, [8]byte{0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee}}
)

const (
	uiaCLSCTXInprocServer  = 1
	uiaCOINITMultithreaded = 0
	uiaRPCChangedMode      = uint32(0x80010106)
	uiaEditControlTypeID   = 50004
)

// uiaComObject is used only to read the vtable pointer and method slots of a
// native COM object. The array is large enough for the methods used here.
type uiaComObject struct {
	vtbl *[64]uintptr
}

// uiaCall invokes vtable method index on a COM object.
func uiaCall(obj unsafe.Pointer, index int, args ...uintptr) uintptr {
	o := (*uiaComObject)(obj)
	method := o.vtbl[index]
	callArgs := append([]uintptr{uintptr(obj)}, args...)
	r, _, _ := syscall.SyscallN(method, callArgs...)
	return r
}

func uiaRelease(obj unsafe.Pointer) {
	_ = uiaCall(obj, 2)
}

// uiaFocusedControl returns the focused element's control type and process.
// ok is false when COM or UI Automation could not be queried.
func uiaFocusedControl() (int32, uint32, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := uiaCoInitializeEx.Call(0, uiaCOINITMultithreaded)
	rc := int32(hr)
	if uint32(rc) == uiaRPCChangedMode {
		// COM is already initialized on this thread in another mode. Use it,
		// but do not call CoUninitialize because we did not add a reference.
	} else if rc < 0 {
		return 0, 0, false
	} else {
		defer uiaCoUninitialize.Call()
	}

	var ui unsafe.Pointer
	hr, _, _ = uiaCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&uiaCLSIDCUIAutomation)),
		0,
		uiaCLSCTXInprocServer,
		uintptr(unsafe.Pointer(&uiaIIDIUIAutomation)),
		uintptr(unsafe.Pointer(&ui)),
	)
	if int32(hr) < 0 || ui == nil {
		return 0, 0, false
	}
	defer uiaRelease(ui)

	var elem unsafe.Pointer
	hr = uiaCall(ui, 8, uintptr(unsafe.Pointer(&elem))) // IUIAutomation::GetFocusedElement
	if int32(hr) < 0 || elem == nil {
		return 0, 0, false
	}
	defer uiaRelease(elem)

	var controlType int32
	hr = uiaCall(elem, 21, uintptr(unsafe.Pointer(&controlType))) // get_CurrentControlType
	if int32(hr) < 0 {
		return 0, 0, false
	}
	var processID int32
	hr = uiaCall(elem, 20, uintptr(unsafe.Pointer(&processID))) // get_CurrentProcessId
	if int32(hr) < 0 || processID < 0 {
		return 0, 0, false
	}
	return controlType, uint32(processID), true
}

// uiaFocusedEditFor reports whether the focused UI Automation element is an
// edit control belonging to pid. known is false when UIA could not be queried,
// in which case the caller keeps its window-class fallback.
func uiaFocusedEditFor(pid uint32) (focused, known bool) {
	controlType, elementPID, ok := uiaFocusedControl()
	if !ok {
		return false, false
	}
	if elementPID != pid {
		return false, true
	}
	return controlType == uiaEditControlTypeID, true
}
