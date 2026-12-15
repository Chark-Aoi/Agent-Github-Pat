//go:build windows

package main

import "syscall"

// One handle to user32 for every file that needs it. kernel32 already lives in
// dpapi_windows.go.
var user32 = syscall.NewLazyDLL("user32.dll")

// gdi32 is only needed for one stock object: the standard dialog font. Without
// it every control falls back to the ancient bitmap system font, which is what
// makes a Win32 window look like it was written in 1995.
var gdi32 = syscall.NewLazyDLL("gdi32.dll")
