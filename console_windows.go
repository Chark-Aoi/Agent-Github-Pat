//go:build windows

package main

// The exe is built as a GUI-subsystem program so double-clicking it does not
// flash a console window. That costs nothing when it is started from a shell:
// a GUI-subsystem process launched from cmd.exe or a terminal still inherits
// that console's handles, so writes to stdout and stderr land where they should.
// Only a launch from Explorer or a shortcut has no handles at all - and that is
// exactly the gesture that should open the configuration page.

const (
	stdOutputHandle = ^uintptr(11)
	stdErrorHandle  = ^uintptr(12)
	invalidHandle   = ^uintptr(0)
)

var pGetStdHandle = kernel32.NewProc("GetStdHandle")

func handleValid(h uintptr) bool {
	return h != 0 && h != invalidHandle
}

// launchedFromDesktop is true only for a double-click: neither standard handle
// exists, so there is nowhere for output to go and nothing to run a git command
// against.
func launchedFromDesktop() bool {
	out, _, _ := pGetStdHandle.Call(stdOutputHandle)
	if handleValid(out) {
		return false
	}
	errh, _, _ := pGetStdHandle.Call(stdErrorHandle)
	return !handleValid(errh)
}
