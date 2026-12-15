//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// createNoWindow keeps a console child from allocating one of its own.
//
// ghgit is built as a GUI-subsystem program, so when it starts icacls or the
// bundled git, Windows gives the child a brand new console window - and because
// this process has no console to inherit, the child's window is created, shown
// and destroyed every single time. That is the flash of a window per child
// process, and on a double-click it is what makes one launch look like several.
const createNoWindow = 0x08000000

func hideChildWindow(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNoWindow
	if len(cmd.Args) > 0 {
		uiLog("child: %s", cmd.Args[0])
	}
}
