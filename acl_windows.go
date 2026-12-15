//go:build windows

package main

import (
	"os"
	"os/exec"
	"os/user"
)

// hardenPath removes inherited ACEs from a file or directory and leaves full
// control to the current account only. On Windows Go's os.Chmod cannot express
// this, so it goes through icacls.
//
// Failure is not fatal: a vault that cannot be tightened is still encrypted, and
// refusing to start would be worse than running with a looser ACL.
func hardenPath(p string) {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return
	}
	cmd := exec.Command("icacls", p, "/inheritance:r", "/grant:r", u.Username+":F")
	hideChildWindow(cmd)
	_ = cmd.Run()
}

// hardenFile is hardenPath for a file, with the same best-effort contract.
func hardenFile(p string) { hardenPath(p) }

var _ = os.Getpid
