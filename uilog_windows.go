//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A GUI-subsystem process has no console, so a Go panic or an early exit leaves
// no trace at all - the window simply disappears. Everything the page does that
// could end the process is written here instead, and stderr is redirected into
// the same file so runtime panics land next to it.

var uiLogMu sync.Mutex

// uiLogPath deliberately does not call stateDir. uiLog is reached from
// hideChildWindow while stateDir itself is tightening the directory's ACL, and
// re-entering stateDir there deadlocked on stateDirOnce.
func uiLogPath() string {
	dir := os.Getenv("GHTB_STATE_DIR")
	if dir == "" {
		dir = stateDirLocation()
	}
	if dir == "" {
		return filepath.Join(os.TempDir(), "ghgit-ui.log")
	}
	return filepath.Join(dir, "ui.log")
}

func uiLog(format string, a ...any) {
	uiLogMu.Lock()
	defer uiLogMu.Unlock()
	f, err := os.OpenFile(uiLogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\n", time.Now().Format("2006-01-02 15:04:05.000"), fmt.Sprintf(format, a...))
}

// captureStderr points the process's error stream at the log file. Called only
// for a desktop launch, where the inherited handle is invalid and any panic text
// would otherwise be discarded.
func captureStderr() {
	dir := stateDir()
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	f, err := os.OpenFile(filepath.Join(dir, "ui.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	os.Stderr = f
}
