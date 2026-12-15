//go:build windows

package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// uiLog is called while stateDir is creating and tightening the directory.
// Calling stateDir from there re-entered stateDirOnce and killed the process
// with "all goroutines are asleep - deadlock".
func TestUILogDuringStateDirResolutionDoesNotDeadlock(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", "")
	t.Setenv("AppData", filepath.Join(t.TempDir(), "appdata"))
	stateDirOnce = sync.Once{}
	stateDirPath = ""
	oldHarden := hardenFn
	t.Cleanup(func() {
		hardenFn = oldHarden
		stateDirOnce = sync.Once{}
		stateDirPath = ""
	})
	hardenFn = func(string) { uiLog("harden in progress") }

	dir := stateDir()
	want := filepath.Join(os.Getenv("AppData"), arenaStateDirName())
	if dir != want {
		t.Fatalf("stateDir() = %q, want %q", dir, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "ui.log")); err != nil {
		t.Fatalf("ui.log was not written during state dir resolution: %v", err)
	}
}
