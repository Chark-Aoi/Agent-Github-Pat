package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// The window flashing open and shut on a double-click was not the window: it was
// a child process getting a console of its own. Every one of those came from a
// path that resolves the state directory, and resolving it for a directory that
// does not exist yet tightens the ACL by spawning icacls. This pins down that
// the default location is resolved once, no matter how often it is asked for.
func TestStateDirResolvesOnce(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", "")
	stateDirOnce = sync.Once{}
	stateDirPath = ""
	hardenCalls = 0
	hardenFn = func(string) { hardenCalls++ }
	t.Cleanup(func() { hardenFn = hardenPath })

	first := stateDir()
	for i := 0; i < 20; i++ {
		if got := stateDir(); got != first {
			t.Fatalf("stateDir() changed from %q to %q", first, got)
		}
	}
	if hardenCalls > 1 {
		t.Fatalf("ACL tightened %d times, want at most 1 - each extra one is a child process and a console window", hardenCalls)
	}
}

// An override must be honoured every time, because tests set one per case.
func TestStateDirHonoursTheOverride(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("GHTB_STATE_DIR", dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hardenFn = func(string) { t.Error("ACL tightened for a directory that already exists") }
	t.Cleanup(func() { hardenFn = hardenPath })

	if got := stateDir(); got != dir {
		t.Fatalf("stateDir() = %q, want %q", got, dir)
	}
}
