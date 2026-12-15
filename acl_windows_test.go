//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHardenPathKeepsNewFilesAccessible(t *testing.T) {
	dir := t.TempDir()
	hardenPath(dir)

	if err := os.WriteFile(filepath.Join(dir, "new.log"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write new file: %v", err)
	}
	if _, err := os.ReadFile(filepath.Join(dir, "new.log")); err != nil {
		t.Fatalf("file created after hardening is unreadable: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "new.log")); err != nil {
		t.Fatalf("file created after hardening cannot be removed: %v", err)
	}
}

func TestHardenPathKeepsExistingFilesAccessible(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.log")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatalf("write existing file: %v", err)
	}

	hardenPath(dir)

	if _, err := os.ReadFile(existing); err != nil {
		t.Fatalf("file created before hardening became unreadable: %v", err)
	}
	if err := os.Remove(existing); err != nil {
		t.Fatalf("file created before hardening cannot be removed: %v", err)
	}
}
