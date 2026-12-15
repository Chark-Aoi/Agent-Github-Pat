//go:build !windows

package main

import "os"

// hardenPath is a no-op outside Windows; the 0600 mode already applies there.
func hardenPath(p string) { _ = os.Chmod(p, 0o600) }

func hardenFile(p string) { hardenPath(p) }
