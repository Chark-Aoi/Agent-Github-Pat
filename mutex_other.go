//go:build !windows

package main

import "time"

// Non-Windows builds have no gate and no Windows mutex. The lock is a no-op so
// the vault code still compiles for tests and cross-platform checks.
func acquireStateMutex(kind string, timeout time.Duration) (func(), error) {
	return func() {}, nil
}
