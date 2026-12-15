//go:build !windows

package main

// The gate needs a clipboard and Windows key state, so off Windows it refuses.
// Failing closed is the only safe default: a build that silently allowed cloud
// writes would be a hole nobody notices.

func gateToken(summary, taskName string) (string, bool) { return "", false }
