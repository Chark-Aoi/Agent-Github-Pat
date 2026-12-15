//go:build !windows

package main

// Off Windows there is no window to fall back to, so the no-argument path is
// always the usage text.

func launchedFromDesktop() bool { return false }
