//go:build !windows

package main

import "fmt"

func setClipboard(s string) error { return fmt.Errorf("clipboard is Windows-only") }

func decoyToken() (string, error) { return "github_pat_DECOY_unsupported", nil }

func isDecoy(tok string) bool { return false }

func tripLock(reason string) {}

func offerDecoy(what string) (string, bool) {
	fmt.Printf("%s", LF("ghgit: %s 需要令牌；诱饵剪贴板仅支持 Windows\n", "ghgit: %s needs a token; the decoy clipboard is Windows-only\n", what))
	return "", false
}
