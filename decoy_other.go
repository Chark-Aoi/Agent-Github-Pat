//go:build !windows

package main

import "fmt"

func setClipboard(s string) error { return fmt.Errorf("clipboard is Windows-only") }

func decoyToken() (string, error) { return newApprovalKey() }

func isDecoy(tok string) bool { return false }

func tripLock(reason string) {}

func offerDecoy(what string) (string, bool) {
	fmt.Printf("%s", LF("ghgit: 你要执行的操作需要用户批准：%s\nghgit: 剪贴板仅支持 Windows，无法提供审批密钥。\n", "ghgit: the operation you are about to run needs the user's approval: %s\nghgit: clipboard is Windows-only, so no approval key can be offered.\n", what))
	return "", false
}
