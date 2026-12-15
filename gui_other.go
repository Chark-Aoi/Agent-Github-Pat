//go:build !windows

package main

import "fmt"

func openConfigWindow() int {
	fmt.Println(L("配置页只支持 Windows；可以用 ghgit token init 保存令牌", "the config page needs Windows; use 'ghgit token init' to store a token"))
	return 1
}
