package main

import "strings"

// configKeyGuard blocks -c / --config-env keys that would let a caller take over
// the process: re-enable a credential store, run an arbitrary program, redirect
// the transport, or pull in another config file.
//
// Keys not listed here (user.name, core.autocrlf, ...) pass through.
func configKeyGuard(key string) (reason string, bad bool) {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return L("配置键为空", "empty config key"), true
	}

	// exact / prefix families
	prefixes := []struct{ p, zh, en string }{
		{"credential.", "凭据助手覆盖", "credential helper override"},
		{"include.", "配置包含", "config include"},
		{"includeif.", "条件配置包含", "conditional config include"},
		{"core.sshcommand", "ssh 命令覆盖", "ssh command override"},
		{"core.hookspath", "hooks 路径覆盖", "hooks path override"},
		{"core.pager", "分页器覆盖", "pager override"},
		{"core.editor", "编辑器覆盖", "editor override"},
		{"core.askpass", "askpass 覆盖", "askpass override"},
		{"core.gitproxy", "代理命令覆盖", "proxy command override"},
		{"core.fsmonitor", "fsmonitor 命令覆盖", "fsmonitor command override"},
		{"core.alternaterefscommand", "alternate refs 命令覆盖", "alternate refs command override"},
		{"core.worktree", "worktree 覆盖", "worktree override"},
		{"http.", "http 传输覆盖", "http transport override"},
		{"filter.", "filter 驱动", "filter driver"},
		{"diff.", "diff 驱动", "diff driver"},
		{"merge.", "merge 驱动", "merge driver"},
		{"gpg.", "gpg 程序覆盖", "gpg program override"},
		{"alias.", "别名展开", "alias expansion"},
		{"protocol.", "协议开关", "protocol allowance"},
		{"uploadpack.", "upload-pack 覆盖", "upload-pack override"},
		{"receivepack.", "receive-pack 覆盖", "receive-pack override"},
		{"tar.", "tar 命令覆盖", "tar command override"},
		{"interactive.", "interactive 过滤器", "interactive filter"},
		{"sequence.", "sequence 编辑器", "sequence editor"},
		{"submodule.", "submodule 命令覆盖", "submodule command override"},
		{"remote.", "remote 传输覆盖", "remote transport override"},
		{"url.", "url 重写", "url rewrite"},
	}
	for _, e := range prefixes {
		if strings.HasPrefix(k, e.p) {
			return L(e.zh, e.en) + ": " + k, true
		}
	}

	// exact keys
	switch k {
	case "gpg.program", "ssh.variant", "user.signingkey", "commit.gpgsign":
		// commit.gpgsign is harmless; signing key only matters with gpg enabled
		if k == "commit.gpgsign" {
			return "", false
		}
		return L("签名／SSH 覆盖：", "signing/ssh override: ") + k, true
	}
	return "", false
}

// checkGlobalOverrides inspects the global options that precede the subcommand
// and rejects the ones that change what program actually runs.
func checkGlobalOverrides(args []string) (reason string, bad bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			break // reached the subcommand
		}

		name := a
		val := ""
		if j := strings.IndexByte(a, '='); j >= 0 {
			name = a[:j]
			val = a[j+1:]
		}

		switch name {
		case "-c":
			if val == "" {
				if i+1 >= len(args) {
					return L("-c 缺少取值", "-c without value"), true
				}
				i++
				val = args[i]
			}
			kv := val
			if eq := strings.IndexByte(kv, '='); eq >= 0 {
				kv = kv[:eq]
			}
			if why, b := configKeyGuard(kv); b {
				return why, true
			}

		case "--config-env":
			if val == "" {
				if i+1 >= len(args) {
					return L("--config-env 缺少取值", "--config-env without value"), true
				}
				i++
				val = args[i]
			}
			kv := val
			if eq := strings.IndexByte(kv, '='); eq >= 0 {
				kv = kv[:eq]
			}
			if why, b := configKeyGuard(kv); b {
				return L("config-env ", "config-env ") + why, true
			}

		case "--exec-path":
			return L("覆盖 --exec-path", "--exec-path override"), true

		case "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--attr-source":
			if val == "" {
				i++ // skip its value
			}
		}
	}
	return "", false
}
