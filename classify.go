package main

import "strings"

type Tier int

const (
	TierLocalRead Tier = iota
	TierRemoteRead
	TierLocalWrite
	TierRemoteWrite
	TierForbidden
)

func (t Tier) String() string {
	switch t {
	case TierLocalRead:
		return "local-read"
	case TierRemoteRead:
		return "remote-read"
	case TierLocalWrite:
		return "local-write"
	case TierRemoteWrite:
		return "remote-write"
	default:
		return "forbidden"
	}
}

type Classification struct {
	Tier   Tier
	Reason string
	Danger bool
	// NeedsToken marks an operation that hands the credential to git. Every
	// push does, even a routine one: the gate is about the credential, not
	// about whether the branch happens to be protected.
	NeedsToken bool
}

var globalOptsWithValue = map[string]bool{
	"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
	"--namespace": true, "--exec-path": true, "--config-env": true,
	"--super-prefix": true, "--attr-source": true,
}

func subcommandIndex(args []string) (int, string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return i + 1, args[i+1]
			}
			return -1, ""
		}
		if !strings.HasPrefix(a, "-") {
			return i, a
		}
		name := a
		hasEq := false
		if j := strings.IndexByte(a, '='); j >= 0 {
			name = a[:j]
			hasEq = true
		}
		if globalOptsWithValue[name] && !hasEq {
			i++
		}
	}
	return -1, ""
}

var readOnlyCmds = map[string]bool{
	"status": true, "log": true, "diff": true, "show": true, "blame": true,
	"ls-files": true, "ls-tree": true, "rev-parse": true, "rev-list": true,
	"describe": true, "shortlog": true, "whatchanged": true, "grep": true,
	"cat-file": true, "for-each-ref": true, "show-ref": true, "merge-base": true,
	"name-rev": true, "count-objects": true, "fsck": true, "help": true,
	"version": true, "var": true, "check-ignore": true, "check-attr": true,
	"diff-tree": true, "diff-files": true, "diff-index": true, "range-diff": true,
}

var remoteReadCmds = map[string]bool{
	"ls-remote": true, "fetch": true, "clone": true, "pull": true, "archive": true,
}

var localWriteCmds = map[string]bool{
	"add": true, "rm": true, "mv": true, "commit": true, "checkout": true,
	"switch": true, "restore": true, "reset": true, "merge": true, "rebase": true,
	"cherry-pick": true, "revert": true, "clean": true, "gc": true, "prune": true,
	"init": true, "apply": true, "am": true, "filter-branch": true,
	"update-ref": true,
}

func hasAny(args []string, needles ...string) bool {
	for _, a := range args {
		lower := strings.ToLower(a)
		for _, n := range needles {
			if lower == n || strings.HasPrefix(lower, n+"=") {
				return true
			}
		}
	}
	return false
}

// protectedBranches are the refs a rewrite would be visible to everyone on.
// Danger records that kind of mistake for the audit entry and the prompt; it no
// longer decides whether the push is gated. Every push is.
var protectedBranches = map[string]bool{
	"main": true, "master": true, "trunk": true, "develop": true, "release": true,
}

func protectedBranch(name string) bool {
	name = strings.TrimPrefix(name, "refs/heads/")
	name = strings.TrimPrefix(name, "heads/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return protectedBranches[strings.ToLower(name)]
}

// pushTarget guesses which branch a push would update, so the audit entry can
// tell a scratch branch from the default one. It is deliberately conservative:
// when the destination cannot be worked out it returns "" and Danger stays
// false, but the push is still gated.
func pushTarget(rest []string) string {
	var positional []string
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) == 0 {
		// "git push" with no refspec pushes the current branch to its upstream,
		// which is exactly the case worth pausing on. Report the default name so
		// it is treated as protected; a scratch branch push always names itself.
		return "main"
	}
	if len(positional) == 1 {
		// Only a remote was named: same as above, the upstream decides.
		return "main"
	}
	refspec := positional[len(positional)-1]
	if i := strings.LastIndex(refspec, ":"); i >= 0 {
		refspec = refspec[i+1:]
	}
	return refspec
}

func classify(args []string) Classification {
	idx, sub := subcommandIndex(args)

	if idx < 0 {
		if hasAny(args, "--version", "-v", "--help", "-h") {
			return Classification{Tier: TierLocalRead, Reason: L("版本/帮助", "version/help")}
		}
		return Classification{Tier: TierForbidden, Reason: L("无法识别子命令", "no subcommand recognized")}
	}

	rest := args[idx+1:]
	joined := strings.ToLower(strings.Join(args, " "))

	if why, bad := checkGlobalOverrides(args); bad {
		return Classification{Tier: TierForbidden, Reason: why}
	}

	if hasAny(args, "--upload-pack", "--receive-pack", "--exec") || strings.Contains(joined, "ext::") {
		return Classification{Tier: TierForbidden, Reason: L("远程 helper／exec 参数", "remote helper / exec parameter")}
	}
	if strings.Contains(joined, "hookspath") {
		return Classification{Tier: TierForbidden, Reason: L("试图覆盖 hooks 路径", "attempt to override hooks path")}
	}

	switch {
	case readOnlyCmds[sub]:
		return Classification{Tier: TierLocalRead, Reason: L("只读命令", "read-only command")}

	case remoteReadCmds[sub]:
		return Classification{Tier: TierRemoteRead, Reason: L("远程读取", "remote read")}

	case sub == "push":
		if hasAny(rest, "--force", "-f", "--delete", "-d", "--mirror", "--prune", "--force-with-lease") {
			return Classification{Tier: TierRemoteWrite, Reason: L("强推／删除远程引用", "force push / remote delete"), Danger: true, NeedsToken: true}
		}
		if target := pushTarget(rest); protectedBranch(target) {
			return Classification{Tier: TierRemoteWrite, Reason: L("推送分支 "+target, "push to "+target), Danger: true, NeedsToken: true}
		}
		return Classification{Tier: TierRemoteWrite, Reason: L("推送", "push"), NeedsToken: true}

	case sub == "remote":
		if len(rest) == 0 || hasAny(rest, "-v", "--verbose", "show", "get-url") {
			return Classification{Tier: TierLocalRead, Reason: L("查看远程配置", "inspect remotes")}
		}
		return Classification{Tier: TierRemoteWrite, Reason: L("修改远程配置", "modify remote config")}

	case sub == "branch":
		if len(rest) == 0 || hasAny(rest, "-l", "--list", "-a", "--all", "-r", "--remotes", "-v", "--verbose", "--show-current", "--contains", "--merged") {
			return Classification{Tier: TierLocalRead, Reason: L("列出分支", "list branches")}
		}
		if hasAny(rest, "-D", "-d", "--delete") {
			return Classification{Tier: TierLocalWrite, Reason: L("删除分支", "delete branch"), Danger: true}
		}
		return Classification{Tier: TierLocalWrite, Reason: L("修改分支", "modify branch")}

	case sub == "tag":
		if len(rest) == 0 || hasAny(rest, "-l", "--list", "-n", "--contains", "--merged") {
			return Classification{Tier: TierLocalRead, Reason: L("列出标签", "list tags")}
		}
		if hasAny(rest, "-d", "--delete") {
			return Classification{Tier: TierLocalWrite, Reason: L("删除标签", "delete tag"), Danger: true}
		}
		return Classification{Tier: TierLocalWrite, Reason: L("创建标签", "create tag")}

	case sub == "config":
		if hasAny(rest, "--get", "--get-all", "--get-regexp", "--list", "-l") {
			return Classification{Tier: TierLocalRead, Reason: L("读取配置", "read config")}
		}
		return Classification{Tier: TierLocalWrite, Reason: L("修改配置", "modify config"), Danger: hasAny(rest, "--global", "--system")}

	case sub == "reflog" || sub == "notes" || sub == "worktree" || sub == "submodule" || sub == "bisect" || sub == "stash":
		if len(rest) == 0 || hasAny(rest, "list", "show", "status", "--list", "log") {
			return Classification{Tier: TierLocalRead, Reason: L("查看 "+sub, "inspect "+sub)}
		}
		return Classification{Tier: TierLocalWrite, Reason: L("修改 "+sub, "modify "+sub)}

	case localWriteCmds[sub]:
		danger := false
		switch sub {
		case "reset":
			danger = hasAny(rest, "--hard", "--merge", "--keep")
		case "clean":
			danger = hasAny(rest, "-f", "--force", "-x", "-X", "-d")
		case "checkout", "restore":
			danger = hasAny(rest, "--", "-f", "--force")
		case "filter-branch", "update-ref":
			danger = true
		}
		return Classification{Tier: TierLocalWrite, Reason: L("本地写入", "local write"), Danger: danger}
	}

	return Classification{Tier: TierForbidden, Reason: L("未登记的子命令："+sub, "unregistered subcommand: "+sub)}
}
