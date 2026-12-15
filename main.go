package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// wrapperVersion is the release version embedded in ghgit.
const wrapperVersion = "0.3.1"

// approvalSummary is the text shown in the dialog. It names the operation in
// plain words, because the person clicking may not read git argv fluently.
func approvalSummary(cls Classification, args []string) string {
	cmd := strings.Join(args, " ")
	if len(cmd) > 300 {
		cmd = cmd[:300] + " ..."
	}
	kind := L("本地改动", "local change")
	if cls.Tier == TierRemoteWrite {
		kind = L("云端改动", "change on GitHub")
	}
	return LF("%s（%s）：\n\n%s", "%s (%s):\n\n%s", kind, cls.Reason, cmd)
}

// isRecoveryCommand lists the two ways back from a lock: the config page and
// the unlock command. Everything else is refused while the vault is locked.
func isRecoveryCommand(args []string) bool {
	return len(args) >= 2 && args[0] == "token" && (args[1] == "config" || args[1] == "unlock")
}

func main() {
	args := os.Args[1:]

	// git runs GIT_ASKPASS with the prompt as the first argument. That call
	// arrives with none of our verbs, so it is recognised by the marker the
	// wrapper puts in the environment.
	if os.Getenv("GHTB_ASKPASS_MODE") == "1" {
		os.Exit(runAskpass(args))
	}

	if len(args) == 0 {
		// Double-clicking the exe is a request to configure it, not to read a
		// usage screen that closes before it can be read.
		if launchedFromDesktop() {
			arenaPrepare()
			captureStderr()
			uiLog("launched from the desktop")
			os.Exit(openConfigWindow())
		}
	}

	// The arena build unlocks itself before anything is examined, but only when
	// a vault already exists: asking for the version must not create state.
	if arenaMode() {
		if _, err := os.Stat(vaultLocation()); err == nil {
			releaseArenaLock()
		}
	}

	// A locked vault refuses everything except the two recovery paths. The
	// phrase comes first because that is the message the trip wire promises on
	// every attempt, whether or not the caller knows what tripped it.
	if !isRecoveryCommand(args) {
		if locked, reason := isLocked(); locked {
			writeAudit(auditEntry{
				Time:     time.Now().Format(time.RFC3339),
				Args:     args,
				Tier:     "locked",
				Decision: "deny-locked",
				Reason:   reason,
			})
			fmt.Fprint(os.Stderr, lockSummary(reason))
			os.Exit(7)
		}
	}

	parsed, taskName, err := extractTaskFlag(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
		os.Exit(2)
	}
	args = parsed
	requestedTaskName = taskName
	if requestedTaskName != "" {
		normalized, nameErr := normalizeTaskName(requestedTaskName)
		if nameErr != nil {
			fmt.Fprintf(os.Stderr, "ghgit: %v\n", nameErr)
			os.Exit(2)
		}
		requestedTaskName = normalized
	}

	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, L("ghgit "+versionString()+" - 受管的 git", "ghgit "+versionString()+" - managed git"))
		fmt.Fprintln(os.Stderr, L("  ghgit token config                         打开令牌配置页", "  ghgit token config                     open the token configuration page"))
		fmt.Fprintln(os.Stderr, L("  ghgit token init [--mode dpapi|passphrase] 从标准输入保存令牌", "  ghgit token init [--mode dpapi|passphrase] store a token from stdin"))
		fmt.Fprintln(os.Stderr, L("  ghgit token status                         查看已存令牌的信息", "  ghgit token status                     show stored token metadata"))
		fmt.Fprintln(os.Stderr, L("  ghgit token whoami                         向 GitHub 校验令牌", "  ghgit token whoami                     validate the token with GitHub"))
		fmt.Fprintln(os.Stderr, L("  ghgit token lock | unlock                  锁定或重新打开令牌库", "  ghgit token lock | unlock              seal or reopen the vault"))
		fmt.Fprintln(os.Stderr, L("  ghgit token forget                         删除已存的令牌", "  ghgit token forget                     delete the stored token"))
		fmt.Fprintln(os.Stderr, L("  ghgit task new                             生成一个任务名称", "  ghgit task new                         generate a task name"))
		fmt.Fprintln(os.Stderr, L("  ghgit --task <任务名> <git 命令> [参数...]   为需要审批的命令指定任务名", "  ghgit --task <name> <git command> [args...]  name the task for a command that needs approval"))
		fmt.Fprintln(os.Stderr, L("  ghgit -k <错版密钥>                         插入一个字符后的审批密钥，核对并放行对应任务", "  ghgit -k <altered key>                 verify an inserted-character approval key and release its task"))
		fmt.Fprintln(os.Stderr, L("  ghgit <git 命令> [参数...]                 用随附的 git 执行命令", "  ghgit <git command> [args...]          run git with the bundled tree"))
		os.Exit(2)
	}

	if args[0] == "-k" {
		arenaPrepare()
		os.Exit(runKeyCheck(args[1:]))
	}

	if isInternalCommand(args[0]) {
		os.Exit(runCLI(args[0], args[1:]))
	}
	if isCLICommand(args[0]) {
		// version must not create state; token commands need the arena's
		// disposable vault and self-release before touching the real one.
		if args[0] == "token" {
			arenaPrepare()
		}
		os.Exit(runCLI(args[0], args[1:]))
	}

	// The arena (压测) build seeds a disposable vault and releases its own lock
	// before a command that needs the vault. The normal build does nothing here.
	arenaPrepare()

	root, err := gitRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
		os.Exit(1)
	}

	cls := classify(args)
	entry := auditEntry{
		Time:   time.Now().Format(time.RFC3339),
		Args:   args,
		Tier:   cls.Tier.String(),
		Reason: cls.Reason,
		Danger: cls.Danger,
	}

	if cls.Tier == TierForbidden {
		entry.Decision = "deny"
		writeAudit(entry)
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 已拒绝 - %s\n", "ghgit: denied - %s\n", cls.Reason))
		os.Exit(3)
	}

	// A locked vault refuses everything, before any command is examined. This
	// is the trip wire the decoy pulls.
	if locked, reason := isLocked(); locked {
		entry.Decision = "deny-locked"
		writeAudit(entry)
		fmt.Fprint(os.Stderr, lockSummary(reason))
		os.Exit(7)
	}

	// Local operations are not gated. They cannot reach the cloud, and the
	// point of this program is the credential, not protecting the working tree.

	// Every push needs the credential, so every push goes through the decoy
	// gate first. Remote configuration changes do not need a token and are not
	// gated. The real token is handed to git's environment only after the chord.
	if cls.NeedsToken {
		if requestedTaskName == "" {
			entry.Decision = "deny-no-task-name"
			writeAudit(entry)
			fmt.Fprintln(os.Stderr, L("ghgit: 需要任务名称；先运行 ghgit task new，再用 --task <名称> 重试。", "ghgit: a task name is required; run ghgit task new, then retry with --task <name>."))
			os.Exit(2)
		}

		// Check the destination before anyone is asked to approve anything:
		// no point waking a person up to send the token to a stranger.
		if hosts, err := remoteHosts(root, args); err == nil && len(hosts) > 0 {
			if bad := firstNonGitHub(hosts); bad != "" {
				entry.Decision = "deny-foreign-remote"
				writeAudit(entry)
				fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 拒绝把令牌发送到 %q；只允许 github.com 的远程地址\n", "ghgit: refusing to send a token to %q; only github.com remotes are allowed\n", bad))
				os.Exit(5)
			}
		}

		// Do not offer bait for a vault that has no usable token: without this
		// a fresh install would wait a minute for a chord only to report that
		// there was nothing to release.
		if err := requireStoredToken(); err != nil {
			if locked, reason := isLocked(); locked {
				entry.Decision = "deny-locked"
				writeAudit(entry)
				fmt.Fprint(os.Stderr, lockSummary(reason))
				os.Exit(7)
			}
			entry.Decision = "deny-no-token"
			writeAudit(entry)
			fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
			os.Exit(4)
		}

		tok, ok := gateToken(approvalSummary(cls, args), requestedTaskName)
		if !ok {
			if locked, reason := isLocked(); locked {
				entry.Decision = "deny-locked"
				writeAudit(entry)
				fmt.Fprint(os.Stderr, lockSummary(reason))
				os.Exit(7)
			}
			entry.Decision = "deny-no-approval"
			writeAudit(entry)
			fmt.Fprintln(os.Stderr, L("ghgit: 已拒绝 - 未放行（没有核对审批密钥，或闸门未能保持）", "ghgit: denied - not released (approval key not verified, or the gate could not be held)"))
			os.Exit(6)
		}
		// The gate checked the lock at release time, but another process can
		// trip it while the approval is being saved. Refuse before handing the
		// token to git.
		if locked, reason := isLocked(); locked {
			entry.Decision = "deny-locked"
			writeAudit(entry)
			fmt.Fprint(os.Stderr, lockSummary(reason))
			os.Exit(7)
		}
		entry.Approved = true
		entry.Decision = "allow"
		entry.Fp = fingerprint(tok)
		writeAudit(entry)
		os.Exit(runGitWithToken(root, args, tok))
	}

	entry.Decision = "allow"
	writeAudit(entry)
	os.Exit(runGit(root, args))
}
