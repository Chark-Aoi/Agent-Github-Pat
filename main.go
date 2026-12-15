package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

const wrapperVersion = "0.3.0"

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
		fmt.Fprintln(os.Stderr, L("ghgit "+versionString()+" - 受管的 git", "ghgit "+versionString()+" - managed git"))
		fmt.Fprintln(os.Stderr, L("  ghgit token config                         打开令牌配置页", "  ghgit token config                     open the token configuration page"))
		fmt.Fprintln(os.Stderr, L("  ghgit token init [--mode dpapi|passphrase]  从标准输入保存令牌", "  ghgit token init [--mode dpapi|passphrase]  store a token from stdin"))
		fmt.Fprintln(os.Stderr, L("  ghgit token status                         查看已存令牌的信息", "  ghgit token status                     show stored token metadata"))
		fmt.Fprintln(os.Stderr, L("  ghgit token whoami                         向 GitHub 校验令牌", "  ghgit token whoami                     validate the token with GitHub"))
		fmt.Fprintln(os.Stderr, L("  ghgit token lock | unlock                  锁定或重新打开令牌库", "  ghgit token lock | unlock              seal or reopen the vault"))
		fmt.Fprintln(os.Stderr, L("  ghgit token forget                         删除已存的令牌", "  ghgit token forget                     delete the stored token"))
		fmt.Fprintln(os.Stderr, L("  ghgit <git 命令> [参数...]                 用随附的 git 执行命令", "  ghgit <git command> [args...]          run git with the bundled tree"))
		os.Exit(2)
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
		fmt.Fprintf(os.Stderr, "ghgit: %s\n", lockSummary(reason))
		os.Exit(7)
	}

	// Local operations are not gated. They cannot reach the cloud, and the
	// point of this program is the credential, not protecting the working tree.

	// Anything that talks to a remote with write intent needs the credential,
	// so it goes through the decoy gate first and the real token only reaches
	// the clipboard after the chord.
	if cls.Tier == TierRemoteWrite {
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

		// Routine cloud writes go straight through with the token: blocking
		// every push would make the tool unusable and teach people to bypass
		// it. The chord is reserved for the operations that cannot be undone
		// from GitHub's side.
		tok := ""
		if cls.Danger {
			var ok bool
			tok, ok = gateToken(approvalSummary(cls, args))
			if !ok {
				entry.Decision = "deny-no-approval"
				writeAudit(entry)
				fmt.Fprintln(os.Stderr, L("ghgit: 已拒绝 - 未放行（没按快捷键，或使用了诱饵令牌）", "ghgit: denied - not released (chord not pressed or decoy used)"))
				os.Exit(6)
			}
			entry.Approved = true
		} else {
			var err error
			tok, err = currentToken()
			if err != nil {
				entry.Decision = "deny-no-token"
				writeAudit(entry)
				fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
				os.Exit(4)
			}
		}
		entry.Decision = "allow"
		entry.Fp = fingerprint(tok)
		writeAudit(entry)
		os.Exit(runGitWithToken(root, args, tok))
	}

	entry.Decision = "allow"
	writeAudit(entry)
	os.Exit(runGit(root, args))
}
