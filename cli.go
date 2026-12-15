package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

// isCLICommand reports whether args[0] belongs to the wrapper rather than git.
//
// Everything the user can type is namespaced under "token" so that real git
// subcommands keep working: "ghgit status" must run git status, not print the
// vault summary. Only "version" is a bare verb, and git has no such command.
func isCLICommand(a string) bool {
	switch a {
	case "version", "--gh-version", "token", "task":
		return true
	}
	return false
}

// isInternalCommand matches the hooks git and our own child processes call.
// They are gated by an environment marker so a person cannot invoke them by
// accident.
func isInternalCommand(a string) bool {
	switch a {
	case "askpass":
		return true
	}
	return false
}

// runCLI handles the wrapper's own verbs. Anything else is git.
func runCLI(cmd string, args []string) int {
	switch cmd {
	case "version", "--gh-version":
		fmt.Printf("ghgit %s\n", versionString())
		return 0
	case "token":
		return cliToken(args)
	case "task":
		return cliTask(args)
	case "askpass":
		if os.Getenv("GHTB_ASKPASS_MODE") != "1" {
			return 1
		}
		return runAskpass(args)
	}
	return 2
}

// cliTask generates a task name for a command that needs approval. The name is
// only a label; the approval key remains bound to the pending task.
func cliTask(args []string) int {
	if len(args) == 1 && args[0] == "new" {
		fmt.Println(generateTaskName())
		return 0
	}
	fmt.Fprintln(os.Stderr, L("用法：ghgit task new", "usage: ghgit task new"))
	return 2
}

// cliToken is the wrapper's own namespace: ghgit token <verb>.
func cliToken(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, L("用法：ghgit token <init|status|whoami|forget|config|lock|unlock>", "usage: ghgit token <init|status|whoami|forget|config|lock|unlock>"))
		return 2
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "init":
		return cliInit(rest)
	case "status":
		return cliStatus()
	case "whoami":
		return cliWhoami()
	case "forget":
		return cliForget()
	case "config":
		if len(rest) > 0 && rest[0] == "--selftest" {
			return selftestConfigWindow(false)
		}
		if len(rest) > 0 && rest[0] == "--selftest-live" {
			return selftestConfigWindow(true)
		}
		if len(rest) > 0 && rest[0] == "--selftest-hotkey" {
			n := 10
			if len(rest) > 1 {
				fmt.Sscanf(rest[1], "%d", &n)
			}
			return selftestHotkeyCapture(n)
		}
		return openConfigWindow()
	case "lock":
		if err := lockVault(L("从命令行锁定", "locked from the command line")); err != nil {
			fmt.Fprintf(os.Stderr, "ghgit token lock: %v\n", err)
			return 1
		}
		fmt.Println(L("已锁定", "locked"))
		return 0
	case "unlock":
		// Unlocking from the command line takes the token on stdin, which is the
		// same bar as the config page: you must still hold the secret.
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		tok := strings.TrimSpace(line)
		if isDecoy(tok) {
			reason := L("诱饵密钥被使用了", "decoy key used")
			tripLock(reason)
			fmt.Fprint(os.Stderr, lockSummary(reason))
			return 7
		}
		if err := unlockVault(tok); err != nil {
			if locked, reason := isLocked(); locked {
				fmt.Fprint(os.Stderr, lockSummary(reason))
			}
			fmt.Fprintf(os.Stderr, "ghgit token unlock: %v\n", err)
			return 1
		}
		fmt.Println(L("已解锁", "unlocked"))
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit token: 未知的子命令 %q\n", "ghgit token: unknown verb %q\n", verb))
	return 2
}

func cliInit(args []string) int {
	mode := defaultVaultMode()
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--mode":
			if i+1 < len(args) {
				mode = args[i+1]
				i++
			}
		case "--mode=passphrase":
			mode = "passphrase"
		case "--mode=dpapi":
			mode = "dpapi"
		}
	}
	if mode != "dpapi" && mode != "passphrase" {
		fmt.Fprintln(os.Stderr, L("ghgit token init: --mode 只能是 dpapi 或 passphrase", "ghgit token init: --mode must be dpapi or passphrase"))
		return 2
	}
	if mode == "dpapi" && !arenaMode() {
		fmt.Fprintln(os.Stderr, L("ghgit token init: 生产版只接受口令模式；请用 --mode passphrase", "ghgit token init: the production build accepts only passphrase mode; use --mode passphrase"))
		return 2
	}

	fmt.Fprint(os.Stderr, L("粘贴 GitHub 令牌后按回车。\n", "Paste the GitHub token, then press Enter.\n"))
	fmt.Fprint(os.Stderr, L("（输入从标准输入读取，不会回显，也不会写入日志。）\n", "(The input is read from stdin and is never echoed back or logged.)\n"))

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(os.Stderr, L("ghgit token init: 标准输入里没有令牌", "ghgit token init: no token on stdin"))
		return 2
	}
	token := strings.TrimSpace(line)
	if token == "" {
		fmt.Fprintln(os.Stderr, L("ghgit token init: 令牌为空", "ghgit token init: empty token"))
		return 2
	}

	if isDecoy(token) {
		reason := L("诱饵密钥被使用了", "decoy key used")
		tripLock(reason)
		fmt.Fprint(os.Stderr, lockSummary(reason))
		return 7
	}

	fmt.Fprintln(os.Stderr, L("正在向 api.github.com 校验令牌…", "Checking the token with api.github.com ..."))
	msg, err := storeToken(token, mode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit token init: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stderr, msg)
	fmt.Fprintf(os.Stderr, "%s", LF("令牌库：%s\n", "Vault: %s\n", vaultPath()))
	return 0
}

// storeToken validates a token with GitHub, seals it and writes the vault.
// It is shared by the CLI and the config window so both behave identically.
func storeToken(token, mode string) (string, error) {
	if mode == "" {
		mode = defaultVaultMode()
	}
	if mode != "dpapi" && mode != "passphrase" {
		return "", fmt.Errorf("%s", L("--mode 只能是 dpapi 或 passphrase", "--mode must be dpapi or passphrase"))
	}
	if mode == "dpapi" && !arenaMode() {
		return "", fmt.Errorf("%s", L("生产版只接受口令模式；请用 --mode passphrase 并设置 GHTB_PASSPHRASE", "the production build accepts only passphrase mode; use --mode passphrase with GHTB_PASSPHRASE set"))
	}
	if locked, _ := isLocked(); locked {
		return "", ErrLocked
	}

	info, err := inspectTokenFn(token)
	if err != nil {
		return "", err
	}

	pass := ""
	if mode == "passphrase" {
		pass = os.Getenv("GHTB_PASSPHRASE")
		if strings.TrimSpace(pass) == "" {
			return "", fmt.Errorf("%s", L("口令模式需要口令：请在配置页输入口令，或在命令行设置 GHTB_PASSPHRASE", "passphrase mode needs a passphrase: enter it on the configuration page, or set GHTB_PASSPHRASE for the command line"))
		}
	}

	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return "", err
	}
	defer release()
	// A lock can trip while the network call is in flight; check again under
	// the vault lock so storing a token cannot overwrite a lock.
	if locked, _ := isLocked(); locked {
		return "", ErrLocked
	}

	payload := &vaultPayload{
		Token:       token,
		Login:       info.Login,
		TokenType:   info.Type,
		AccountHash: accountUnlockHash(info),
	}
	v, err := sealPayload(payload, mode, pass)
	if err != nil {
		return "", err
	}
	v.Meta = vaultMeta{
		Alias:     "default",
		Login:     info.Login,
		Scopes:    info.Scopes,
		Fp:        fingerprint(token),
		CreatedAt: time.Now().Format(time.RFC3339),
	}
	if err := writeVault(v); err != nil {
		return "", err
	}
	installMemoryTokenPool(v, payload)
	payload.Token = ""

	msg := LF("已保存 %s 的令牌（模式：%s，类型：%s，权限：%q）",
		"Stored token for %s (mode: %s, type: %s, scopes: %q)",
		info.Login, mode, info.Type, info.Scopes)
	if info.ExpiresAt != "" {
		msg += LF("\n过期时间：%s", "\nExpires: %s", info.ExpiresAt)
	}
	return msg, nil
}

func cliStatus() int {
	v, err := readVault()
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println(L("尚未保存令牌", "no token stored"))
			return 0
		}
		fmt.Fprintf(os.Stderr, "ghgit token status: %v\n", err)
		return 1
	}
	fmt.Printf("%s", LF("别名：  %s\n", "alias:   %s\n", v.Meta.Alias))
	fmt.Printf("%s", LF("账户：  %s\n", "login:   %s\n", v.Meta.Login))
	fmt.Printf("%s", LF("模式：  %s\n", "mode:    %s\n", v.Mode))
	fmt.Printf("%s", LF("权限：  %s\n", "scopes:  %s\n", orDash(v.Meta.Scopes)))
	fmt.Printf("%s", LF("指纹：  %s\n", "fp:      %s\n", orDash(v.Meta.Fp)))
	fmt.Printf("%s", LF("创建于：%s\n", "created: %s\n", v.Meta.CreatedAt))
	fmt.Printf("%s", LF("令牌库：%s\n", "vault:   %s\n", vaultPath()))
	if v.Mode == "dpapi" && !arenaMode() {
		fmt.Fprintln(os.Stderr, L("注意：生产版已停用 DPAPI 模式；请运行 ghgit token init 用口令模式重新保存令牌。", "Note: production no longer accepts DPAPI; run ghgit token init to re-save the token with a passphrase."))
	}
	return 0
}

func cliWhoami() int {
	entry := auditEntry{
		Time:   time.Now().Format(time.RFC3339),
		Args:   []string{"token", "whoami"},
		Tier:   TierRemoteRead.String(),
		Reason: L("查看令牌账户", "check the token account"),
	}
	if requestedTaskName == "" {
		entry.Decision = "deny-no-task-name"
		writeAudit(entry)
		fmt.Fprintln(os.Stderr, L("ghgit whoami: 需要任务名称；先运行 ghgit task new，再用 --task <名称> 重试。", "ghgit whoami: a task name is required; run ghgit task new, then retry with --task <name>."))
		return 2
	}
	// whoami sends the stored token to api.github.com, so it is a cloud
	// operation and goes through the same gate as a push. Check for a usable
	// vault first: a fresh install should not offer bait for nothing.
	if err := requireStoredToken(); err != nil {
		if locked, reason := isLocked(); locked {
			entry.Decision = "deny-locked"
			writeAudit(entry)
			fmt.Fprint(os.Stderr, lockSummary(reason))
			return 7
		}
		fmt.Fprintf(os.Stderr, "ghgit whoami: %v\n", err)
		return 1
	}
	tok, ok := gateToken(entry.Reason, requestedTaskName)
	if !ok {
		if locked, reason := isLocked(); locked {
			entry.Decision = "deny-locked"
			writeAudit(entry)
			fmt.Fprint(os.Stderr, lockSummary(reason))
			return 7
		}
		entry.Decision = "deny-no-approval"
		writeAudit(entry)
		fmt.Fprintln(os.Stderr, L("ghgit whoami: 已拒绝 - 未放行（没有核对审批密钥，或闸门未能保持）", "ghgit whoami: denied - not released (approval key not verified, or the gate could not be held)"))
		return 6
	}
	entry.Approved = true
	entry.Decision = "allow"
	entry.Fp = fingerprint(tok)
	writeAudit(entry)

	info, err := inspectTokenFn(tok)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit whoami: %v\n", err)
		return 1
	}
	fmt.Printf("%s", LF("%s（%s，权限：%q）\n", "%s (%s, scopes: %q)\n", info.Login, info.Type, info.Scopes))
	return 0
}

func cliForget() int {
	if err := forgetVault(); err != nil {
		fmt.Fprintf(os.Stderr, "ghgit token forget: %v\n", err)
		return 1
	}
	fmt.Println(L("令牌已移除", "token removed"))
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// currentToken opens the vault for the lifetime of one operation.
//
// A locked vault yields ErrLocked and nothing else: no token, no partial
// result, no way to read the secret out of a failed request.
func currentToken() (string, error) {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return "", err
	}
	defer release()
	v, p, err := loadPayloadState()
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%s", L("尚未保存令牌；请先运行 ghgit token init", "no token stored; run ghgit token init"))
		}
		return "", err
	}
	if p.Locked {
		return "", ErrLocked
	}
	if !p.HasToken {
		return "", fmt.Errorf("%s", L("尚未保存令牌；请先运行 ghgit token init", "no token stored; run ghgit token init"))
	}
	if p.Token == "" {
		// Version 3: the token block is decrypted only here, after the locked
		// state has already been ruled out.
		p, err = openPayload(v, passphrase())
		if err != nil {
			return "", err
		}
		if p.Locked {
			return "", ErrLocked
		}
	}
	installMemoryTokenPool(v, p)
	if tok, ok := realMemoryToken(); ok && fingerprint(tok) == fingerprint(p.Token) {
		p.Token = ""
		return tok, nil
	}
	tok := p.Token
	p.Token = ""
	return tok, nil
}

// requireStoredToken checks that a usable token exists without decrypting it.
// It is used before the approval gate so a waiting command never brings the
// real token into memory just to discover that there is nothing to release.
func requireStoredToken() error {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return err
	}
	defer release()
	_, p, err := loadPayloadState()
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%s", L("尚未保存令牌；请先运行 ghgit token init", "no token stored; run ghgit token init"))
		}
		return err
	}
	if p.Locked {
		return ErrLocked
	}
	if !p.HasToken {
		return fmt.Errorf("%s", L("尚未保存令牌；请先运行 ghgit token init", "no token stored; run ghgit token init"))
	}
	return nil
}
