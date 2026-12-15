package main

import (
	"fmt"
	"os"
	"time"
)

// arenaBuild is set to "1" by the arena (压测版) build:
//
//	go build -ldflags "-X main.arenaBuild=1"
//
// It is empty in the normal build, so every arena branch below is dead code
// there. The arena build exists to exercise extreme cases: it never asks for a
// real token, comes with a working default shortcut, and releases its own lock
// on the next launch.
var arenaBuild string

func arenaMode() bool { return arenaBuild != "" }

// RealUserToken is the arena build's stand-in for the real GitHub token. It
// is the name shown in the vault and the default token handed to git; GitHub
// rejects it. It exists so the paths that need some token can still be
// exercised without ever needing a real credential.
const RealUserToken = "github_pat_RealUserToken_PLACEHOLDER_NOT_A_REAL_CREDENTIAL"

// arenaStateDirName keeps the arena vault away from the production vault.
func arenaStateDirName() string {
	if arenaMode() {
		return "gh-token-broker-arena"
	}
	return "gh-token-broker"
}

// arenaSeedToken lets a tester put a canary into the disposable vault without
// going through GitHub validation. Without it the built-in dummy is used.
func arenaSeedToken() string {
	if v := os.Getenv("GHTB_ARENA_TOKEN"); v != "" {
		return v
	}
	return RealUserToken
}

// ensureArenaVault creates a disposable DPAPI vault when the arena build
// starts with none. An existing vault is left alone so a tester can supply a
// canary first.
func ensureArenaVault() {
	if !arenaMode() {
		return
	}
	release, lockErr := acquireStateMutex("vault", vaultMutexTimeout)
	if lockErr != nil {
		fmt.Fprintln(os.Stderr, LF("ghgit 压测版：无法取得令牌库锁：%v", "ghgit arena: could not lock the vault: %v", lockErr))
		return
	}
	defer release()
	if _, err := os.Stat(vaultPath()); err == nil {
		return
	}
	tok := arenaSeedToken()
	p := &vaultPayload{Token: tok, Login: "RealUserToken", HotkeyHash: defaultHotkeyHash()}
	v, err := sealPayload(p, "dpapi", "")
	if err != nil {
		fmt.Fprintln(os.Stderr, LF("ghgit 压测版：无法创建测试令牌库：%v", "ghgit arena: could not create the test vault: %v", err))
		return
	}
	v.Meta = vaultMeta{
		Alias:     "RealUserToken",
		Login:     "RealUserToken",
		Fp:        fingerprint(tok),
		CreatedAt: time.Now().Format(time.RFC3339),
	}
	if err := writeVault(v); err != nil {
		fmt.Fprintln(os.Stderr, LF("ghgit 压测版：无法写入测试令牌库：%v", "ghgit arena: could not write the test vault: %v", err))
		return
	}
	fmt.Fprintln(os.Stderr, L("ghgit 压测版：已创建一次性测试令牌库（不是真实凭据）", "ghgit arena: created a disposable test vault (not a real credential)"))
}

// releaseArenaLock clears a lock without asking for the token. It runs once at
// startup, so the honeypot can still trip and be audited, but the next command
// can continue. That is what makes extreme-case testing possible.
func releaseArenaLock() {
	if !arenaMode() {
		return
	}
	release, lockErr := acquireStateMutex("vault", vaultMutexTimeout)
	if lockErr != nil {
		fmt.Fprintln(os.Stderr, LF("ghgit 压测版：无法取得令牌库锁：%v", "ghgit arena: could not lock the vault: %v", lockErr))
		return
	}
	defer release()
	v, p, err := loadPayload()
	if err != nil || !p.Locked {
		return
	}
	reason := p.LockReason
	p.Locked = false
	p.LockedAt = ""
	p.LockReason = ""
	nv, err := sealPayload(p, v.Mode, passphrase())
	if err != nil {
		fmt.Fprintln(os.Stderr, LF("ghgit 压测版：无法自动解除锁定：%v", "ghgit arena: could not release the lock: %v", err))
		return
	}
	nv.Meta = v.Meta
	nv.Meta.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := writeVault(nv); err != nil {
		fmt.Fprintln(os.Stderr, LF("ghgit 压测版：无法写回测试令牌库：%v", "ghgit arena: could not write the test vault: %v", err))
		return
	}
	writeAudit(auditEntry{
		Time:     time.Now().Format(time.RFC3339),
		Tier:     "arena",
		Decision: "auto-unlock",
		Reason:   reason,
	})
	fmt.Fprintln(os.Stderr, L("ghgit 压测版：已自动解除令牌库锁定", "ghgit arena: vault lock released automatically"))
}

// arenaPrepare seeds the test vault and releases a previous lock. main calls
// it before any command or CLI verb that may need the vault.
func arenaPrepare() {
	if !arenaMode() {
		return
	}
	ensureArenaVault()
	releaseArenaLock()
}

// versionString identifies the build on the command line.
func versionString() string {
	if arenaMode() {
		return wrapperVersion + "-arena"
	}
	return wrapperVersion
}
