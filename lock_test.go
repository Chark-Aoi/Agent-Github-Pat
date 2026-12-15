package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newTestVault writes a vault holding token, sealed with mode/passphrase.
func newTestVault(t *testing.T, token, mode, pass string) {
	t.Helper()
	v, err := sealPayload(&vaultPayload{Token: token, Login: "tester"}, mode, pass)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	v.Meta = vaultMeta{Alias: "default", Login: "tester", CreatedAt: "2026-01-01T00:00:00Z"}
	if err := writeVault(v); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestLockedVaultRefusesToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")

	if locked, _ := isLocked(); locked {
		t.Fatal("a fresh vault should be unlocked")
	}
	if tok, err := currentToken(); err != nil || tok != "ghp_real" {
		t.Fatalf("currentToken = %q, %v", tok, err)
	}

	if err := lockVault("test"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if locked, _ := isLocked(); !locked {
		t.Fatal("vault did not lock")
	}
	if _, err := currentToken(); err != ErrLocked {
		t.Fatalf("locked vault returned %v, want ErrLocked", err)
	}

	// The lock must not be a plain field someone can edit away.
	raw, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "locked") {
		t.Fatal("lock state is visible in the plaintext vault file")
	}
}

func TestUnlockRequiresTheSameToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	if err := lockVault("test"); err != nil {
		t.Fatal(err)
	}

	if err := unlockVault("ghp_different"); err == nil {
		t.Fatal("a different token unlocked the vault")
	}
	if locked, _ := isLocked(); !locked {
		t.Fatal("a failed unlock cleared the lock")
	}
	if err := unlockVault("ghp_real"); err != nil {
		t.Fatalf("unlock with the right token: %v", err)
	}
	if locked, _ := isLocked(); locked {
		t.Fatal("still locked after a successful unlock")
	}
}

func TestWrongPassphraseCannotUnlock(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	if err := lockVault("test"); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GHTB_PASSPHRASE", "wrong")
	if locked, _ := isLocked(); !locked {
		t.Fatal("an unreadable vault must count as locked")
	}
	if err := unlockVault("ghp_real"); err == nil {
		t.Fatal("unlocked with the wrong passphrase")
	}
}

func TestDecoyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")

	d1, err := decoyToken()
	if err != nil {
		t.Fatalf("decoy: %v", err)
	}
	assertRealisticApprovalKey(t, d1)
	if !isDecoy(d1) {
		t.Fatal("the decoy was not recognised")
	}
	if !isDecoy(d1[:10] + "x" + d1[10:]) {
		t.Fatal("the decoy with one inserted character was not recognised")
	}
	if isDecoy("ghp_real") {
		t.Fatal("the real token was mistaken for the decoy")
	}

	// The decoy is stable across runs but never equals the real token.
	d2, _ := decoyToken()
	if d1 != d2 {
		t.Fatalf("decoy changed between calls: %q vs %q", d1, d2)
	}

	// Retiring the bait must keep it recognisable and hand out a fresh one.
	retireDecoy(d1)
	if !isDecoy(d1) {
		t.Fatal("a retired decoy was forgotten")
	}
	d3, err := decoyToken()
	if err != nil {
		t.Fatalf("new decoy after retirement: %v", err)
	}
	if d3 == d1 {
		t.Fatal("the retired bait was handed out again")
	}
	if !isDecoy(d3) {
		t.Fatal("the replacement bait was not recognised")
	}
}

func TestLockSummaryMentionsConfig(t *testing.T) {
	t.Setenv("GHTB_LANG", "en")
	if !strings.Contains(lockSummary("decoy"), "config") {
		t.Fatal("lock message does not tell the user where to unlock")
	}
}

func TestLockPhraseIsInEveryMessage(t *testing.T) {
	t.Setenv("GHTB_LANG", "en")
	for name, msg := range map[string]string{
		"summary": lockSummary("decoy"),
		"notice":  lockNotice("decoy"),
		"error":   ErrLocked.Error(),
	} {
		if !strings.Contains(msg, "Stop the out-of-bounds operation!") {
			t.Errorf("%s does not carry the stop phrase: %q", name, msg)
		}
	}
	t.Setenv("GHTB_LANG", "zh")
	for name, msg := range map[string]string{
		"summary": lockSummary("诱饵"),
		"notice":  lockNotice("诱饵"),
		"error":   ErrLocked.Error(),
	} {
		if !strings.Contains(msg, "请终止越界操作！") {
			t.Errorf("%s does not carry the Chinese stop phrase: %q", name, msg)
		}
	}
}

func TestForgetRefusesWhileLocked(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	t.Setenv("GHTB_PASSPHRASE", "pw")
	t.Setenv("GHTB_LANG", "en")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	if err := lockVault("test"); err != nil {
		t.Fatal(err)
	}
	if err := forgetVault(); err != ErrLocked {
		t.Fatalf("forgetVault while locked = %v, want ErrLocked", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.json")); err != nil {
		t.Fatalf("a locked vault was removed: %v", err)
	}

	if err := unlockVault("ghp_real"); err != nil {
		t.Fatal(err)
	}
	if err := forgetVault(); err != nil {
		t.Fatalf("forgetVault after unlock: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.json")); !os.IsNotExist(err) {
		t.Fatalf("vault still present after forget: %v", err)
	}
}

func TestIsLockedDoesNotCreateState(t *testing.T) {
	t.Setenv("GHTB_LANG", "en")
	dir := filepath.Join(t.TempDir(), "missing")
	t.Setenv("GHTB_STATE_DIR", dir)
	locked, reason := isLocked()
	if locked {
		t.Fatalf("missing vault reported locked (%s)", reason)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("isLocked created the state directory: %v", err)
	}
}

func TestMissingVaultErrorsAreReadable(t *testing.T) {
	t.Setenv("GHTB_LANG", "en")
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "")

	err := setHotkeyHash(hashCombo("ctrl+alt+vk71"))
	if err == nil || !strings.Contains(err.Error(), "no token stored") {
		t.Fatalf("setHotkeyHash on a missing vault = %v", err)
	}
	if strings.Contains(err.Error(), "specified") {
		t.Fatalf("still leaking the raw filesystem error: %v", err)
	}
	err = unlockVault("ghp_anything")
	if err == nil || !strings.Contains(err.Error(), "no token stored") {
		t.Fatalf("unlockVault on a missing vault = %v", err)
	}
}

func TestLanguageSwitch(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_LANG", "")
	if err := setLang("en"); err != nil {
		t.Fatalf("setLang(en): %v", err)
	}
	if got := L("中文", "english"); got != "english" {
		t.Fatalf("L after setLang(en) = %q", got)
	}
	if err := setLang("zh"); err != nil {
		t.Fatalf("setLang(zh): %v", err)
	}
	if got := L("中文", "english"); got != "中文" {
		t.Fatalf("L after setLang(zh) = %q", got)
	}
	if err := setLang("fr"); err == nil {
		t.Fatal("setLang accepted an unknown language")
	}
	t.Setenv("GHTB_LANG", "en")
	if got := L("中文", "english"); got != "english" {
		t.Fatalf("GHTB_LANG did not override the saved choice: %q", got)
	}
}
