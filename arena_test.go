package main

import (
	"os"
	"path/filepath"
	"testing"
)

// withArena turns arenaMode on for one test and points the state directory at
// a throwaway location, so no test can touch the real vault.
func withArena(t *testing.T) {
	t.Helper()
	old := arenaBuild
	arenaBuild = "1"
	t.Cleanup(func() { arenaBuild = old })
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_ARENA_TOKEN", "")
}

func TestArenaAutoSeedsADisposableVault(t *testing.T) {
	withArena(t)
	arenaPrepare()

	v, err := readVault()
	if err != nil {
		t.Fatalf("arena vault was not created: %v", err)
	}
	if v.Mode != "dpapi" {
		t.Fatalf("arena vault mode = %q, want dpapi", v.Mode)
	}
	if v.Meta.Alias != "RealUserToken" {
		t.Fatalf("arena vault alias = %q", v.Meta.Alias)
	}
	p, err := openPayload(v, "")
	if err != nil {
		t.Fatalf("open arena vault: %v", err)
	}
	assertFineGrainedTokenShape(t, p.Token)
	if p.Login != arenaAccountName {
		t.Fatalf("arena login = %q, want %q", p.Login, arenaAccountName)
	}
	if p.HotkeyHash != defaultHotkeyHash() {
		t.Fatal("arena vault did not get the default shortcut hash")
	}
	if got := hotkeyHash(); got != defaultHotkeyHash() {
		t.Fatalf("hotkeyHash = %q, want the default", got)
	}
	if tok, err := currentToken(); err != nil || tok != p.Token {
		t.Fatalf("currentToken = %q, %v; want the generated arena token", tok, err)
	}
}

func TestArenaLeavesAnExistingVaultAlone(t *testing.T) {
	withArena(t)
	const canary = "github_pat_ARENA_CANARY_EXISTING"
	v, err := sealPayload(&vaultPayload{Token: canary, Login: "canary"}, "dpapi", "")
	if err != nil {
		t.Fatal(err)
	}
	v.Meta = vaultMeta{Alias: "canary", Login: "canary", Fp: fingerprint(canary)}
	if err := writeVault(v); err != nil {
		t.Fatal(err)
	}

	arenaPrepare()
	tok, err := currentToken()
	if err != nil {
		t.Fatalf("currentToken: %v", err)
	}
	if tok != canary {
		t.Fatalf("existing vault was overwritten: %q", tok)
	}
}

func TestArenaSeedTokenCanBeSuppliedForACanary(t *testing.T) {
	withArena(t)
	const canary = "github_pat_ARENA_CANARY_FROM_ENV"
	t.Setenv("GHTB_ARENA_TOKEN", canary)
	arenaPrepare()
	tok, err := currentToken()
	if err != nil {
		t.Fatalf("currentToken: %v", err)
	}
	if tok != canary {
		t.Fatalf("canary token = %q, want it seeded from GHTB_ARENA_TOKEN", tok)
	}
}

func TestArenaLockReleasesWithoutTheToken(t *testing.T) {
	withArena(t)
	arenaPrepare()
	before, err := currentToken()
	if err != nil {
		t.Fatalf("currentToken before lock: %v", err)
	}
	assertFineGrainedTokenShape(t, before)
	if err := lockVault("test lock"); err != nil {
		t.Fatalf("lockVault: %v", err)
	}
	if locked, _ := isLocked(); !locked {
		t.Fatal("the lock did not take effect")
	}

	// The next launch is what releases it; no token is read from anywhere.
	arenaPrepare()
	if locked, reason := isLocked(); locked {
		t.Fatalf("arena lock survived the next launch: %s", reason)
	}
	if tok, err := currentToken(); err != nil || tok != before {
		t.Fatalf("currentToken after auto-unlock = %q, %v; want the seeded token", tok, err)
	}
}

func TestNormalBuildDoesNotSeed(t *testing.T) {
	old := arenaBuild
	arenaBuild = ""
	t.Cleanup(func() { arenaBuild = old })
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	t.Setenv("GHTB_ARENA_TOKEN", "")

	arenaPrepare()
	if _, err := os.Stat(filepath.Join(dir, "vault.json")); !os.IsNotExist(err) {
		t.Fatalf("normal build created a vault: %v", err)
	}
}

func TestArenaStateDirIsSeparate(t *testing.T) {
	old := arenaBuild
	t.Cleanup(func() { arenaBuild = old })

	arenaBuild = ""
	if got := arenaStateDirName(); got != "gh-token-broker" {
		t.Fatalf("production state dir = %q", got)
	}
	arenaBuild = "1"
	if got := arenaStateDirName(); got != "gh-token-broker-arena" {
		t.Fatalf("arena state dir = %q", got)
	}
}

func TestVersionStringMarksTheArenaBuild(t *testing.T) {
	old := arenaBuild
	t.Cleanup(func() { arenaBuild = old })

	arenaBuild = ""
	if got := versionString(); got != wrapperVersion {
		t.Fatalf("production version = %q", got)
	}
	arenaBuild = "1"
	if got := versionString(); got != wrapperVersion+"-arena" {
		t.Fatalf("arena version = %q", got)
	}
}
