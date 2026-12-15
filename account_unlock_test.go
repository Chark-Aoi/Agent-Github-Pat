package main

import (
	"errors"
	"strings"
	"testing"
)

func withProductionAccountState(t *testing.T) {
	t.Helper()
	oldArena := arenaBuild
	arenaBuild = ""
	t.Cleanup(func() { arenaBuild = oldArena })
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	t.Setenv("GHTB_LANG", "en")
}

func preserveInspectToken(t *testing.T) {
	t.Helper()
	old := inspectTokenFn
	t.Cleanup(func() { inspectTokenFn = old })
}

func TestAccountUnlockHashUsesAccountIDAndCanonicalScopes(t *testing.T) {
	base := &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo, read:org"}
	renamed := &tokenInfo{Login: "alice-renamed", UserID: 42, Type: "classic", Scopes: "read:org,repo, read:org"}
	h := accountUnlockHash(base)
	if h == "" {
		t.Fatal("classic token with scopes produced an empty account hash")
	}
	if got := accountUnlockHash(renamed); got != h {
		t.Fatalf("login or scope order changed the hash: %q vs %q", h, got)
	}
	if got := canonicalScopes(" repo,read:org , repo,,"); got != "read:org,repo" {
		t.Fatalf("canonicalScopes = %q", got)
	}

	otherID := *base
	otherID.UserID = 43
	if accountUnlockHash(&otherID) == h {
		t.Fatal("a different account ID produced the same hash")
	}
	otherScopes := *base
	otherScopes.Scopes = "repo"
	if accountUnlockHash(&otherScopes) == h {
		t.Fatal("a different scope set produced the same hash")
	}
	zeroID := *base
	zeroID.UserID = 0
	if got := accountUnlockHash(&zeroID); got != "" {
		t.Fatalf("zero account ID hash = %q, want empty", got)
	}
	fine := *base
	fine.Type = "fine-grained"
	if got := accountUnlockHash(&fine); got != "" {
		t.Fatalf("fine-grained token hash = %q, want empty", got)
	}
	noScopes := *base
	noScopes.Scopes = ""
	if got := accountUnlockHash(&noScopes); got != "" {
		t.Fatalf("empty-scope classic token hash = %q, want empty", got)
	}
	if got := accountUnlockHash(nil); got != "" {
		t.Fatalf("nil token info hash = %q, want empty", got)
	}
}

func TestEquivalentClassicTokenUnlocksTheVault(t *testing.T) {
	withProductionAccountState(t)
	preserveInspectToken(t)

	stored := &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo,read:org"}
	inspectTokenFn = func(tok string) (*tokenInfo, error) {
		if tok != "ghp_stored" {
			return nil, errors.New("unexpected token " + tok)
		}
		copy := *stored
		return &copy, nil
	}
	if _, err := storeToken("ghp_stored", ""); err != nil {
		t.Fatalf("storeToken: %v", err)
	}
	v, p, err := loadPayload()
	if err != nil {
		t.Fatalf("loadPayload: %v", err)
	}
	if v.Mode != "passphrase" {
		t.Fatalf("production vault mode = %q, want passphrase", v.Mode)
	}
	if p.TokenType != "classic" || p.AccountHash != accountUnlockHash(stored) {
		t.Fatalf("stored unlock fields = type %q hash %q", p.TokenType, p.AccountHash)
	}

	if err := lockVault("test"); err != nil {
		t.Fatalf("lockVault: %v", err)
	}
	alt := &tokenInfo{Login: "alice-renamed", UserID: 42, Type: "classic", Scopes: "read:org,repo,repo"}
	inspectTokenFn = func(tok string) (*tokenInfo, error) {
		if tok != "ghp_alt" {
			return nil, errors.New("unexpected token " + tok)
		}
		copy := *alt
		return &copy, nil
	}
	if err := unlockVault("ghp_alt"); err != nil {
		t.Fatalf("equivalent classic token did not unlock: %v", err)
	}
	tok, err := currentToken()
	if err != nil || tok != "ghp_stored" {
		t.Fatalf("after unlock currentToken = %q, %v; want the stored token", tok, err)
	}

	// The stored token itself must unlock offline, without consulting GitHub.
	if err := lockVault("test"); err != nil {
		t.Fatalf("lockVault again: %v", err)
	}
	inspectTokenFn = func(tok string) (*tokenInfo, error) {
		return nil, errors.New("the stored token must unlock without calling inspectToken: " + tok)
	}
	if err := unlockVault("ghp_stored"); err != nil {
		t.Fatalf("stored token did not unlock offline: %v", err)
	}
}

func TestClassicUnlockRejectsNonEquivalentTokens(t *testing.T) {
	withProductionAccountState(t)
	preserveInspectToken(t)

	stored := &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo,read:org"}
	inspectTokenFn = func(string) (*tokenInfo, error) {
		copy := *stored
		return &copy, nil
	}
	if _, err := storeToken("ghp_stored", ""); err != nil {
		t.Fatalf("storeToken: %v", err)
	}
	if err := lockVault("test"); err != nil {
		t.Fatalf("lockVault: %v", err)
	}

	cases := []struct {
		name       string
		token      string
		info       *tokenInfo
		inspectErr error
	}{
		{"different scopes", "ghp_alt_scopes", &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo"}, nil},
		{"different account", "ghp_alt_account", &tokenInfo{Login: "alice", UserID: 43, Type: "classic", Scopes: "repo,read:org"}, nil},
		{"fine grained", "ghp_alt_fine", &tokenInfo{Login: "alice", UserID: 42, Type: "fine-grained"}, nil},
		{"inspection failure", "ghp_alt_netfail", nil, errors.New("github unavailable")},
		{"missing account info", "ghp_alt_nil", nil, nil},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			inspectTokenFn = func(tok string) (*tokenInfo, error) {
				if tok != tc.token {
					return nil, errors.New("unexpected token")
				}
				if tc.inspectErr != nil {
					return nil, tc.inspectErr
				}
				if tc.info == nil {
					return nil, nil
				}
				copy := *tc.info
				return &copy, nil
			}
			if err := unlockVault(tc.token); err == nil {
				t.Fatalf("token %q unexpectedly unlocked the vault", tc.token)
			}
			if locked, _ := isLocked(); !locked {
				t.Fatal("a failed unlock cleared the lock")
			}
		})
	}

	inspectTokenFn = func(tok string) (*tokenInfo, error) {
		if tok != "ghp_good_alt" {
			return nil, errors.New("unexpected token")
		}
		copy := *stored
		copy.Login = "renamed"
		return &copy, nil
	}
	if err := unlockVault("ghp_good_alt"); err != nil {
		t.Fatalf("equivalent token no longer unlocks after rejected attempts: %v", err)
	}
}

func TestExactOnlyVaultsDoNotCallGitHubOnMismatch(t *testing.T) {
	cases := []struct {
		name    string
		payload vaultPayload
	}{
		{"legacy without type", vaultPayload{Token: "ghp_stored_legacy", Login: "alice"}},
		{"fine grained", vaultPayload{Token: "ghp_stored_fine", Login: "alice", TokenType: "fine-grained"}},
		{"classic without hash", vaultPayload{Token: "ghp_stored_classic", Login: "alice", TokenType: "classic"}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			withProductionAccountState(t)
			preserveInspectToken(t)

			v, err := sealPayload(&tc.payload, "passphrase", "pw")
			if err != nil {
				t.Fatalf("sealPayload: %v", err)
			}
			v.Meta = vaultMeta{Alias: "default", Login: "alice", CreatedAt: "2026-01-01T00:00:00Z"}
			if err := writeVault(v); err != nil {
				t.Fatalf("writeVault: %v", err)
			}
			if err := lockVault("test"); err != nil {
				t.Fatalf("lockVault: %v", err)
			}

			calls := 0
			inspectTokenFn = func(string) (*tokenInfo, error) {
				calls++
				return &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo"}, nil
			}
			if err := unlockVault("ghp_alt"); err == nil {
				t.Fatal("an unrelated token unlocked an exact-only vault")
			}
			if calls != 0 {
				t.Fatalf("unlock called GitHub %d times for an exact-only vault", calls)
			}
			if locked, _ := isLocked(); !locked {
				t.Fatal("a failed unlock cleared the lock")
			}
			if err := unlockVault(tc.payload.Token); err != nil {
				t.Fatalf("stored token did not unlock: %v", err)
			}
		})
	}
}

func TestProductionStoreDefaultsToPassphraseAndRejectsDPAPI(t *testing.T) {
	withProductionAccountState(t)
	preserveInspectToken(t)

	stored := &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo,read:org"}
	inspectTokenFn = func(tok string) (*tokenInfo, error) {
		if tok != "ghp_token" && tok != "ghp_other" {
			return nil, errors.New("unexpected token " + tok)
		}
		copy := *stored
		return &copy, nil
	}
	if _, err := storeToken("ghp_token", ""); err != nil {
		t.Fatalf("storeToken default mode: %v", err)
	}
	v, p, err := loadPayload()
	if err != nil {
		t.Fatalf("loadPayload: %v", err)
	}
	if v.Mode != "passphrase" {
		t.Fatalf("production default mode = %q, want passphrase", v.Mode)
	}
	if p.Token != "ghp_token" || p.TokenType != "classic" || p.AccountHash != accountUnlockHash(stored) {
		t.Fatalf("stored payload = token %q type %q hash %q", p.Token, p.TokenType, p.AccountHash)
	}

	if _, err := storeToken("ghp_other", "dpapi"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "passphrase") {
		t.Fatalf("production DPAPI store err = %v, want a passphrase-mode refusal", err)
	}
	v2, p2, err := loadPayload()
	if err != nil {
		t.Fatalf("loadPayload after rejected store: %v", err)
	}
	if v2.Mode != "passphrase" || p2.Token != "ghp_token" {
		t.Fatalf("the rejected store changed the vault: mode %q token %q", v2.Mode, p2.Token)
	}

	if rc := cliInit([]string{"--mode", "dpapi"}); rc != 2 {
		t.Fatalf("cliInit(dpapi) = %d, want 2", rc)
	}
	if got := defaultVaultMode(); got != "passphrase" {
		t.Fatalf("production defaultVaultMode = %q", got)
	}
}

func TestProductionLegacyDPAPIVaultIsReplaceableNotLocked(t *testing.T) {
	withProductionAccountState(t)
	preserveInspectToken(t)

	v, err := sealPayload(&vaultPayload{Token: "ghp_dpapi_old", Login: "alice"}, "dpapi", "")
	if err != nil {
		t.Fatalf("seal DPAPI vault: %v", err)
	}
	v.Meta = vaultMeta{Alias: "default", Login: "alice", CreatedAt: "2026-01-01T00:00:00Z"}
	if err := writeVault(v); err != nil {
		t.Fatalf("writeVault: %v", err)
	}
	if _, _, err := loadPayload(); !isDPAPIDisabled(err) {
		t.Fatalf("loadPayload(DPAPI) = %v, want the disabled-mode error", err)
	}
	if locked, reason := isLocked(); locked {
		t.Fatalf("legacy DPAPI vault is locked (%s), blocking migration", reason)
	}

	inspectTokenFn = func(string) (*tokenInfo, error) {
		return &tokenInfo{Login: "alice", UserID: 42, Type: "classic", Scopes: "repo"}, nil
	}
	if _, err := storeToken("ghp_new", ""); err != nil {
		t.Fatalf("migrating by storing a token: %v", err)
	}
	v2, p2, err := loadPayload()
	if err != nil {
		t.Fatalf("loadPayload after migration: %v", err)
	}
	if v2.Mode != "passphrase" || p2.Token != "ghp_new" {
		t.Fatalf("migrated vault = mode %q token %q", v2.Mode, p2.Token)
	}
}

func TestArenaStillDefaultsToDPAPI(t *testing.T) {
	withArena(t)
	if got := defaultVaultMode(); got != "dpapi" {
		t.Fatalf("arena defaultVaultMode = %q, want dpapi", got)
	}
}
