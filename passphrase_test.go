package main

import (
	"testing"
)

// TestMissingPassphraseIsReportedSeparately makes sure the GUI can tell a
// missing passphrase apart from a damaged vault or a wrong passphrase. Before
// this distinction the configuration page only had the generic out-of-bounds
// message and a CLI-only GHTB_PASSPHRASE hint.
func TestMissingPassphraseIsReportedSeparately(t *testing.T) {
	t.Setenv("GHTB_LANG", "en")
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")

	t.Setenv("GHTB_PASSPHRASE", "")
	if _, _, err := loadPayloadMetadata(); !needsPassphrase(err) {
		t.Fatalf("loadPayloadMetadata with no passphrase = %v, want passphrase-required", err)
	}
	if locked, _ := isLocked(); !locked {
		t.Fatal("an unopened passphrase vault must still count as locked")
	}
	if err := unlockVault("ghp_real"); !needsPassphrase(err) {
		t.Fatalf("unlockVault with no passphrase = %v, want passphrase-required", err)
	}
	if _, err := sealToken("ghp_real", "passphrase", ""); !needsPassphrase(err) {
		t.Fatalf("sealToken with no passphrase = %v, want passphrase-required", err)
	}

	t.Setenv("GHTB_PASSPHRASE", "wrong")
	if _, _, err := loadPayloadMetadata(); !isWrongPassphrase(err) {
		t.Fatalf("loadPayloadMetadata with a wrong passphrase = %v, want wrong-passphrase", err)
	}
}

func TestVaultNeedsPassphrase(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	if vaultNeedsPassphrase() {
		t.Fatal("a missing vault must not require a passphrase before it is created")
	}
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	if !vaultNeedsPassphrase() {
		t.Fatal("a passphrase vault must require a passphrase")
	}
}

// TestReplacePassphraseVaultWithoutPassphrase covers the migration path from an
// old passphrase vault to the default DPAPI vault. The stored token cannot be
// recovered without the passphrase, so saving a new token replaces the vault
// instead of refusing to write it.
func TestReplacePassphraseVaultWithoutPassphrase(t *testing.T) {
	t.Setenv("GHTB_LANG", "en")
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")

	t.Setenv("GHTB_PASSPHRASE", "")
	if blocked, why := tokenSaveBlocker(); blocked {
		t.Fatalf("unopened passphrase vault blocked a replacement: %s", why)
	}

	old := inspectTokenFn
	inspectTokenFn = func(string) (*tokenInfo, error) {
		return &tokenInfo{Login: "alice", UserID: 42, Type: "fine-grained", Scopes: "repo"}, nil
	}
	t.Cleanup(func() { inspectTokenFn = old })

	if _, err := storeToken("ghp_new", "dpapi"); err != nil {
		t.Fatalf("storeToken replacing a passphrase vault: %v", err)
	}
	v, p, err := loadPayload()
	if err != nil {
		t.Fatalf("loadPayload after replacement: %v", err)
	}
	if v.Mode != "dpapi" || p.Token != "ghp_new" {
		t.Fatalf("replaced vault = mode %q token %q", v.Mode, p.Token)
	}
}

// TestLockedVaultWithPassphraseCannotBeReplaced keeps the lock guard in front
// of the new passphrase-vault replacement path when the passphrase is available.
func TestLockedVaultWithPassphraseCannotBeReplaced(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	if err := lockVault("test lock"); err != nil {
		t.Fatalf("lockVault: %v", err)
	}
	if blocked, _ := tokenSaveBlocker(); !blocked {
		t.Fatal("a locked vault was treated as replaceable")
	}
	if _, err := storeToken("ghp_new", "passphrase"); err != ErrLocked {
		t.Fatalf("storeToken on a locked vault = %v, want ErrLocked", err)
	}
}
