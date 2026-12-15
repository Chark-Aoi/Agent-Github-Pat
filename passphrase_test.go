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
