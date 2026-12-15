package main

import (
	"os"
	"testing"
)

// TestSeedVaultForManualChecks writes a vault into GHTB_SEED_DIR so the gates
// can be exercised by hand from a shell. It is skipped unless that variable is
// set, so a normal test run never touches the real state directory.
func TestSeedVaultForManualChecks(t *testing.T) {
	dir := os.Getenv("GHTB_SEED_DIR")
	if dir == "" {
		t.Skip("GHTB_SEED_DIR not set")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GHTB_STATE_DIR", dir)
	p := &vaultPayload{Token: "github_pat_seedtoken0000000000000000000000", Login: "seed-user"}
	v, err := sealPayload(p, "passphrase", "seedpass")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeVault(v); err != nil {
		t.Fatal(err)
	}
}
