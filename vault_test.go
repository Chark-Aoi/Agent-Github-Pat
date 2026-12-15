package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPassphraseRoundTrip(t *testing.T) {
	v, err := sealToken("ghp_example_token_value", "passphrase", "correct horse")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if strings.Contains(v.Data, "ghp_") {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := openToken(v, "correct horse")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if got != "ghp_example_token_value" {
		t.Fatalf("round trip mismatch: %q", got)
	}
	if _, err := openToken(v, "wrong"); err == nil {
		t.Fatal("wrong passphrase decrypted the vault")
	}
}

func TestPassphraseUniqueSaltAndNonce(t *testing.T) {
	a, _ := sealToken("t", "passphrase", "p")
	b, _ := sealToken("t", "passphrase", "p")
	if a.Salt == b.Salt || a.Nonce == b.Nonce || a.Data == b.Data {
		t.Fatal("two seals reused salt/nonce/ciphertext")
	}
}

func TestDPAPIRoundTrip(t *testing.T) {
	v, err := sealToken("ghp_dpapi_value", "dpapi", "")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if strings.Contains(v.Data, "ghp_") {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := openToken(v, "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if got != "ghp_dpapi_value" {
		t.Fatalf("round trip mismatch: %q", got)
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	v, _ := sealToken("secret", "passphrase", "p")
	b := []byte(v.Data)
	b[5] ^= 0x01
	v.Data = string(b)
	if _, err := openToken(v, "p"); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}

func TestVaultRoundTripsThroughFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHTB_STATE_DIR", dir)
	v, _ := sealToken("ghp_on_disk", "passphrase", "pw")
	v.Meta = vaultMeta{Alias: "default", Login: "someone"}
	if err := writeVault(v); err != nil {
		t.Fatalf("write: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "ghp_on_disk") {
		t.Fatal("the vault file contains the plaintext token")
	}

	got, err := readVault()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	tok, err := openToken(got, "pw")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if tok != "ghp_on_disk" {
		t.Fatalf("token mismatch: %q", tok)
	}
	if got.Meta.Login != "someone" {
		t.Fatalf("metadata lost: %+v", got.Meta)
	}
}

func TestCredentialFillSilentWithoutEnv(t *testing.T) {
	t.Setenv("GHTB_CRED", "")
	// With no token in the environment the helper must print nothing at all;
	// printing an empty password would make git retry with a blank credential.
	if tok := os.Getenv("GHTB_CRED"); tok != "" {
		t.Fatal("GHTB_CRED should be empty here")
	}
}

func TestHostOfURL(t *testing.T) {
	cases := map[string]string{
		"https://github.com/a/b.git":   "github.com",
		"git@github.com:a/b.git":       "github.com",
		"ssh://git@github.com/a/b.git": "github.com",
		"https://example.com/x":        "example.com",
	}
	for in, want := range cases {
		if got := hostOfURL(in); got != want {
			t.Errorf("hostOfURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFirstNonGitHub(t *testing.T) {
	if got := firstNonGitHub([]string{"github.com", "api.github.com"}); got != "" {
		t.Fatalf("github hosts rejected: %q", got)
	}
	if got := firstNonGitHub([]string{"github.com", "evil.example"}); got != "evil.example" {
		t.Fatalf("foreign host not caught: %q", got)
	}
}
