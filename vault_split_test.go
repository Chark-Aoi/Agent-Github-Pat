package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// sealLegacyV2ForTest writes a version 2 vault (one encrypted block with the
// token inside) so migration can be checked after version 3 landed.
func sealLegacyV2ForTest(t *testing.T, p *vaultPayload, pass string) *vaultFile {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, kdfIter, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, nonce, raw, []byte(aadString))
	return &vaultFile{
		Version: 2,
		Mode:    "passphrase",
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Data:    base64.StdEncoding.EncodeToString(ct),
		Meta:    vaultMeta{Alias: "default", Login: "tester", CreatedAt: "2026-01-01T00:00:00Z"},
	}
}

func TestStatePathsDoNotDecryptTheTokenBlock(t *testing.T) {
	withProductionAccountState(t)
	real := "ghp_" + strings.Repeat("Q", 36)
	newTestVault(t, real, "passphrase", "pw")
	v, err := readVault()
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != vaultVersion || v.State == "" || v.Data == "" {
		t.Fatalf("new vault layout = version %d, state %d bytes, data %d bytes", v.Version, len(v.State), len(v.Data))
	}
	// Destroy only the token block. State-only paths must keep working, and a
	// path that really needs the token must fail instead of silently using it.
	v.Data = base64.StdEncoding.EncodeToString([]byte("the token block is not here"))
	if err := writeVault(v); err != nil {
		t.Fatal(err)
	}
	_, p, err := loadPayloadMetadata()
	if err != nil {
		t.Fatalf("loadPayloadMetadata: %v", err)
	}
	if p.Token != "" {
		t.Fatal("metadata path returned the token")
	}
	if !p.HasToken {
		t.Fatal("state does not record that a token exists")
	}
	if locked, _ := isLocked(); locked {
		t.Fatal("state-only lock check failed")
	}
	if err := lockVault("state only"); err != nil {
		t.Fatalf("lockVault without the token block: %v", err)
	}
	if locked, _ := isLocked(); !locked {
		t.Fatal("vault did not lock")
	}
	if err := unlockVault(real); err != nil {
		t.Fatalf("unlockVault without the token block: %v", err)
	}
	if _, err := currentToken(); err == nil {
		t.Fatal("currentToken opened a vault whose token block is corrupt")
	}
}

func TestLegacyV2VaultOpensAndMigrates(t *testing.T) {
	withProductionAccountState(t)
	real := "ghp_" + strings.Repeat("L", 36)
	legacy := &vaultPayload{
		Token:       real,
		Login:       "tester",
		HotkeyHash:  "legacy-hotkey",
		TokenType:   "classic",
		AccountHash: "legacy-account-hash",
	}
	if err := writeVault(sealLegacyV2ForTest(t, legacy, "pw")); err != nil {
		t.Fatal(err)
	}
	if tok, err := openToken(sealLegacyV2ForTest(t, legacy, "pw"), "pw"); err != nil || tok != real {
		t.Fatalf("legacy seal/open = %q, %v", tok, err)
	}
	if err := lockVault("legacy lock"); err != nil {
		t.Fatalf("lockVault on legacy vault: %v", err)
	}
	v, err := readVault()
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != vaultVersion {
		t.Fatalf("legacy vault stayed at version %d after a state write", v.Version)
	}
	if err := unlockVault(real); err != nil {
		t.Fatalf("unlock after migration: %v", err)
	}
	if tok, err := currentToken(); err != nil || tok != real {
		t.Fatalf("currentToken after migration = %q, %v", tok, err)
	}
}
