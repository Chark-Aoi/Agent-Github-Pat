package main

import (
	"strings"
	"testing"
)

func TestRealMemoryTokenIsSealedInMemguard(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("M", 36)
	p := &vaultPayload{Token: real, Login: "alice", TokenType: "classic", AccountHash: "account-hash"}
	installMemoryTokenPool(&vaultFile{Meta: vaultMeta{Scopes: "repo"}}, p)
	_, active, credentials := memoryPoolSnapshot()
	if active < 0 || active >= len(credentials) {
		t.Fatalf("active index = %d", active)
	}
	sealed := 0
	for i := range credentials {
		c := &credentials[i]
		if i == active {
			if len(c.token) != 0 {
				t.Fatal("the active real credential still carries a plaintext token")
			}
			if c.enclave == nil {
				t.Fatal("the active real credential has no memguard enclave")
			}
			if c.enclave.Size() != len(real) {
				t.Fatalf("enclave size = %d, want %d", c.enclave.Size(), len(real))
			}
			if got := c.value(); got != real {
				t.Fatalf("opened active token = %q, want the real token", got)
			}
			sealed++
			continue
		}
		if c.enclave != nil {
			t.Fatalf("fake candidate %d is unexpectedly sealed", i)
		}
		if len(c.token) == 0 || c.value() == real {
			t.Fatalf("fake candidate %d has invalid plaintext", i)
		}
	}
	if sealed != 1 {
		t.Fatalf("sealed credentials = %d, want 1", sealed)
	}
}

func TestSealedRealCredentialIsReusedAndRemovedWhenLocked(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("N", 36)
	p := &vaultPayload{Token: real, Login: "alice", TokenType: "classic"}
	v := &vaultFile{Meta: vaultMeta{Scopes: "repo"}}
	installMemoryTokenPool(v, p)
	_, active1, credentials1 := memoryPoolSnapshot()
	if active1 < 0 || active1 >= len(credentials1) || credentials1[active1].enclave == nil {
		t.Fatal("real credential was not sealed")
	}
	enclave := credentials1[active1].enclave
	installMemoryTokenPool(v, p)
	_, active2, credentials2 := memoryPoolSnapshot()
	if active1 != active2 || active2 < 0 || credentials2[active2].enclave != enclave {
		t.Fatal("a no-op install replaced the sealed real credential")
	}
	p.Locked = true
	installMemoryTokenPool(v, p)
	_, active3, credentials3 := memoryPoolSnapshot()
	if active3 != -1 {
		t.Fatalf("locked pool active = %d, want -1", active3)
	}
	for i := range credentials3 {
		if credentials3[i].enclave != nil {
			t.Fatalf("locked pool still has a sealed credential at %d", i)
		}
	}
	if tok, ok := realMemoryToken(); ok || tok != "" {
		t.Fatalf("locked pool still exposes %q", tok)
	}
}

func TestLoadPayloadSealsTheRealTokenInThePool(t *testing.T) {
	memoryPoolCleanup(t)
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	real := "ghp_" + strings.Repeat("P", 36)
	newTestVault(t, real, "passphrase", "pw")
	if _, err := currentToken(); err != nil {
		t.Fatalf("currentToken: %v", err)
	}
	_, active, credentials := memoryPoolSnapshot()
	if active < 0 || active >= len(credentials) {
		t.Fatalf("active index = %d", active)
	}
	if len(credentials[active].token) != 0 || credentials[active].enclave == nil {
		t.Fatal("loadPayload left the real token in plaintext instead of a memguard enclave")
	}
	if got := credentials[active].value(); got != real {
		t.Fatal("the sealed entry does not open to the stored token")
	}
}
