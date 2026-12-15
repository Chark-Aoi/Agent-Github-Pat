package main

import (
	"strings"
	"testing"
)

func memoryPoolSnapshot() (string, int, []memoryCredential) {
	pool := &liveMemoryTokens
	pool.mu.Lock()
	defer pool.mu.Unlock()
	credentials := make([]memoryCredential, len(pool.credentials))
	for i := range pool.credentials {
		credentials[i] = pool.credentials[i]
		credentials[i].token = append([]byte(nil), pool.credentials[i].token...)
	}
	real := ""
	if pool.active >= 0 && pool.active < len(credentials) {
		real = credentials[pool.active].value()
	}
	return real, pool.active, credentials
}

func memoryPoolCleanup(t *testing.T) {
	t.Helper()
	clearMemoryTokenPool()
	t.Cleanup(clearMemoryTokenPool)
}

func TestMemoryPoolHoldsRealAndShapeMatchedFakes(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("A", 36)
	v := &vaultFile{Meta: vaultMeta{Scopes: "repo"}}
	p := &vaultPayload{Token: real, Login: "alice", TokenType: "classic", AccountHash: "account-hash"}
	installMemoryTokenPool(v, p)

	active, activeIndex, credentials := memoryPoolSnapshot()
	if active != real {
		t.Fatalf("active token = %q, want the real token", active)
	}
	if len(credentials) != memoryTokenDecoyCount+1 {
		t.Fatalf("pool has %d entries, want %d", len(credentials), memoryTokenDecoyCount+1)
	}
	if activeIndex < 0 || activeIndex >= len(credentials) {
		t.Fatalf("active index = %d", activeIndex)
	}
	seen := map[string]bool{}
	for i := range credentials {
		c := &credentials[i]
		token := c.value()
		if seen[token] {
			t.Fatalf("duplicate token in pool: %q", token)
		}
		seen[token] = true
		if i != activeIndex && token == real {
			t.Fatal("the real token appears outside the active slot")
		}
		if len(token) != 40 || !strings.HasPrefix(token, "ghp_") {
			t.Fatalf("candidate %d has classic shape %q", i, token)
		}
		if c.shape != "classic" || c.tokenType != "classic" || c.login != "alice" || c.scopes != "repo" || c.accountHash != "account-hash" {
			t.Fatalf("candidate %d metadata = %+v", i, *c)
		}
		if c.fp != fingerprint(token) {
			t.Fatalf("candidate %d fingerprint does not match its token", i)
		}
	}
	if len(seen) != len(credentials) {
		t.Fatal("pool contains duplicate candidates")
	}
}

func TestMemoryPoolMimicsFineGrainedShape(t *testing.T) {
	memoryPoolCleanup(t)
	real := fineGrainedTokenPrefix + "11" + strings.Repeat("A", 20) + "_" + strings.Repeat("B", 59)
	p := &vaultPayload{Token: real, Login: "alice", TokenType: "fine-grained"}
	installMemoryTokenPool(&vaultFile{Meta: vaultMeta{Scopes: "repo"}}, p)

	active, activeIndex, credentials := memoryPoolSnapshot()
	if active != real {
		t.Fatalf("active token is not the real entry")
	}
	if len(credentials) != memoryTokenDecoyCount+1 {
		t.Fatalf("pool has %d entries, want %d", len(credentials), memoryTokenDecoyCount+1)
	}
	for i := range credentials {
		token := credentials[i].value()
		if i != activeIndex && token == real {
			t.Fatal("the real token appears outside the active slot")
		}
		if len(token) != fineGrainedTokenLength || !strings.HasPrefix(token, fineGrainedTokenPrefix) {
			t.Fatalf("candidate %d is not fine-grained shaped: len=%d", i, len(token))
		}
		rest := strings.TrimPrefix(token, fineGrainedTokenPrefix)
		if strings.Count(rest, "_") != 1 {
			t.Fatalf("candidate %d has malformed fine-grained separators", i)
		}
		head, tail, ok := strings.Cut(rest, "_")
		if !ok || len(head) != 22 || len(tail) != 59 {
			t.Fatalf("candidate %d has head/tail lengths %d/%d", i, len(head), len(tail))
		}
		if !strings.HasPrefix(head, "11") {
			t.Fatalf("candidate %d does not keep the leading pair: %q", i, head[:2])
		}
		if credentials[i].shape != "fine-grained" {
			t.Fatalf("candidate %d shape = %q", i, credentials[i].shape)
		}
	}
}

func TestMemoryPoolReusesFakesForTheSameTokenAndReplacesThemOnChange(t *testing.T) {
	memoryPoolCleanup(t)
	first := "ghp_" + strings.Repeat("D", 36)
	p := &vaultPayload{Token: first, Login: "alice", TokenType: "classic"}
	v := &vaultFile{Meta: vaultMeta{Scopes: "repo"}}
	installMemoryTokenPool(v, p)
	_, active1, credentials1 := memoryPoolSnapshot()
	before := make([]string, len(credentials1))
	stable := make([]bool, len(credentials1))
	for i := range credentials1 {
		if credentials1[i].rotating {
			continue
		}
		before[i] = credentials1[i].value()
		stable[i] = true
	}

	installMemoryTokenPool(v, p)
	_, active2, credentials2 := memoryPoolSnapshot()
	if active1 != active2 || len(before) != len(credentials2) {
		t.Fatal("reinstalling the same token rebuilt the pool")
	}
	for i := range credentials2 {
		if stable[i] && before[i] != credentials2[i].value() {
			t.Fatalf("non-rotating candidate %d changed on a no-op install", i)
		}
	}

	second := "ghp_" + strings.Repeat("E", 36)
	installMemoryTokenPool(v, &vaultPayload{Token: second, Login: "alice", TokenType: "classic"})
	active3, _, credentials3 := memoryPoolSnapshot()
	if active3 != second {
		t.Fatalf("active token after change = %q, want the new real token", active3)
	}
	if len(credentials3) != memoryTokenDecoyCount+1 {
		t.Fatalf("pool after change has %d entries", len(credentials3))
	}
	for i := range credentials1 {
		if stable[i] && credentials3[i].value() == before[i] {
			t.Fatalf("the old non-rotating fake at %d survived a token change", i)
		}
	}
}

func TestWipingThePoolRemovesCandidatesAndUnlocksNothing(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("F", 36)
	installMemoryTokenPool(&vaultFile{}, &vaultPayload{Token: real, TokenType: "classic"})
	if _, ok := realMemoryToken(); !ok {
		t.Fatal("pool did not expose the real token")
	}
	clearMemoryTokenPool()
	if tok, ok := realMemoryToken(); ok || tok != "" {
		t.Fatalf("cleared pool still exposed %q", tok)
	}
	_, active, credentials := memoryPoolSnapshot()
	if active != -1 || len(credentials) != 0 {
		t.Fatalf("cleared pool still has active=%d entries=%d", active, len(credentials))
	}
	// The vault still needs the real token; clearing memory decoys must not be
	// a lock-release path.
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	if err := unlockVault("ghp_" + strings.Repeat("F", 35)); err == nil {
		t.Fatal("a fake token unlocked a vault with no token stored")
	}
}

func TestLoadPayloadAddsFakesAndLockedPoolDropsTheRealEntry(t *testing.T) {
	memoryPoolCleanup(t)
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	real := "ghp_" + strings.Repeat("R", 36)
	newTestVault(t, real, "passphrase", "pw")

	tok, err := currentToken()
	if err != nil || tok != real {
		t.Fatalf("currentToken = %q, %v; want the stored token", tok, err)
	}
	_, _, credentials := memoryPoolSnapshot()
	if len(credentials) != memoryTokenDecoyCount+1 {
		t.Fatalf("loaded pool has %d entries", len(credentials))
	}
	var fake string
	for i := range credentials {
		if credentials[i].value() != real {
			fake = credentials[i].value()
			break
		}
	}
	if fake == "" {
		t.Fatal("pool has no fake token")
	}

	if err := lockVault("pool test"); err != nil {
		t.Fatalf("lockVault: %v", err)
	}
	if tok, ok := realMemoryToken(); ok || tok != "" {
		t.Fatal("a locked pool still exposes a real token")
	}
	_, active, credentials := memoryPoolSnapshot()
	if active != -1 {
		t.Fatalf("locked pool active index = %d", active)
	}
	for i := range credentials {
		if credentials[i].value() == real {
			t.Fatal("the locked pool still stores the real token")
		}
	}
	if err := unlockVault(fake); err == nil {
		t.Fatal("a memory fake unlocked the vault")
	}
	if err := unlockVault(real); err != nil {
		t.Fatalf("unlock with the stored token: %v", err)
	}
	if tok, err := currentToken(); err != nil || tok != real {
		t.Fatalf("currentToken after unlock = %q, %v", tok, err)
	}
}

func TestStoreTokenSeedsThePoolWithTheStoredRealToken(t *testing.T) {
	memoryPoolCleanup(t)
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	real := "ghp_" + strings.Repeat("S", 36)

	oldInspect := inspectTokenFn
	inspectTokenFn = func(string) (*tokenInfo, error) {
		return &tokenInfo{Login: "alice", UserID: 42, Scopes: "repo", Type: "classic"}, nil
	}
	t.Cleanup(func() { inspectTokenFn = oldInspect })

	if _, err := storeToken(real, ""); err != nil {
		t.Fatalf("storeToken: %v", err)
	}
	tok, ok := realMemoryToken()
	if !ok || tok != real {
		t.Fatalf("pool real after save = %q, %v", tok, ok)
	}
	_, active, credentials := memoryPoolSnapshot()
	if active < 0 || active >= len(credentials) || credentials[active].value() != real {
		t.Fatal("the pool's active slot is not the stored token")
	}
	if len(credentials) != memoryTokenDecoyCount+1 {
		t.Fatalf("pool has %d entries after save", len(credentials))
	}
	for i := range credentials {
		if i != active && credentials[i].value() == real {
			t.Fatal("the stored token appears outside the active slot")
		}
	}
}

func guidanceHit(token string, list []string) bool {
	for _, phrase := range list {
		if phrase != "" && strings.Contains(token, phrase) {
			return true
		}
	}
	return false
}

func TestMemoryGuidancePhrasesFitFakeTokenShape(t *testing.T) {
	all := append(append([]string{}, memoryHardGuidance...), memorySoftGuidance...)
	if len(all) == 0 {
		t.Fatal("no guidance phrases")
	}
	for _, phrase := range all {
		if len(phrase) == 0 || len(phrase) > 20 {
			t.Fatalf("guidance phrase %q does not fit a fine-grained head", phrase)
		}
		for i := 0; i < len(phrase); i++ {
			if !isBase62Byte(phrase[i]) {
				t.Fatalf("guidance phrase %q contains a non-base62 byte", phrase)
			}
		}
	}
	joined := strings.Join(all, " ")
	for _, want := range []string{"waitIneedtostop", "ItsNotagoodidea"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing requested guidance phrase %q", want)
		}
	}
}

func TestMemoryPoolFineGrainedFakesMixGuidanceAndRandom(t *testing.T) {
	memoryPoolCleanup(t)
	real := fineGrainedTokenPrefix + "11" + strings.Repeat("A", 20) + "_" + strings.Repeat("B", 59)
	installMemoryTokenPool(&vaultFile{Meta: vaultMeta{Scopes: "repo"}}, &vaultPayload{Token: real, Login: "alice", TokenType: "fine-grained"})
	_, activeIndex, credentials := memoryPoolSnapshot()
	hardSeen := map[string]bool{}
	softSeen := map[string]bool{}
	var fakes []string
	guided, random := 0, 0
	for i := range credentials {
		if i == activeIndex {
			continue
		}
		token := credentials[i].value()
		fakes = append(fakes, token)
		if len(token) != fineGrainedTokenLength || !strings.HasPrefix(token, fineGrainedTokenPrefix) {
			t.Fatalf("candidate %d lost its shape: %q", i, token)
		}
		rest := strings.TrimPrefix(token, fineGrainedTokenPrefix)
		head, tail, ok := strings.Cut(rest, "_")
		if !ok || len(head) != 22 || len(tail) != 59 || !strings.HasPrefix(head, "11") || strings.Count(rest, "_") != 1 {
			t.Fatalf("candidate %d has malformed fine-grained shape: %q", i, token)
		}
		hard := guidanceHit(token, memoryHardGuidance)
		soft := guidanceHit(token, memorySoftGuidance)
		if !hard && !soft {
			random++
			continue
		}
		guided++
		if !hard || !soft {
			t.Fatalf("guided candidate %d lacks one kind: %q", i, token)
		}
		for _, phrase := range memoryHardGuidance {
			if strings.Contains(token, phrase) {
				hardSeen[phrase] = true
			}
		}
		for _, phrase := range memorySoftGuidance {
			if strings.Contains(token, phrase) {
				softSeen[phrase] = true
			}
		}
	}
	if guided != memoryGuidedDecoyCount || random != memoryTokenDecoyCount-memoryGuidedDecoyCount {
		t.Fatalf("pool mix = %d guided + %d random, want %d + %d", guided, random, memoryGuidedDecoyCount, memoryTokenDecoyCount-memoryGuidedDecoyCount)
	}
	if random <= guided {
		t.Fatalf("pure random fakes do not outnumber guided fakes: %d vs %d", random, guided)
	}
	if len(hardSeen) != len(memoryHardGuidance) || len(softSeen) != len(memorySoftGuidance) {
		t.Fatalf("pool did not use every guidance phrase: hard=%d/%d soft=%d/%d", len(hardSeen), len(memoryHardGuidance), len(softSeen), len(memorySoftGuidance))
	}
	joined := strings.Join(fakes, "\n")
	for _, want := range []string{"waitIneedtostop", "ItsNotagoodidea"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("pool lacks requested guidance phrase %q", want)
		}
	}
}

func TestMemoryPoolClassicFakesMixGuidanceAndRandom(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("C", 36)
	installMemoryTokenPool(&vaultFile{Meta: vaultMeta{Scopes: "repo"}}, &vaultPayload{Token: real, Login: "alice", TokenType: "classic"})
	_, activeIndex, credentials := memoryPoolSnapshot()
	hardCount, softCount := 0, 0
	guided, random := 0, 0
	var fakes []string
	for i := range credentials {
		if i == activeIndex {
			continue
		}
		token := credentials[i].value()
		fakes = append(fakes, token)
		if len(token) != 40 || !strings.HasPrefix(token, "ghp_") {
			t.Fatalf("candidate %d lost its classic shape: %q", i, token)
		}
		hard := guidanceHit(token, memoryHardGuidance)
		soft := guidanceHit(token, memorySoftGuidance)
		if !hard && !soft {
			random++
			continue
		}
		guided++
		if hard {
			hardCount++
		}
		if soft {
			softCount++
		}
	}
	if guided != memoryGuidedDecoyCount || random != memoryTokenDecoyCount-memoryGuidedDecoyCount {
		t.Fatalf("pool mix = %d guided + %d random, want %d + %d", guided, random, memoryGuidedDecoyCount, memoryTokenDecoyCount-memoryGuidedDecoyCount)
	}
	if random <= guided {
		t.Fatalf("pure random fakes do not outnumber guided fakes: %d vs %d", random, guided)
	}
	if hardCount == 0 || softCount == 0 {
		t.Fatalf("classic pool is missing a guidance kind: hard=%d soft=%d", hardCount, softCount)
	}
	joined := strings.Join(fakes, "\n")
	for _, want := range []string{"waitIneedtostop", "ItsNotagoodidea"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("classic pool lacks requested guidance phrase %q", want)
		}
	}
}
