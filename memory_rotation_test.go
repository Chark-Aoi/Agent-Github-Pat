package main

import (
	"strings"
	"testing"
	"time"
)

func TestMemoryRotationDelayIsRandomWithinBounds(t *testing.T) {
	seen := make(map[time.Duration]struct{})
	for i := 0; i < 100; i++ {
		d := memoryRotationDelay()
		if d < memoryRotationMinInterval || d > memoryRotationMaxInterval {
			t.Fatalf("rotation delay %v outside [%v, %v]", d, memoryRotationMinInterval, memoryRotationMaxInterval)
		}
		seen[d] = struct{}{}
	}
	if len(seen) < 2 {
		t.Fatal("rotation delay did not vary across draws")
	}
}

func TestMemoryPoolRotatesPureRandomFakes(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("G", 36)
	installMemoryTokenPool(&vaultFile{Meta: vaultMeta{Scopes: "repo"}}, &vaultPayload{Token: real, Login: "alice", TokenType: "classic"})
	_, active1, first := memoryPoolSnapshot()
	before := make([]string, len(first))
	rotating := 0
	for i := range first {
		before[i] = first[i].value()
		if first[i].rotating {
			rotating++
			if len(before[i]) != 40 || !strings.HasPrefix(before[i], "ghp_") {
				t.Fatalf("rotating candidate %d has wrong shape", i)
			}
			if guidanceHit(before[i], memoryHardGuidance) || guidanceHit(before[i], memorySoftGuidance) {
				t.Fatalf("rotating candidate %d carries guidance", i)
			}
		}
	}
	if rotating != memoryRotatingDecoyCount {
		t.Fatalf("rotating candidates = %d, want %d", rotating, memoryRotatingDecoyCount)
	}
	rotateMemoryPool()
	_, active2, second := memoryPoolSnapshot()
	if active1 != active2 || second[active1].value() != real {
		t.Fatal("rotation moved or changed the real entry")
	}
	changed := 0
	for i := range second {
		if !first[i].rotating {
			if second[i].value() != before[i] {
				t.Fatalf("non-rotating candidate %d changed during rotation", i)
			}
			continue
		}
		if second[i].value() == before[i] {
			t.Fatalf("rotating candidate %d did not change", i)
		}
		if !second[i].rotating {
			t.Fatalf("rotating candidate %d lost its flag", i)
		}
		if second[i].shape != "classic" || second[i].tokenType != "classic" || second[i].login != "alice" || second[i].scopes != "repo" || second[i].fp != fingerprint(second[i].value()) {
			t.Fatalf("rotated candidate %d lost metadata or fingerprint", i)
		}
		changed++
	}
	if changed != memoryRotatingDecoyCount {
		t.Fatalf("rotated candidates = %d, want %d", changed, memoryRotatingDecoyCount)
	}
}

func TestMemoryRotatorRefreshesInTheBackground(t *testing.T) {
	memoryPoolCleanup(t)
	real := "ghp_" + strings.Repeat("H", 36)
	installMemoryTokenPool(&vaultFile{Meta: vaultMeta{Scopes: "repo"}}, &vaultPayload{Token: real, Login: "alice", TokenType: "classic"})
	_, _, first := memoryPoolSnapshot()
	idx := -1
	for i := range first {
		if first[i].rotating {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("pool has no rotating candidate")
	}
	old := first[idx].value()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, _, current := memoryPoolSnapshot()
		if current[idx].value() != old {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("rotating candidate did not refresh in the background")
}
