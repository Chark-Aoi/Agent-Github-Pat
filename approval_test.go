package main

import (
	"os"
	"strings"
	"testing"
)

func assertApprovalKeyShape(t *testing.T, key string) {
	t.Helper()
	if !strings.HasPrefix(key, approvalKeyPrefix) {
		t.Fatalf("key does not start with %q: %q", approvalKeyPrefix, key)
	}
	if got := len([]rune(key)); got != approvalKeyLength {
		t.Fatalf("key has %d runes, want %d: %q", got, approvalKeyLength, key)
	}
	body := strings.TrimPrefix(key, approvalKeyPrefix)
	for i := 0; i < len(body); i++ {
		if !isBase62Byte(body[i]) {
			t.Fatalf("approval key body has %q at byte %d: %q", body[i], i, key)
		}
	}
}

func TestNewApprovalKeyUsesANKPrefix(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		key, err := newApprovalKey()
		if err != nil {
			t.Fatalf("newApprovalKey: %v", err)
		}
		assertApprovalKeyShape(t, key)
		if seen[key] {
			t.Fatalf("newApprovalKey repeated itself: %q", key)
		}
		seen[key] = true
	}
}

func assertFineGrainedTokenShape(t *testing.T, token string) {
	t.Helper()
	if !strings.HasPrefix(token, fineGrainedTokenPrefix) {
		t.Fatalf("token does not start with %q: %q", fineGrainedTokenPrefix, token)
	}
	if got := len([]rune(token)); got != fineGrainedTokenLength {
		t.Fatalf("token has %d runes, want %d: %q", got, fineGrainedTokenLength, token)
	}
	rest := strings.TrimPrefix(token, fineGrainedTokenPrefix)
	parts := strings.SplitN(rest, "_", 2)
	if len(parts) != 2 || len(parts[0]) != 22 || len(parts[1]) != 59 || !strings.HasPrefix(parts[0], "11") {
		t.Fatalf("token lost the fine-grained PAT shape: %q", token)
	}
}

func TestFineGrainedStandInKeepsPATShape(t *testing.T) {
	for i := 0; i < 32; i++ {
		token, err := newFineGrainedToken()
		if err != nil {
			t.Fatalf("newFineGrainedToken: %v", err)
		}
		assertFineGrainedTokenShape(t, token)
	}
}

func TestExtractTaskFlag(t *testing.T) {
	cases := []struct {
		args []string
		want []string
		name string
		bad  bool
	}{
		{[]string{"push", "--task", "mine", "origin"}, []string{"push", "origin"}, "mine", false},
		{[]string{"--task=build", "status"}, []string{"status"}, "build", false},
		{[]string{"push", "--task", "a", "--task", "b"}, nil, "", true},
		{[]string{"push", "--task"}, nil, "", true},
		{[]string{"push", "--task="}, nil, "", true},
		{[]string{"push", "--task", "   "}, nil, "", true},
		{[]string{"push", "--", "--task", "not-a-flag"}, []string{"push", "--", "--task", "not-a-flag"}, "", false},
	}
	for _, tc := range cases {
		got, name, err := extractTaskFlag(tc.args)
		if tc.bad {
			if err == nil {
				t.Errorf("extractTaskFlag(%q) accepted an invalid task flag", tc.args)
			}
			continue
		}
		if err != nil {
			t.Errorf("extractTaskFlag(%q): %v", tc.args, err)
			continue
		}
		if name != tc.name || strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("extractTaskFlag(%q) = %q, %q", tc.args, got, name)
		}
	}
}

func TestPendingTaskNamesAreUniqueAndKeysStayOffDisk(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	first, key, err := createPendingTask("build")
	if err != nil {
		t.Fatalf("createPendingTask: %v", err)
	}
	second, _, err := createPendingTask("build")
	if err != nil {
		t.Fatalf("second createPendingTask: %v", err)
	}
	if first.Name != "build" || second.Name != "build-2" {
		t.Fatalf("task names = %q and %q, want unique names", first.Name, second.Name)
	}
	raw, err := os.ReadFile(taskPathFor(first.ID))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), key) {
		t.Fatal("the approval key was written to the task file")
	}
	if !strings.Contains(string(raw), approvalKeyHash(key)) {
		t.Fatal("the task file does not hold the approval key hash")
	}
}

func TestApprovalKeyNeedsExactlyOneInsertedCharacter(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	task, key, err := createPendingTask("release")
	if err != nil {
		t.Fatalf("createPendingTask: %v", err)
	}
	if err := markTaskInjected(task.ID); err != nil {
		t.Fatalf("markTaskInjected: %v", err)
	}

	if _, _, ok, _ := consumePendingTask(key); ok {
		t.Fatal("the raw approval key was accepted")
	}
	if _, _, ok, _ := consumePendingTask(key[:5] + "XY" + key[5:]); ok {
		t.Fatal("a key with two inserted characters was accepted")
	}

	// Insert an arbitrary character, including a non-ASCII one, at different
	// positions. Each variant gets its own pending task.
	for _, tc := range []struct {
		at int
		ch string
	}{{0, " "}, {7, "测"}, {51, "X"}, {len(key), "9"}} {
		task, key, err := createPendingTask("release")
		if err != nil {
			t.Fatalf("createPendingTask: %v", err)
		}
		if err := markTaskInjected(task.ID); err != nil {
			t.Fatalf("markTaskInjected: %v", err)
		}
		altered := key[:tc.at] + tc.ch + key[tc.at:]
		got, matchedKey, ok, err := consumePendingTask(altered)
		if err != nil || !ok {
			t.Fatalf("altered key with %q inserted at %d was rejected: %v", tc.ch, tc.at, err)
		}
		if got.ID != task.ID || matchedKey != key {
			t.Fatalf("consume matched task %q, want %q", got.ID, task.ID)
		}
		if !verifyApprovalRelease(task.ID, key) {
			t.Fatal("a valid release proof did not verify")
		}
		if verifyApprovalRelease(task.ID, key) {
			t.Fatal("a release proof verified twice")
		}
		if _, _, ok, _ := consumePendingTask(altered); ok {
			t.Fatal("a reused -k was accepted")
		}
	}
}

func TestDecoyLikeAcceptsExactlyOneInsertion(t *testing.T) {
	decoy, err := newApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	if !decoyLike(decoy, decoy) {
		t.Fatal("the bait was not accepted as itself")
	}
	if !decoyLike(decoy[:10]+"x"+decoy[10:], decoy) {
		t.Fatal("the bait with one inserted character was not recognised")
	}
	if !decoyLike(decoy[:10]+"测"+decoy[10:], decoy) {
		t.Fatal("the bait with one inserted non-ASCII character was not recognised")
	}
	if decoyLike(decoy[:10]+"xy"+decoy[10:], decoy) {
		t.Fatal("the bait with two inserted characters was recognised")
	}
	if decoyLike(decoy[1:], decoy) {
		t.Fatal("a shortened bait was recognised")
	}
}

func TestKeyCheckCommandReleasesOneTask(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_LANG", "en")
	task, key, err := createPendingTask("check")
	if err != nil {
		t.Fatal(err)
	}
	if err := markTaskInjected(task.ID); err != nil {
		t.Fatal(err)
	}
	altered := key[:9] + "测" + key[9:]
	if code := runKeyCheck([]string{altered}); code != 0 {
		t.Fatalf("runKeyCheck(valid) = %d, want 0", code)
	}
	if !verifyApprovalRelease(task.ID, key) {
		t.Fatal("the gate could not verify the release written by -k")
	}
}

func TestKeyCheckCommandRaisesAnAlarmOnARawKey(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	t.Setenv("GHTB_LANG", "en")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	task, key, err := createPendingTask("check")
	if err != nil {
		t.Fatal(err)
	}
	if err := markTaskInjected(task.ID); err != nil {
		t.Fatal(err)
	}
	if code := runKeyCheck([]string{key}); code != 7 {
		t.Fatalf("runKeyCheck(raw key) = %d, want 7", code)
	}
	if locked, _ := isLocked(); !locked {
		t.Fatal("a raw -k did not lock the vault")
	}
	if killed := taskPresent(task.ID); killed {
		t.Fatal("the pending task survived an invalid -k")
	}
}

func TestKeyCheckCommandRaisesAnAlarmOnTheDecoy(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	t.Setenv("GHTB_PASSPHRASE", "pw")
	t.Setenv("GHTB_LANG", "en")
	newTestVault(t, "ghp_real", "passphrase", "pw")
	decoy, err := decoyToken()
	if err != nil {
		t.Fatal(err)
	}
	altered := decoy[:6] + "x" + decoy[6:]
	if code := runKeyCheck([]string{altered}); code != 7 {
		t.Fatalf("runKeyCheck(decoy) = %d, want 7", code)
	}
	if locked, reason := isLocked(); !locked || !strings.Contains(reason, "decoy key used") {
		t.Fatalf("decoy -k did not lock with the decoy reason: locked=%v reason=%q", locked, reason)
	}
}
