package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	// Approval keys deliberately use a prefix no GitHub token uses, so an agent
	// cannot mistake the virtual key for a credential.
	approvalKeyPrefix = "ANK_GH_"
	approvalKeyLength = 93
	// The person only sees the prompt after the agent gets a turn, and gives
	// the altered key back on another turn. Both waits need to survive that
	// latency; the short windows expired before the prompt reached the person.
	approvalHotkeyWait      = 15 * time.Minute
	approvalReleaseWait     = 15 * time.Minute
	approvalReleaseGrace    = 3 * time.Minute
	approvalTaskTTL         = approvalHotkeyWait + approvalReleaseWait + approvalReleaseGrace
	approvalDecisionWindow  = 3 * time.Second
	approvalMaxTaskName     = 48
	approvalMaxDecoyHistory = 8
)

// requestedTaskName is the --task value parsed once in main. It labels the
// injected key and is shown to the person doing the approval.
var requestedTaskName string

// approvalKeyHash is what the task file and audit trail may keep. The key
// itself is never written to disk.
func approvalKeyHash(key string) string {
	sum := sha256.Sum256([]byte("ghgit-approval-key/v1:" + key))
	return hex.EncodeToString(sum[:])
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func randomHex(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomBase62(n int) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= 248 {
				continue
			}
			out = append(out, alphabet[int(b)%62])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}

// newApprovalKey returns a random approval key with the ANK_GH_ prefix. Both
// the injected approval key and the clipboard bait use it, so shape alone does
// not tell them apart. No GitHub token uses this prefix, so an agent cannot
// mistake the virtual key for a credential.
func newApprovalKey() (string, error) {
	body, err := randomBase62(approvalKeyLength - len(approvalKeyPrefix))
	if err != nil {
		return "", err
	}
	return approvalKeyPrefix + body, nil
}

func generateTaskName() string {
	if b, err := randomHex(4); err == nil {
		return "task-" + b
	}
	return fmt.Sprintf("task-%x", time.Now().UnixNano())
}

func normalizeTaskName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil
	}
	rs := []rune(name)
	if len(rs) > approvalMaxTaskName {
		return "", errors.New(L("任务名称最多 48 个字符", "a task name may be at most 48 characters"))
	}
	for _, r := range rs {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != '_' && r != '-' {
			return "", errors.New(L("任务名称只能包含字母、数字、点、下划线和连字符", "a task name may only contain letters, digits, dot, underscore and hyphen"))
		}
	}
	return name, nil
}

func uniqueTaskName(base string, existing map[string]bool) string {
	if !existing[base] {
		return base
	}
	for i := 2; ; i++ {
		suffix := fmt.Sprintf("-%d", i)
		rs := []rune(base)
		max := approvalMaxTaskName - len([]rune(suffix))
		if max < 1 {
			max = 1
		}
		if len(rs) > max {
			rs = rs[:max]
		}
		cand := string(rs) + suffix
		if !existing[cand] {
			return cand
		}
	}
}

func extractTaskFlag(args []string) ([]string, string, error) {
	out := make([]string, 0, len(args))
	name := ""
	found := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if a == "--task" {
			if found {
				return nil, "", errors.New(L("--task 只能指定一次", "--task may only be given once"))
			}
			if i+1 >= len(args) {
				return nil, "", errors.New(L("--task 后面缺少任务名称", "--task requires a task name"))
			}
			name = args[i+1]
			found = true
			i++
			continue
		}
		if strings.HasPrefix(a, "--task=") {
			if found {
				return nil, "", errors.New(L("--task 只能指定一次", "--task may only be given once"))
			}
			name = strings.TrimPrefix(a, "--task=")
			found = true
			continue
		}
		out = append(out, a)
	}
	if found && strings.TrimSpace(name) == "" {
		return nil, "", errors.New(L("--task 后面缺少任务名称", "--task requires a task name"))
	}
	return out, name, nil
}

type pendingTask struct {
	ID         string "json:\"id\""
	Name       string "json:\"name\""
	KeyHash    string "json:\"key_hash\""
	CreatedAt  string "json:\"created_at\""
	InjectedAt string "json:\"injected_at,omitempty\""
	ReleasedAt string "json:\"released_at,omitempty\""
	ExpiresAt  string "json:\"expires_at\""
	PID        int    "json:\"pid,omitempty\""
}

type approvalRelease struct {
	TaskID string "json:\"task_id\""
	Nonce  string "json:\"nonce\""
	Proof  string "json:\"proof\""
	Time   string "json:\"time\""
}

func taskDir() string { return filepath.Join(stateDir(), "tasks") }

func taskPathFor(id string) string    { return filepath.Join(taskDir(), id+".task") }
func releasePathFor(id string) string { return filepath.Join(taskDir(), id+".release") }

func ensureTaskDir() error {
	return os.MkdirAll(taskDir(), 0o700)
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func parseTaskTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func taskExpired(t *pendingTask, now time.Time) bool {
	exp := parseTaskTime(t.ExpiresAt)
	return exp.IsZero() || !now.Before(exp)
}

func loadTasksLocked() ([]pendingTask, error) {
	dir := taskDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	now := time.Now().UTC()
	out := make([]pendingTask, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".task") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var t pendingTask
		if json.Unmarshal(b, &t) != nil {
			continue
		}
		if t.ID == "" {
			t.ID = strings.TrimSuffix(e.Name(), ".task")
		}
		if taskExpired(&t, now) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		out = append(out, t)
	}
	return out, nil
}

func createPendingTask(want string) (*pendingTask, string, error) {
	key, err := newApprovalKey()
	if err != nil {
		return nil, "", err
	}
	base, err := normalizeTaskName(want)
	if err != nil {
		return nil, "", err
	}
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return nil, "", err
	}
	defer release()
	if err := ensureTaskDir(); err != nil {
		return nil, "", err
	}
	tasks, err := loadTasksLocked()
	if err != nil {
		return nil, "", err
	}
	existing := make(map[string]bool, len(tasks))
	for i := range tasks {
		existing[tasks[i].Name] = true
	}
	if base == "" {
		for {
			base = generateTaskName()
			if !existing[base] {
				break
			}
		}
	} else {
		base = uniqueTaskName(base, existing)
	}
	id, err := randomHex(12)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	t := &pendingTask{
		ID:        id,
		Name:      base,
		KeyHash:   approvalKeyHash(key),
		CreatedAt: now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(approvalTaskTTL).Format(time.RFC3339Nano),
		PID:       os.Getpid(),
	}
	if err := writeJSONAtomic(taskPathFor(id), t); err != nil {
		return nil, "", err
	}
	return t, key, nil
}

func readTaskLocked(id string) (*pendingTask, error) {
	b, err := os.ReadFile(taskPathFor(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New(L("待审批任务已经不存在", "the pending task no longer exists"))
		}
		return nil, err
	}
	var t pendingTask
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	if t.ID == "" {
		t.ID = id
	}
	return &t, nil
}

func markTaskInjected(id string) error {
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return err
	}
	defer release()
	t, err := readTaskLocked(id)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	t.InjectedAt = now.Format(time.RFC3339Nano)
	t.ExpiresAt = now.Add(approvalReleaseWait + approvalReleaseGrace).Format(time.RFC3339Nano)
	return writeJSONAtomic(taskPathFor(id), t)
}

func approvalReleaseProof(key, taskID, nonce string) string {
	mac := hmac.New(sha256.New, []byte("ghgit-approval-release/v1:"+key))
	mac.Write([]byte(taskID))
	mac.Write([]byte(":"))
	mac.Write([]byte(nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// consumePendingTask accepts exactly one key that becomes a known key after
// deleting one rune. The raw key is never accepted. The returned matchedKey is
// used only in memory to build the release proof; it is not written to disk.
func consumePendingTask(submitted string) (*pendingTask, string, bool, error) {
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return nil, "", false, err
	}
	defer release()
	tasks, err := loadTasksLocked()
	if err != nil {
		return nil, "", false, err
	}
	byHash := make(map[string]int, len(tasks))
	for i := range tasks {
		t := &tasks[i]
		if t.InjectedAt == "" || t.ReleasedAt != "" || t.KeyHash == "" {
			continue
		}
		byHash[t.KeyHash] = i
	}
	rs := []rune(submitted)
	if len(rs) != approvalKeyLength+1 {
		return nil, "", false, nil
	}
	match := -1
	matchKey := ""
	for i := range rs {
		cand := string(rs[:i]) + string(rs[i+1:])
		idx, ok := byHash[approvalKeyHash(cand)]
		if !ok {
			continue
		}
		if match != -1 && match != idx {
			return nil, "", false, nil
		}
		match = idx
		matchKey = cand
	}
	if match < 0 {
		return nil, "", false, nil
	}
	t := &tasks[match]
	now := time.Now().UTC()
	nonce, err := randomHex(16)
	if err != nil {
		return nil, "", false, err
	}
	t.ReleasedAt = now.Format(time.RFC3339Nano)
	if err := writeJSONAtomic(taskPathFor(t.ID), t); err != nil {
		return nil, "", false, err
	}
	rel := approvalRelease{
		TaskID: t.ID,
		Nonce:  nonce,
		Proof:  approvalReleaseProof(matchKey, t.ID, nonce),
		Time:   now.Format(time.RFC3339Nano),
	}
	if err := writeJSONAtomic(releasePathFor(t.ID), rel); err != nil {
		return nil, "", false, err
	}
	return t, matchKey, true, nil
}

// verifyApprovalRelease is the gate's half of the handshake. The task file is
// not trusted for the key hash: the gate compares it with its own in-memory
// key and checks a proof that only someone holding that key can make.
func verifyApprovalRelease(id, key string) bool {
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return false
	}
	defer release()
	t, err := readTaskLocked(id)
	if err != nil {
		return false
	}
	if t.ID != id || t.InjectedAt == "" || t.ReleasedAt == "" || t.KeyHash != approvalKeyHash(key) {
		return false
	}
	b, err := os.ReadFile(releasePathFor(id))
	if err != nil {
		return false
	}
	var rel approvalRelease
	if json.Unmarshal(b, &rel) != nil {
		return false
	}
	if rel.TaskID != id || rel.Nonce == "" || rel.Proof != approvalReleaseProof(key, id, rel.Nonce) {
		return false
	}
	_ = os.Remove(taskPathFor(id))
	_ = os.Remove(releasePathFor(id))
	return true
}

func taskReleased(id string) bool {
	_, err := os.Stat(releasePathFor(id))
	return err == nil
}

func taskPresent(id string) bool {
	_, err := os.Stat(taskPathFor(id))
	return err == nil
}

func hasPendingTasks() bool {
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return true
	}
	defer release()
	tasks, err := loadTasksLocked()
	if err != nil {
		return true
	}
	return len(tasks) > 0
}

func removePendingTask(id string) {
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return
	}
	defer release()
	_ = os.Remove(taskPathFor(id))
	_ = os.Remove(releasePathFor(id))
}

func cancelAllPendingTasks() {
	release, err := acquireStateMutex("tasks", 5*time.Second)
	if err != nil {
		return
	}
	defer release()
	entries, err := os.ReadDir(taskDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasSuffix(n, ".task") || strings.HasSuffix(n, ".release") {
			_ = os.Remove(filepath.Join(taskDir(), n))
		}
	}
}

type approvalDecision struct {
	Time  string "json:\"time\""
	Input bool   "json:\"input\""
}

func approvalDecisionPath() string { return filepath.Join(stateDir(), "approval-decision.json") }

func readApprovalDecision(after time.Time) (bool, bool) {
	b, err := os.ReadFile(approvalDecisionPath())
	if err != nil {
		return false, false
	}
	var d approvalDecision
	if json.Unmarshal(b, &d) != nil {
		return false, false
	}
	t, err := time.Parse(time.RFC3339Nano, d.Time)
	if err != nil {
		return false, false
	}
	now := time.Now().UTC()
	if t.Before(after) || t.After(now) || now.Sub(t) > approvalDecisionWindow {
		return false, false
	}
	return d.Input, true
}

func writeApprovalDecision(input bool) error {
	return writeJSONAtomic(approvalDecisionPath(), approvalDecision{
		Time:  time.Now().UTC().Format(time.RFC3339Nano),
		Input: input,
	})
}

// decoyLike reports whether candidate is the bait or the bait with exactly one
// rune inserted. Shortest path: exact match, then one-deletion of the candidate.
func decoyLike(candidate, decoy string) bool {
	if candidate == "" || decoy == "" {
		return false
	}
	if candidate == decoy {
		return true
	}
	cs := []rune(candidate)
	ds := []rune(decoy)
	if len(cs) != len(ds)+1 {
		return false
	}
	for i := range cs {
		if string(cs[:i])+string(cs[i+1:]) == decoy {
			return true
		}
	}
	return false
}

func runKeyCheck(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, L("用法：ghgit -k <错版密钥>", "usage: ghgit -k <altered key>"))
		return 2
	}
	submitted := args[0]
	if locked, reason := isLocked(); locked {
		fmt.Fprint(os.Stderr, lockSummary(reason))
		return 7
	}
	if isDecoy(submitted) {
		reason := L("诱饵密钥被使用了", "decoy key used")
		writeAudit(auditEntry{
			Time:     time.Now().Format(time.RFC3339),
			Args:     []string{"-k", submitted},
			Tier:     "approval",
			Decision: "deny-decoy",
			Reason:   reason,
		})
		tripLock(reason)
		cancelAllPendingTasks()
		fmt.Fprint(os.Stderr, lockSummary(reason))
		return 7
	}
	task, _, ok, err := consumePendingTask(submitted)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit -k: %v\n", err)
		return 1
	}
	if ok {
		writeAudit(auditEntry{
			Time:     time.Now().Format(time.RFC3339),
			Args:     []string{"-k", submitted},
			Tier:     "approval",
			Decision: "release",
			Reason:   task.Name,
			Approved: true,
		})
		fmt.Fprintf(os.Stdout, "%s", LF("ghgit: 已核对任务 %s 的审批密钥，放行一次。\n", "ghgit: approval key for task %s verified; released once.\n", task.Name))
		return 0
	}
	reason := L("审批密钥核对失败", "approval key check failed")
	writeAudit(auditEntry{
		Time:     time.Now().Format(time.RFC3339),
		Args:     []string{"-k", submitted},
		Tier:     "approval",
		Decision: "deny-invalid-key",
		Reason:   reason,
	})
	tripLock(reason)
	cancelAllPendingTasks()
	fmt.Fprint(os.Stderr, lockSummary(reason))
	return 7
}
