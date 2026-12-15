package main

import "testing"

func TestPushTarget(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"origin", "feature/x"}, "feature/x"},
		{[]string{"origin", "local:remote"}, "remote"},
		{[]string{"origin"}, "main"},
		{[]string{}, "main"},
		{[]string{"-u", "origin", "topic"}, "topic"},
	}
	for _, c := range cases {
		if got := pushTarget(c.args); got != c.want {
			t.Errorf("pushTarget(%v) = %q, want %q", c.args, got, c.want)
		}
	}
}

func TestProtectedBranch(t *testing.T) {
	for _, name := range []string{"main", "master", "refs/heads/main", "origin/main", "MAIN"} {
		if !protectedBranch(name) {
			t.Errorf("%q should be protected", name)
		}
	}
	for _, name := range []string{"feature/x", "agent/topic", "scratch"} {
		if protectedBranch(name) {
			t.Errorf("%q should not be protected", name)
		}
	}
}

// A push to a scratch branch is routine and must not wake anyone up; a push to
// the default branch or a force push is the case the gate exists for.
func TestClassifyPushGating(t *testing.T) {
	cases := []struct {
		args       []string
		wantDanger bool
	}{
		{[]string{"push", "origin", "feature/x"}, false},
		{[]string{"push", "origin", "main"}, true},
		{[]string{"push", "origin"}, true},
		{[]string{"push"}, true},
		{[]string{"push", "--force", "origin", "feature/x"}, true},
		{[]string{"push", "--delete", "origin", "feature/x"}, true},
	}
	for _, c := range cases {
		cls := classify(c.args)
		if cls.Tier != TierRemoteWrite {
			t.Errorf("classify(%v) tier = %v, want remote-write", c.args, cls.Tier)
			continue
		}
		if cls.Danger != c.wantDanger {
			t.Errorf("classify(%v) danger = %v, want %v", c.args, cls.Danger, c.wantDanger)
		}
	}
}
