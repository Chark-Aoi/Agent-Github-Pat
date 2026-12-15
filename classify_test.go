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

// Every push hands a credential to git and is gated. A push to a scratch
// branch is not dangerous, but it still needs the token; Danger only records
// how destructive the push would be if it were allowed.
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
		if !cls.NeedsToken {
			t.Errorf("classify(%v) needs a token = false, want true", c.args)
		}
	}
}

func TestOnlyPushNeedsToken(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"push", "origin", "feature/x"}, true},
		{[]string{"push"}, true},
		{[]string{"pull"}, false},
		{[]string{"fetch"}, false},
		{[]string{"clone", "https://github.com/o/r"}, false},
		{[]string{"ls-remote", "origin"}, false},
		{[]string{"remote", "set-url", "origin", "https://github.com/o/r"}, false},
		{[]string{"remote", "add", "origin", "https://github.com/o/r"}, false},
	}
	for _, c := range cases {
		if got := classify(c.args).NeedsToken; got != c.want {
			t.Errorf("classify(%v) needs a token = %v, want %v", c.args, got, c.want)
		}
	}
}
