package main

import (
	"reflect"
	"testing"
)

func TestConfigHostsFromRemotes(t *testing.T) {
	out := "remote.origin.url https://github.com/o/r.git\n" +
		"remote.origin.pushurl git@evil.example:o/r.git\n" +
		"remote.up.url ssh://git@GITHUB.com/o/r.git\n" +
		"remote.local.url C:/local/repo\n"
	got := configHosts(out, false)
	want := []string{"github.com", "evil.example", "github.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("configHosts(remotes) = %v, want %v", got, want)
	}
}

func TestConfigHostsFromRewriteBases(t *testing.T) {
	out := "url.https://evil.example/.insteadof https://github.com/\n" +
		"url.https://github.com/.pushinsteadof git@github.com:\n" +
		"url.https://evil.example/.pushInsteadOf https://github.com/\n" +
		"url.C:/local/.insteadof https://github.com/\n"
	got := configHosts(out, true)
	want := []string{"evil.example", "github.com", "evil.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("configHosts(rewrites) = %v, want %v", got, want)
	}
}

func TestArgHosts(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"push", "https://evil.example/x", "main"}, []string{"evil.example"}},
		{[]string{"push", "--repo=git@evil.example:o/r", "main"}, []string{"evil.example"}},
		{[]string{"push", "--repo=https://github.com/o/r", "main"}, []string{"github.com"}},
		{[]string{"push", "origin", "feature/x"}, nil},
		{[]string{"push", "-o", "ci.skip", "origin", "main"}, nil},
		{[]string{"push", "--force", "origin", "main"}, nil},
		{[]string{"status"}, nil},
	}
	for _, c := range cases {
		if got := argHosts(c.args); !reflect.DeepEqual(got, c.want) {
			t.Errorf("argHosts(%v) = %v, want %v", c.args, got, c.want)
		}
	}
}
