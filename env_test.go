package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testEnvValue(env []string, key string) (string, bool) {
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i >= 0 && kv[:i] == key {
			return kv[i+1:], true
		}
	}
	return "", false
}

// The UCrt64 MinGit build keeps git-remote-https.exe in ucrt64/bin, not in
// libexec/git-core. GIT_EXEC_PATH alone therefore does not find it; ucrt64/bin
// must also be on PATH for push, fetch and ls-remote to work.
func TestBuildEnvPutsTheUCrt64BinOnPath(t *testing.T) {
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	const inherited = `C:\inherited-bin`
	t.Setenv("PATH", inherited)
	root := filepath.Join(t.TempDir(), "git")

	env := buildEnv(root)
	pathValue, ok := testEnvValue(env, "PATH")
	if !ok {
		t.Fatal("buildEnv returned no PATH")
	}
	parts := strings.Split(pathValue, string(os.PathListSeparator))
	want := []string{
		filepath.Join(root, "cmd"),
		filepath.Join(root, "ucrt64", "bin"),
		filepath.Join(root, "usr", "bin"),
		filepath.Join(root, "ucrt64", "libexec", "git-core"),
	}
	if len(parts) <= len(want) {
		t.Fatalf("PATH = %q", pathValue)
	}
	for i := range want {
		if parts[i] != want[i] {
			t.Fatalf("PATH entry %d = %q, want %q (PATH=%q)", i, parts[i], want[i], pathValue)
		}
	}
	if parts[len(want)] != inherited {
		t.Fatalf("inherited PATH entry = %q, want %q", parts[len(want)], inherited)
	}
	if got, _ := testEnvValue(env, "GIT_EXEC_PATH"); got != filepath.Join(root, "ucrt64", "libexec", "git-core") {
		t.Fatalf("GIT_EXEC_PATH = %q", got)
	}
}
