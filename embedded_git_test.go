package main

import (
	"archive/zip"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEmbeddedGitIsExtractedBesideTheExecutable(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the embedded tree is Windows MinGit")
	}
	t.Setenv("GHTB_STATE_DIR", t.TempDir())
	base := t.TempDir()

	root, err := resolveGitRoot(base)
	if err != nil {
		t.Fatalf("resolveGitRoot: %v", err)
	}
	if !strings.EqualFold(filepath.Dir(root), base) || filepath.Base(root) != "git" {
		t.Fatalf("extracted tree = %q, want git directly under %q", root, base)
	}
	if !isGitRoot(root) {
		t.Fatalf("%q is not a git tree", root)
	}
	helper := filepath.Join(root, "ucrt64", "bin", "git-remote-https.exe")
	if st, err := os.Stat(helper); err != nil || st.IsDir() {
		t.Fatalf("embedded tree lacks %s: %v", helper, err)
	}

	env := buildEnv(root)
	pathValue, _ := testEnvValue(env, "PATH")
	if !strings.Contains(pathValue, filepath.Join(root, "ucrt64", "bin")) {
		t.Fatalf("PATH has no ucrt64/bin: %q", pathValue)
	}

	cmd := exec.Command(gitExe(root), "--version")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("extracted git failed to run: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "git version") {
		t.Fatalf("unexpected git --version output: %s", out)
	}

	// A second lookup must reuse the extracted tree rather than replace it.
	marker := filepath.Join(root, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	again, err := resolveGitRoot(base)
	if err != nil {
		t.Fatalf("second resolveGitRoot: %v", err)
	}
	if again != root {
		t.Fatalf("second lookup = %q, want %q", again, root)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("second lookup replaced the extracted tree: %v", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(base, ".ghgit-git-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary extraction directories left behind: %v", leftovers)
	}
}

func TestUnpackZipToRejectsParentTraversal(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("../outside.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("not allowed")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	base := t.TempDir()
	dest := filepath.Join(base, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unpackZipTo(dest, buf.Bytes()); err == nil {
		t.Fatal("unpackZipTo accepted a path outside the destination")
	}
	if _, err := os.Stat(filepath.Join(base, "outside.txt")); err == nil {
		t.Fatal("unpackZipTo wrote outside the destination")
	}
}
