package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// The MinGit tree is carried inside ghgit.exe, so a release is one file. The
// archive is the contents of a Git for Windows MinGit (UCrt64) tree without a
// wrapping directory; its license files are part of it.
//
//go:embed assets/mingit.zip
var embeddedMinGit []byte

// resolveGitRoot uses an existing tree when one is already in place. Otherwise
// it unpacks the embedded MinGit next to the executable, in base/git, so the
// first git command works without a separate download or installation step.
func resolveGitRoot(base string) (string, error) {
	for _, c := range []string{
		filepath.Join(base, "git"),
		filepath.Join(base, "dist", "git"),
		filepath.Join(base, "..", "dist", "git"),
	} {
		if isGitRoot(c) {
			return absGitPath(c), nil
		}
	}
	return extractEmbeddedGit(base)
}

// extractEmbeddedGit unpacks into a temporary directory and only then renames
// it to git. A crash or a failed extraction can therefore never leave a
// half-written directory that isGitRoot would mistake for a complete tree.
func extractEmbeddedGit(base string) (string, error) {
	target := filepath.Join(base, "git")
	if isGitRoot(target) {
		return absGitPath(target), nil
	}

	tmp, err := os.MkdirTemp(base, ".ghgit-git-")
	if err != nil {
		return "", err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(tmp)
		}
	}()

	if err := unpackZipTo(tmp, embeddedMinGit); err != nil {
		return "", err
	}
	if !isGitRoot(tmp) {
		return "", fmt.Errorf("embedded git archive contains no git.exe")
	}
	if err := os.Rename(tmp, target); err != nil {
		// Two ghgit processes can start together on a first run. If the other
		// one won the rename, its tree is just as good as ours.
		if isGitRoot(target) {
			return absGitPath(target), nil
		}
		return "", err
	}
	committed = true
	return absGitPath(target), nil
}

func absGitPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func unpackZipTo(dest string, data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	dest = filepath.Clean(dest)
	for _, f := range zr.File {
		if err := unpackZipEntry(dest, f); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}

func unpackZipEntry(dest string, f *zip.File) error {
	name := f.Name
	if name == "" || strings.IndexByte(name, 0) >= 0 || strings.ContainsAny(name, ":\\") {
		return fmt.Errorf("invalid path")
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." || path.IsAbs(clean) || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("path escapes the extraction directory")
	}

	target := filepath.Join(dest, filepath.FromSlash(clean))
	rel, err := filepath.Rel(dest, target)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("path escapes the extraction directory")
	}

	mode := f.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("symlinks are not allowed")
	}
	if f.FileInfo().IsDir() {
		return os.MkdirAll(target, 0o755)
	}
	if !mode.IsRegular() {
		return fmt.Errorf("unsupported file type")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}

	perm := mode.Perm()
	if perm == 0 {
		perm = 0o644
	} else {
		// The tree must stay writable for its owner; a read-only flag copied
		// from the archive would also make later updates fail on Windows.
		perm |= 0o600
	}
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
