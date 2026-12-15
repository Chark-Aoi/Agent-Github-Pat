package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var dropEnv = map[string]bool{
	"GITHUB_TOKEN": true, "GH_TOKEN": true, "GITHUB_ENTERPRISE_TOKEN": true,
	"GIT_ASKPASS": true, "SSH_AUTH_SOCK": true, "SSH_ASKPASS": true,
	"GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_CONFIG": true,
	"GIT_CONFIG_PARAMETERS": true, "GIT_CONFIG_COUNT": true,
	"GIT_CONFIG_SYSTEM": true, "GIT_CONFIG_NOSYSTEM": true,
	"GCM_CREDENTIAL_STORE": true, "GCM_INTERACTIVE": true,
	// Anything that makes git echo what it sends, headers included.
	"GIT_TRACE": true, "GIT_TRACE2": true, "GIT_TRACE2_EVENT": true,
	"GIT_TRACE2_PERF": true, "GIT_TRACE_CURL": true, "GIT_TRACE_CURL_NO_DATA": true,
	"GIT_TRACE_PACKET": true, "GIT_TRACE_PACK_ACCESS": true,
	"GIT_CURL_VERBOSE": true, "GIT_REDACT_COOKIES": true,
	"GHTB_CRED": true, "GHTB_ASKPASS_MODE": true, "GHTB_ARENA_TOKEN": true,
	"GHTB_PASSPHRASE": true,
}

// stateDir is resolved once per process.
//
// Resolving it is not free: a directory that does not exist yet gets created and
// its ACL tightened, and tightening spawns icacls. This function is called from
// the log writer, the audit writer, the vault and the environment builder, so
// without the cache a single window refresh could start several child processes
// - each one a console window appearing and disappearing on a GUI-subsystem
// program that has no console of its own.
var (
	stateDirOnce sync.Once
	stateDirPath string

	// hardenCalls is incremented by the test stand-in for hardenPath: tightening
	// the ACL is the only thing here that starts a child process, so counting it
	// is how a test can see the spawns without making them. Nothing in the
	// program reads it.
	hardenCalls int

	// hardenFn is hardenPath in production. Tests swap it out so they can count
	// the calls without actually starting icacls. It is assigned in init rather
	// than here because hardenPath logs, the log resolves the state directory,
	// and the state directory is what calls hardenFn - a package-level
	// initialisation cycle the compiler refuses.
	hardenFn func(string)
)

func init() { hardenFn = hardenPath }

func stateDir() string {
	// An explicit override wins and may change during a run (tests set one per
	// case), so it is not cached; everything else is resolved exactly once.
	if v := os.Getenv("GHTB_STATE_DIR"); v != "" {
		if _, err := os.Stat(v); err != nil {
			_ = os.MkdirAll(v, 0o700)
			hardenFn(v)
		}
		return v
	}
	stateDirOnce.Do(func() { stateDirPath = resolveStateDir() })
	return stateDirPath
}

// stateDirLocation is where the state directory lives, without creating it or
// resolving it. The log writer uses this so that a log line emitted while
// stateDir is tightening the directory cannot re-enter stateDir and deadlock.
func stateDirLocation() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, arenaStateDirName())
}

// vaultLocation is the vault path without creating or hardening the state
// directory. Callers that only need to know whether a vault exists use this so
// version and usage do not create state.
func vaultLocation() string {
	if v := os.Getenv("GHTB_STATE_DIR"); v != "" {
		return filepath.Join(v, "vault.json")
	}
	return filepath.Join(stateDirLocation(), "vault.json")
}

func resolveStateDir() string {
	dir := stateDirLocation()
	if _, err := os.Stat(dir); err != nil {
		_ = os.MkdirAll(dir, 0o700)
		hardenFn(dir)
	}
	return dir
}

// gitRoot resolves the git tree. GHTB_GIT_ROOT is an explicit override; without
// it, an existing tree next to the executable is used, and otherwise the
// embedded MinGit is unpacked there on first use.
func gitRoot() (string, error) {
	if v := os.Getenv("GHTB_GIT_ROOT"); v != "" {
		if isGitRoot(v) {
			return v, nil
		}
		return "", fmt.Errorf("%s", LF("GHTB_GIT_ROOT 不是有效的 git 目录：%s", "GHTB_GIT_ROOT is not a git tree: %s", v))
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	base := filepath.Dir(exe)
	root, err := resolveGitRoot(base)
	if err != nil {
		return "", fmt.Errorf("%s", LF("在 %s 附近找不到随附的 git，且未能解压内嵌的 git：%v", "bundled git not found near %s and the embedded git could not be extracted: %v", base, err))
	}
	return root, nil
}

func isGitRoot(p string) bool {
	for _, sub := range []string{
		filepath.Join(p, "cmd", "git.exe"),
		filepath.Join(p, "ucrt64", "bin", "git.exe"),
	} {
		if st, err := os.Stat(sub); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

func gitExe(root string) string {
	p := filepath.Join(root, "cmd", "git.exe")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return filepath.Join(root, "ucrt64", "bin", "git.exe")
}

// pathDirs returns the directories that must precede everything else on PATH so
// that helper processes spawned by git (receive-pack, upload-pack, rev-list, the
// shell-script subcommands) resolve to our bundled copy instead of any git the
// user happens to have installed. The UCrt64 MinGit build puts
// git-remote-https.exe in ucrt64/bin rather than libexec/git-core, so that
// directory has to be on PATH as well.
func pathDirs(root string) []string {
	return []string{
		filepath.Join(root, "cmd"),
		filepath.Join(root, "ucrt64", "bin"),
		filepath.Join(root, "usr", "bin"),
		filepath.Join(root, "ucrt64", "libexec", "git-core"),
	}
}

func buildEnv(root string) []string {
	var out []string
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i < 0 {
			continue
		}
		key := kv[:i]
		upper := strings.ToUpper(key)
		if dropEnv[upper] {
			continue
		}
		if strings.HasPrefix(upper, "GIT_CONFIG_KEY_") || strings.HasPrefix(upper, "GIT_CONFIG_VALUE_") {
			continue
		}
		if upper == "PATH" {
			continue // rebuilt below
		}
		out = append(out, kv)
	}

	globalCfg := filepath.Join(stateDir(), "gitconfig-global")
	if _, err := os.Stat(globalCfg); err != nil {
		_ = os.WriteFile(globalCfg, []byte("# managed by gh-token-broker\n"), 0o600)
	}

	caBundle := filepath.Join(root, "ucrt64", "etc", "ssl", "certs", "ca-bundle.crt")
	execPath := filepath.Join(root, "ucrt64", "libexec", "git-core")
	systemCfg := filepath.Join(root, "etc", "gitconfig")

	// Our dirs first, then whatever the caller had.
	path := strings.Join(pathDirs(root), string(os.PathListSeparator))
	if inherited := os.Getenv("PATH"); inherited != "" {
		path += string(os.PathListSeparator) + inherited
	}

	out = append(out,
		"PATH="+path,
		"GIT_CONFIG_GLOBAL="+globalCfg,
		"GIT_CONFIG_SYSTEM="+systemCfg,
		"GIT_CONFIG_NOSYSTEM=0",
		"GIT_EXEC_PATH="+execPath,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GCM_INTERACTIVE=never",
		"GIT_SSL_CAINFO="+caBundle,
	)
	return out
}
