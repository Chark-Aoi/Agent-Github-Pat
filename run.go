package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func runGit(root string, args []string) int {
	return runGitWithToken(root, args, "")
}

func runGitWithToken(root string, args []string, token string) int {
	cmd := exec.Command(gitExe(root), args...)
	hideChildWindow(cmd)
	cmd.Env = buildEnv(root)
	if token != "" {
		cmd.Env = append(cmd.Env, tokenEnv(root, token)...)
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	err := cmd.Run()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code < 0 {
			return 1
		}
		return code
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 启动 git 失败：%v\n", "ghgit: failed to start git: %v\n", err))
	return 1
}

// tokenEnv arranges for git to ask *us* for the credential.
//
// The token itself travels in GHTB_CRED, which git never prints. Only the
// helper command line is visible to `git config --list`, and that line names
// this executable, not the secret. An agent that runs `ghgit credential-fill`
// on its own gets nothing, because GHTB_CRED is not set in its environment.
func tokenEnv(root, token string) []string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = "ghgit"
	}
	return []string{
		"GHTB_CRED=" + token,
		"GIT_ASKPASS=" + exe,
		"GHTB_ASKPASS_MODE=1",
		"GIT_TERMINAL_PROMPT=0",
		"GCM_INTERACTIVE=never",
		// No credential helper at all: the token is never written anywhere.
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=credential.helper",
		"GIT_CONFIG_VALUE_0=",
	}
}

// remoteHostOf returns the host of the push destination, so the credential is
// only ever handed to GitHub.
func remoteHosts(root string, args []string) ([]string, error) {
	cmd := exec.Command(gitExe(root), append([]string{"remote", "-v"}, "")...)
	_ = cmd
	// Resolve through git itself so insteadOf/rewrites are honoured.
	c := exec.Command(gitExe(root), "config", "--get-regexp", "^remote\\..*\\.url$")
	hideChildWindow(c)
	c.Env = buildEnv(root)
	out, err := c.Output()
	if err != nil {
		return nil, nil
	}
	var hosts []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if h := hostOfURL(fields[1]); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts, nil
}

func hostOfURL(u string) string {
	s := u
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	} else if strings.Contains(s, "@") && strings.Contains(s, ":") {
		// scp-like: git@host:path
		at := strings.LastIndex(s, "@")
		s = s[at+1:]
		if c := strings.Index(s, ":"); c >= 0 {
			return strings.ToLower(s[:c])
		}
		return ""
	} else {
		return ""
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	for _, sep := range []string{"/", ":"} {
		if i := strings.Index(s, sep); i >= 0 {
			s = s[:i]
		}
	}
	return strings.ToLower(s)
}
