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
	// Resolve through git itself so insteadOf/rewrites are honoured. Both a
	// fetch URL and a separate push URL can receive the credential.
	var hosts []string
	// A repo with no remotes makes "git config --get-regexp" exit nonzero. That
	// is not an error for us: the command line itself may still name a URL, and
	// stopping here would skip the check for it. Parse whatever was printed and
	// keep going in all cases.
	c := exec.Command(gitExe(root), "config", "--get-regexp", "^remote\\..*\\.(url|pushurl)$")
	hideChildWindow(c)
	c.Env = buildEnv(root)
	out, _ := c.Output()
	hosts = append(hosts, configHosts(string(out), false)...)

	// git can rewrite a github.com URL to another host through url.*.insteadOf
	// or url.*.pushInsteadOf, so every rewrite base is a destination of its
	// own and must pass the same check.
	rewrite := exec.Command(gitExe(root), "config", "--get-regexp", "^url\\..*\\.(insteadof|pushinsteadof)$")
	hideChildWindow(rewrite)
	rewrite.Env = buildEnv(root)
	rewriteOut, _ := rewrite.Output()
	hosts = append(hosts, configHosts(string(rewriteOut), true)...)

	hosts = append(hosts, argHosts(args)...)
	return hosts, nil
}

// argHosts scans the push arguments for URL destinations. A configured remote
// is not the only way a push names its destination: a URL can be given
// straight on the command line, including after --repo=.
func argHosts(args []string) []string {
	var hosts []string
	if idx, _ := subcommandIndex(args); idx >= 0 {
		for _, a := range args[idx+1:] {
			if strings.HasPrefix(a, "-") {
				eq := strings.IndexByte(a, '=')
				if eq < 0 {
					continue
				}
				a = a[eq+1:]
			}
			if h := hostOfURL(a); h != "" {
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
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

// configHosts extracts hosts from "git config --get-regexp" output. With
// rewrite true the keys are url.<base>.insteadOf/pushInsteadOf and the base is
// the destination; otherwise the values are remote URLs.
func configHosts(out string, rewrite bool) []string {
	var hosts []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		if rewrite {
			lower := strings.ToLower(key)
			base := ""
			switch {
			case strings.HasPrefix(lower, "url.") && strings.HasSuffix(lower, ".pushinsteadof"):
				base = key[4 : len(key)-len(".pushinsteadof")]
			case strings.HasPrefix(lower, "url.") && strings.HasSuffix(lower, ".insteadof"):
				base = key[4 : len(key)-len(".insteadof")]
			}
			if h := hostOfURL(base); h != "" {
				hosts = append(hosts, h)
			}
			continue
		}
		if h := hostOfURL(strings.TrimSpace(val)); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}
