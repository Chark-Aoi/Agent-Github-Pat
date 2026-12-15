package main

import "strings"

// allowedRemoteHosts are the only destinations a stored token may be sent to.
var allowedRemoteHosts = map[string]bool{
	"github.com":                    true,
	"www.github.com":                true,
	"gist.github.com":               true,
	"api.github.com":                true,
	"codeload.github.com":           true,
	"objects.githubusercontent.com": true,
}

// firstNonGitHub returns the first host in hosts that is not a GitHub host.
func firstNonGitHub(hosts []string) string {
	for _, h := range hosts {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if h == "" {
			continue
		}
		if allowedRemoteHosts[h] {
			continue
		}
		// GitHub Enterprise hosts are user-specific and deliberately unsupported.
		return h
	}
	return ""
}
