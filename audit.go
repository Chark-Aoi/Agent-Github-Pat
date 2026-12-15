package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type auditEntry struct {
	Time     string   `json:"time"`
	Args     []string `json:"args"`
	Tier     string   `json:"tier"`
	Decision string   `json:"decision"`
	Reason   string   `json:"reason,omitempty"`
	Danger   bool     `json:"danger,omitempty"`
	Approved bool     `json:"approved,omitempty"`
	Cwd      string   `json:"cwd,omitempty"`
	Fp       string   `json:"fp,omitempty"`
}

func writeAudit(e auditEntry) {
	if e.Cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			e.Cwd = wd
		}
	}
	if len(e.Args) > 0 {
		e.Args = redactArgs(e.Args)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	release, err := acquireStateMutex("audit", 5*time.Second)
	if err != nil {
		return
	}
	defer release()
	path := filepath.Join(stateDir(), "audit.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, byte(10)))
}

func redactArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-k" {
			out = append(out, a)
			if i+1 < len(args) {
				out = append(out, "<redacted>")
				i++
			}
			continue
		}
		lower := strings.ToLower(a)
		if strings.HasPrefix(lower, "http.extraheader=") ||
			strings.HasPrefix(lower, "authorization:") ||
			strings.Contains(lower, "ghp_") ||
			strings.Contains(lower, "github_pat_") ||
			strings.Contains(lower, "ank_gh_") {
			out = append(out, "<redacted>")
			continue
		}
		out = append(out, a)
	}
	return out
}
