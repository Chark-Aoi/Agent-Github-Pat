package main

import "testing"

func TestRedactArgsHidesApprovalKeysAndTokens(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "approval key after -k",
			args: []string{"-k", "ANK_GH_secret"},
			want: []string{"-k", "<redacted>"},
		},
		{
			name: "approval key in another argument",
			args: []string{"fetch", "ANK_GH_secret"},
			want: []string{"fetch", "<redacted>"},
		},
		{
			name: "approval key lowercase is still redacted",
			args: []string{"ank_gh_secret"},
			want: []string{"<redacted>"},
		},
		{
			name: "fine-grained token",
			args: []string{"fetch", "github_pat_secret"},
			want: []string{"fetch", "<redacted>"},
		},
		{
			name: "classic token",
			args: []string{"fetch", "ghp_secret"},
			want: []string{"fetch", "<redacted>"},
		},
		{
			name: "ordinary arguments",
			args: []string{"push", "origin", "main"},
			want: []string{"push", "origin", "main"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactArgs(tc.args)
			if len(got) != len(tc.want) {
				t.Fatalf("redactArgs(%q) = %q, want %q", tc.args, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("redactArgs(%q)[%d] = %q, want %q", tc.args, i, got[i], tc.want[i])
				}
			}
		})
	}
}
