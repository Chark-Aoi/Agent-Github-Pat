package main

import (
	"fmt"
	"os"
	"strings"
)

// runAskpass answers git's credential prompts.
//
// GIT_ASKPASS is executed directly, not through a shell, so this path works even
// where no POSIX shell is available. git calls it twice: once for the username
// and once for the password, and passes the prompt text as argv[1].
func runAskpass(args []string) int {
	token := strings.TrimSpace(os.Getenv("GHTB_CRED"))
	if token == "" {
		return 1
	}
	prompt := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(prompt, "username"):
		fmt.Println("x-access-token")
	case strings.Contains(prompt, "password"):
		fmt.Println(token)
	default:
		// Unknown prompt: answer with the token rather than a blank line, so a
		// token prompt phrased differently still works.
		fmt.Println(token)
	}
	return 0
}
