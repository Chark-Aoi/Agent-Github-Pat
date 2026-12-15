package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

type userInfo struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
	Name  string `json:"name"`
}

type tokenInfo struct {
	Login     string
	UserID    int64
	Scopes    string
	ExpiresAt string
	Type      string
}

func apiClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

// inspectToken asks GitHub who the token belongs to and what it can do. It is
// the only place the raw token leaves the process, and it goes to api.github.com
// over TLS with no redirects followed.
func inspectToken(token string) (*tokenInfo, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("%s", L("令牌为空", "empty token"))
	}
	req, err := http.NewRequest("GET", "https://api.github.com/user", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "gh-token-broker")

	client := apiClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return fmt.Errorf("%s", L("拒绝在携带令牌的情况下跟随重定向", "refusing to follow a redirect with a token attached"))
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", L("无法连接 api.github.com：", "cannot reach api.github.com: "), err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s", LF("GitHub 拒绝了这个令牌（HTTP %d）：%s", "GitHub rejected the token (HTTP %d): %s", resp.StatusCode, firstLine(body)))
	}

	var u userInfo
	if err := json.Unmarshal(body, &u); err != nil {
		return nil, fmt.Errorf("%s: %w", L("GitHub 返回了意外的响应：", "unexpected response from GitHub: "), err)
	}

	info := &tokenInfo{
		Login:     u.Login,
		UserID:    u.ID,
		Scopes:    resp.Header.Get("x-oauth-scopes"),
		ExpiresAt: resp.Header.Get("github-authentication-token-expiration"),
		Type:      "fine-grained",
	}
	if info.Scopes != "" {
		info.Type = "classic"
	}
	return info, nil
}

// inspectTokenFn is inspectToken behind a variable so tests can simulate a
// GitHub reply without making a network call.
var inspectTokenFn = inspectToken

// accountUnlockHash identifies a classic token's account and scope set. The
// login is excluded because it can change. Fine-grained tokens have no
// comparable scopes, so they deliberately produce an empty hash.
func accountUnlockHash(info *tokenInfo) string {
	if info == nil || info.UserID == 0 || info.Type != "classic" {
		return ""
	}
	scopes := canonicalScopes(info.Scopes)
	if scopes == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("ghgit-account/v1\n%d\n%s\n%s", info.UserID, info.Type, scopes)))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func canonicalScopes(scopes string) string {
	seen := make(map[string]bool)
	parts := make([]string, 0)
	for _, part := range strings.Split(scopes, ",") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		parts = append(parts, part)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, 10); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
