package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
		Scopes:    resp.Header.Get("x-oauth-scopes"),
		ExpiresAt: resp.Header.Get("github-authentication-token-expiration"),
		Type:      "fine-grained",
	}
	if info.Scopes != "" {
		info.Type = "classic"
	}
	return info, nil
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
