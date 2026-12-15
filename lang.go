package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// L picks the text in the current interface language. Call sites keep both
// versions next to each other so a new message cannot be added in only one
// language without it being obvious.
func L(zh, en string) string {
	if lang() == "en" {
		return en
	}
	return zh
}

// LF is L for a format string.
func LF(formatZh, formatEn string, a ...any) string {
	return formatArgs(L(formatZh, formatEn), a)
}

// formatArgs expands the verbs this program uses (%s %q %d %v %w %%) itself.
// It deliberately does not hand a localized string to fmt as the format, so
// go vet can still tell a real format string from text that merely has a
// percent sign in it.
func formatArgs(format string, a []any) string {
	var b strings.Builder
	ai := 0
	for i := 0; i < len(format); i++ {
		c := format[i]
		if c != '%' || i+1 >= len(format) {
			b.WriteByte(c)
			continue
		}
		verb := format[i+1]
		i++
		if verb == '%' {
			b.WriteByte('%')
			continue
		}
		if ai >= len(a) {
			b.WriteByte('%')
			b.WriteByte(verb)
			continue
		}
		arg := a[ai]
		ai++
		switch verb {
		case 'q':
			b.WriteString(fmt.Sprintf("%q", arg))
		case 'd':
			b.WriteString(fmt.Sprintf("%d", arg))
		case 's', 'v', 'w':
			b.WriteString(fmt.Sprint(arg))
		default:
			b.WriteString(fmt.Sprintf("%v", arg))
		}
	}
	return b.String()
}

func normalizedLang(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "zh", "zh-cn", "zh_cn", "cn", "chinese", "中文":
		return "zh"
	case "en", "en-us", "en_us", "english":
		return "en"
	}
	return ""
}

func prefsPath() string { return filepath.Join(stateDir(), "prefs.json") }

type uiPrefs struct {
	Language string `json:"language"`
}

func savedLang() string {
	b, err := os.ReadFile(prefsPath())
	if err != nil {
		return ""
	}
	var p uiPrefs
	if json.Unmarshal(b, &p) != nil {
		return ""
	}
	return normalizedLang(p.Language)
}

// lang resolves the interface language: the GHTB_LANG override, then the saved
// preference, then the Windows display language. It is read on every call so a
// switch takes effect immediately and tests do not have to reset a cache.
func lang() string {
	if v := normalizedLang(os.Getenv("GHTB_LANG")); v != "" {
		return v
	}
	if v := savedLang(); v != "" {
		return v
	}
	return systemLang()
}

// setLang saves the preference. Like everything else in the state directory it
// is written with 0600 and its ACL tightened.
func setLang(v string) error {
	n := normalizedLang(v)
	if n == "" {
		return fmt.Errorf("unknown language %q (use zh or en)", v)
	}
	b, _ := json.MarshalIndent(uiPrefs{Language: n}, "", "  ")
	path := prefsPath()
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if hardenFn != nil {
		hardenFn(path)
	}
	return nil
}
