package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	vaultVersion = 2
	kdfIter      = 600000
	saltLen      = 16
	aadString    = "gh-token-broker/v1"
)

// vaultPayload is what actually gets encrypted.
//
// The lock lives in here on purpose: if it were a plain field in vault.json an
// agent could flip it back with a text editor. Inside the ciphertext, clearing
// the lock requires the passphrase.
type vaultPayload struct {
	Token      string `json:"token"`
	Login      string `json:"login,omitempty"`
	Locked     bool   `json:"locked,omitempty"`
	LockedAt   string `json:"locked_at,omitempty"`
	LockReason string `json:"lock_reason,omitempty"`
	// HotkeyHash is the shortcut that releases a cloud write. It lives inside
	// the ciphertext because an agent that could rewrite it would only have to
	// choose a chord it can press.
	HotkeyHash string `json:"hotkey_hash,omitempty"`
	// TokenType is "classic" or "fine-grained". AccountHash records the
	// classic token's account ID and canonical scope set; both fields live
	// inside the ciphertext so a candidate token can be checked at unlock time.
	TokenType   string `json:"token_type,omitempty"`
	AccountHash string `json:"account_hash,omitempty"`
}

type vaultFile struct {
	Version int       `json:"version"`
	Mode    string    `json:"mode"` // "passphrase" | "dpapi"
	Salt    string    `json:"salt,omitempty"`
	Nonce   string    `json:"nonce,omitempty"`
	Data    string    `json:"data"`
	Meta    vaultMeta `json:"meta"`
}

type vaultMeta struct {
	Alias     string `json:"alias"`
	Login     string `json:"login,omitempty"`
	Scopes    string `json:"scopes,omitempty"`
	Fp        string `json:"fingerprint,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at,omitempty"`
	// Decoy is the current realistic-looking fake key. It is not a secret:
	// it is bait, and storing it only lets the same bait keep working.
	Decoy string `json:"decoy,omitempty"`
	// DecoyHistory keeps retired bait so a delayed use is still caught.
	DecoyHistory []string `json:"decoy_history,omitempty"`
	// DecoyFp fingerprints the legacy fake token from older builds.
	DecoyFp string `json:"decoy_fingerprint,omitempty"`
}

func vaultPath() string { return filepath.Join(stateDir(), "vault.json") }

func readVault() (*vaultFile, error) {
	b, err := os.ReadFile(vaultPath())
	if err != nil {
		return nil, err
	}
	var v vaultFile
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", L("令牌库文件损坏：", "vault is corrupt: "), err)
	}
	if v.Version != vaultVersion && v.Version != 1 {
		return nil, fmt.Errorf("%s", LF("不支持的令牌库版本 %d", "unsupported vault version %d", v.Version))
	}
	return &v, nil
}

func writeVault(v *vaultFile) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := vaultPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	hardenFile(tmp)
	if err := os.Rename(tmp, vaultPath()); err != nil {
		return err
	}
	hardenFile(vaultPath())
	return nil
}

func sealPayload(p *vaultPayload, mode, passphrase string) (*vaultFile, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	v := &vaultFile{Version: vaultVersion, Mode: mode}
	switch mode {
	case "dpapi":
		sealed, err := dpapiProtect(raw)
		if err != nil {
			return nil, err
		}
		v.Data = base64.StdEncoding.EncodeToString(sealed)
		return v, nil
	case "passphrase":
		if strings.TrimSpace(passphrase) == "" {
			return nil, errors.New(L("口令模式需要口令", "passphrase mode needs a passphrase"))
		}
		salt := make([]byte, saltLen)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		key, err := pbkdf2.Key(sha256.New, passphrase, salt, kdfIter, 32)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		ct := gcm.Seal(nil, nonce, raw, []byte(aadString))
		v.Salt = base64.StdEncoding.EncodeToString(salt)
		v.Nonce = base64.StdEncoding.EncodeToString(nonce)
		v.Data = base64.StdEncoding.EncodeToString(ct)
		return v, nil
	default:
		return nil, fmt.Errorf("%s", LF("未知的令牌库模式 %q", "unknown vault mode %q", mode))
	}
}

func openPayload(v *vaultFile, passphrase string) (*vaultPayload, error) {
	var raw []byte
	switch v.Mode {
	case "dpapi":
		b, err := base64.StdEncoding.DecodeString(v.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库数据损坏：", "vault data is corrupt: "), err)
		}
		raw, err = dpapiUnprotect(b)
		if err != nil {
			return nil, err
		}
	case "passphrase":
		salt, err := base64.StdEncoding.DecodeString(v.Salt)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库盐值损坏：", "vault salt is corrupt: "), err)
		}
		nonce, err := base64.StdEncoding.DecodeString(v.Nonce)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库随机数损坏：", "vault nonce is corrupt: "), err)
		}
		ct, err := base64.StdEncoding.DecodeString(v.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库数据损坏：", "vault data is corrupt: "), err)
		}
		key, err := pbkdf2.Key(sha256.New, passphrase, salt, kdfIter, 32)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		raw, err = gcm.Open(nil, nonce, ct, []byte(aadString))
		if err != nil {
			return nil, errors.New(L("口令错误", "wrong passphrase"))
		}
	default:
		return nil, fmt.Errorf("unknown vault mode %q", v.Mode)
	}

	// Version 1 stored the bare token; version 2 stores JSON.
	var p vaultPayload
	if err := json.Unmarshal(raw, &p); err != nil || p.Token == "" {
		return &vaultPayload{Token: string(raw)}, nil
	}
	return &p, nil
}

// sealToken and openToken keep the old shape for tests and simple callers.
func sealToken(token, mode, passphrase string) (*vaultFile, error) {
	return sealPayload(&vaultPayload{Token: token}, mode, passphrase)
}

func openToken(v *vaultFile, passphrase string) (string, error) {
	p, err := openPayload(v, passphrase)
	if err != nil {
		return "", err
	}
	return p.Token, nil
}

func fingerprint(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return base64.RawURLEncoding.EncodeToString(sum[:6])
}
