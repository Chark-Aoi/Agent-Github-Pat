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
	vaultVersion = 3
	kdfIter      = 600000
	saltLen      = 16
	// aadString is the AAD used by legacy v1/v2 vaults. Version 3 encrypts the
	// state and the token in separate blocks, each with its own AAD.
	aadString      = "gh-token-broker/v1"
	stateAADString = "gh-token-broker/state/v1"
	tokenAADString = "gh-token-broker/token/v1"
)

// passphraseRequiredError separates "no passphrase was supplied" from a
// damaged vault. The GUI uses it to ask for the passphrase instead of failing
// closed with the out-of-bounds message.
type passphraseRequiredError struct{}

func (passphraseRequiredError) Error() string {
	return L("口令模式需要口令", "passphrase mode needs a passphrase")
}

var ErrPassphraseRequired = passphraseRequiredError{}

func needsPassphrase(err error) bool { return errors.Is(err, ErrPassphraseRequired) }

// wrongPassphraseError marks a passphrase that could not open the vault. It is
// retryable: the GUI keeps the passphrase field available and asks again.
type wrongPassphraseError struct{}

func (wrongPassphraseError) Error() string { return L("口令错误", "wrong passphrase") }

var ErrWrongPassphrase = wrongPassphraseError{}

func isWrongPassphrase(err error) bool { return errors.Is(err, ErrWrongPassphrase) }

// vaultPayload is what actually gets encrypted.
//
// The lock lives in here on purpose: if it were a plain field in vault.json an
// agent could flip it back with a text editor. Inside the ciphertext, clearing
// the lock requires the passphrase. Version 3 writes these fields into a
// separately encrypted state block; the token field goes into its own block so
// pre-approval code can read the state without decrypting the token.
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
	// HasToken and TokenFp let the state block describe the stored token
	// without carrying it: presence and fingerprint are enough to decide
	// whether a candidate token is the stored one at unlock time.
	HasToken bool   `json:"has_token,omitempty"`
	TokenFp  string `json:"token_fp,omitempty"`
}

// vaultState is the separately encrypted state block of a version 3 vault.
type vaultState struct {
	Login       string `json:"login,omitempty"`
	Locked      bool   `json:"locked,omitempty"`
	LockedAt    string `json:"locked_at,omitempty"`
	LockReason  string `json:"lock_reason,omitempty"`
	HotkeyHash  string `json:"hotkey_hash,omitempty"`
	TokenType   string `json:"token_type,omitempty"`
	AccountHash string `json:"account_hash,omitempty"`
	HasToken    bool   `json:"has_token,omitempty"`
	TokenFp     string `json:"token_fp,omitempty"`
}

// vaultSecret is the separately encrypted token block of a version 3 vault.
type vaultSecret struct {
	Token string `json:"token"`
}

type vaultFile struct {
	Version    int       `json:"version"`
	Mode       string    `json:"mode"` // "passphrase" | "dpapi"
	Salt       string    `json:"salt,omitempty"`
	StateNonce string    `json:"state_nonce,omitempty"`
	State      string    `json:"state,omitempty"`
	Nonce      string    `json:"nonce,omitempty"`
	Data       string    `json:"data"`
	Meta       vaultMeta `json:"meta"`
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
	if v.Version < 1 || v.Version > vaultVersion {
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

func stateFromPayload(p *vaultPayload) vaultState {
	s := vaultState{
		Login:       p.Login,
		Locked:      p.Locked,
		LockedAt:    p.LockedAt,
		LockReason:  p.LockReason,
		HotkeyHash:  p.HotkeyHash,
		TokenType:   p.TokenType,
		AccountHash: p.AccountHash,
		HasToken:    p.HasToken || p.Token != "",
		TokenFp:     p.TokenFp,
	}
	if s.HasToken && s.TokenFp == "" && p.Token != "" {
		s.TokenFp = fingerprint(p.Token)
	}
	return s
}

func payloadFromState(s *vaultState) *vaultPayload {
	return &vaultPayload{
		Login:       s.Login,
		Locked:      s.Locked,
		LockedAt:    s.LockedAt,
		LockReason:  s.LockReason,
		HotkeyHash:  s.HotkeyHash,
		TokenType:   s.TokenType,
		AccountHash: s.AccountHash,
		HasToken:    s.HasToken,
		TokenFp:     s.TokenFp,
	}
}

// sealPayload writes both the state and token blocks. It is used when a token
// is stored and when a legacy vault is migrated.
func sealPayload(p *vaultPayload, mode, passphrase string) (*vaultFile, error) {
	state := stateFromPayload(p)
	stateRaw, err := json.Marshal(&state)
	if err != nil {
		return nil, err
	}
	secretRaw, err := json.Marshal(&vaultSecret{Token: p.Token})
	if err != nil {
		return nil, err
	}
	v := &vaultFile{Version: vaultVersion, Mode: mode}
	switch mode {
	case "dpapi":
		sealedState, err := dpapiProtect(stateRaw)
		if err != nil {
			return nil, err
		}
		sealedToken, err := dpapiProtect(secretRaw)
		if err != nil {
			return nil, err
		}
		v.State = base64.StdEncoding.EncodeToString(sealedState)
		v.Data = base64.StdEncoding.EncodeToString(sealedToken)
		return v, nil
	case "passphrase":
		if strings.TrimSpace(passphrase) == "" {
			return nil, ErrPassphraseRequired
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
		stateNonce, err := randomNonce(gcm)
		if err != nil {
			return nil, err
		}
		stateCT := gcm.Seal(nil, stateNonce, stateRaw, []byte(stateAADString))
		tokenNonce, err := randomNonce(gcm)
		if err != nil {
			return nil, err
		}
		tokenCT := gcm.Seal(nil, tokenNonce, secretRaw, []byte(tokenAADString))
		v.Salt = base64.StdEncoding.EncodeToString(salt)
		v.StateNonce = base64.StdEncoding.EncodeToString(stateNonce)
		v.State = base64.StdEncoding.EncodeToString(stateCT)
		v.Nonce = base64.StdEncoding.EncodeToString(tokenNonce)
		v.Data = base64.StdEncoding.EncodeToString(tokenCT)
		return v, nil
	default:
		return nil, fmt.Errorf("%s", LF("未知的令牌库模式 %q", "unknown vault mode %q", mode))
	}
}

// sealState rewrites only the state block of an existing version 3 vault and
// keeps the token ciphertext untouched. This is the path used by lock, unlock,
// shortcut changes and the arena self-release, none of which need the token.
func sealState(v *vaultFile, p *vaultPayload, passphrase string) (*vaultFile, error) {
	if v.Version != vaultVersion {
		return nil, errors.New("sealState requires a version 3 vault")
	}
	state := stateFromPayload(p)
	stateRaw, err := json.Marshal(&state)
	if err != nil {
		return nil, err
	}
	nv := &vaultFile{
		Version: vaultVersion,
		Mode:    v.Mode,
		Salt:    v.Salt,
		Nonce:   v.Nonce,
		Data:    v.Data,
	}
	switch v.Mode {
	case "dpapi":
		sealedState, err := dpapiProtect(stateRaw)
		if err != nil {
			return nil, err
		}
		nv.State = base64.StdEncoding.EncodeToString(sealedState)
		return nv, nil
	case "passphrase":
		if strings.TrimSpace(passphrase) == "" {
			return nil, ErrPassphraseRequired
		}
		salt, err := base64.StdEncoding.DecodeString(v.Salt)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库盐值损坏：", "vault salt is corrupt: "), err)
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
		stateNonce, err := randomNonce(gcm)
		if err != nil {
			return nil, err
		}
		stateCT := gcm.Seal(nil, stateNonce, stateRaw, []byte(stateAADString))
		nv.StateNonce = base64.StdEncoding.EncodeToString(stateNonce)
		nv.State = base64.StdEncoding.EncodeToString(stateCT)
		return nv, nil
	default:
		return nil, fmt.Errorf("%s", LF("未知的令牌库模式 %q", "unknown vault mode %q", v.Mode))
	}
}

// sealVaultUpdate rewrites an existing vault with updated state. Version 3
// preserves the token ciphertext; a legacy vault is migrated in full, which is
// the one case that must decrypt and re-encrypt the token.
func sealVaultUpdate(v *vaultFile, p *vaultPayload) (*vaultFile, error) {
	if v.Version == vaultVersion {
		return sealState(v, p, passphrase())
	}
	return sealPayload(p, v.Mode, passphrase())
}

func randomNonce(gcm cipher.AEAD) ([]byte, error) {
	nonce := make([]byte, gcm.NonceSize())
	_, err := rand.Read(nonce)
	return nonce, err
}

// openPayloadState opens only the state block of a version 3 vault. The token
// block is never touched, so its plaintext never exists in this process.
func openPayloadState(v *vaultFile, passphrase string) (*vaultPayload, error) {
	if v.Version == vaultVersion {
		s, err := openStateBlock(v, passphrase)
		if err != nil {
			return nil, err
		}
		return payloadFromState(s), nil
	}
	p, err := openLegacyPayload(v, passphrase)
	if err != nil {
		return nil, err
	}
	normalizePayload(p)
	p.Token = ""
	return p, nil
}

func openStateBlock(v *vaultFile, passphrase string) (*vaultState, error) {
	var raw []byte
	switch v.Mode {
	case "dpapi":
		b, err := base64.StdEncoding.DecodeString(v.State)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库状态损坏：", "vault state is corrupt: "), err)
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
		nonce, err := base64.StdEncoding.DecodeString(v.StateNonce)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库状态随机数损坏：", "vault state nonce is corrupt: "), err)
		}
		ct, err := base64.StdEncoding.DecodeString(v.State)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", L("令牌库状态损坏：", "vault state is corrupt: "), err)
		}
		raw, err = openPassphraseBlock(salt, nonce, ct, passphrase, stateAADString)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown vault mode %q", v.Mode)
	}
	var s vaultState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", L("令牌库状态损坏：", "vault state is corrupt: "), err)
	}
	return &s, nil
}

func openTokenBlock(v *vaultFile, passphrase string) (string, error) {
	var raw []byte
	switch v.Mode {
	case "dpapi":
		b, err := base64.StdEncoding.DecodeString(v.Data)
		if err != nil {
			return "", fmt.Errorf("%s: %w", L("令牌库数据损坏：", "vault data is corrupt: "), err)
		}
		raw, err = dpapiUnprotect(b)
		if err != nil {
			return "", err
		}
	case "passphrase":
		salt, err := base64.StdEncoding.DecodeString(v.Salt)
		if err != nil {
			return "", fmt.Errorf("%s: %w", L("令牌库盐值损坏：", "vault salt is corrupt: "), err)
		}
		nonce, err := base64.StdEncoding.DecodeString(v.Nonce)
		if err != nil {
			return "", fmt.Errorf("%s: %w", L("令牌库随机数损坏：", "vault nonce is corrupt: "), err)
		}
		ct, err := base64.StdEncoding.DecodeString(v.Data)
		if err != nil {
			return "", fmt.Errorf("%s: %w", L("令牌库数据损坏：", "vault data is corrupt: "), err)
		}
		raw, err = openPassphraseBlock(salt, nonce, ct, passphrase, tokenAADString)
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unknown vault mode %q", v.Mode)
	}
	var secret vaultSecret
	if err := json.Unmarshal(raw, &secret); err != nil {
		return "", fmt.Errorf("%s: %w", L("令牌库数据损坏：", "vault data is corrupt: "), err)
	}
	return secret.Token, nil
}

func openPassphraseBlock(salt, nonce, ct []byte, passphrase, aad string) ([]byte, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, ErrPassphraseRequired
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
	raw, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return raw, nil
}

func openPayload(v *vaultFile, passphrase string) (*vaultPayload, error) {
	if v.Version == vaultVersion {
		p, err := openPayloadState(v, passphrase)
		if err != nil {
			return nil, err
		}
		if !p.HasToken {
			return p, nil
		}
		token, err := openTokenBlock(v, passphrase)
		if err != nil {
			return nil, err
		}
		if token == "" {
			return nil, errors.New(L("令牌库缺少令牌数据", "vault has no token data"))
		}
		p.Token = token
		return p, nil
	}
	p, err := openLegacyPayload(v, passphrase)
	if err != nil {
		return nil, err
	}
	normalizePayload(p)
	return p, nil
}

// openLegacyPayload reads v1/v2 vaults, whose single encrypted block contains
// the token. It exists only for migration; new writes are always version 3.
func openLegacyPayload(v *vaultFile, passphrase string) (*vaultPayload, error) {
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
		raw, err = openPassphraseBlock(salt, nonce, ct, passphrase, aadString)
		if err != nil {
			return nil, err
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

func normalizePayload(p *vaultPayload) {
	if p == nil {
		return
	}
	p.HasToken = p.HasToken || p.Token != ""
	if p.HasToken && p.TokenFp == "" && p.Token != "" {
		p.TokenFp = fingerprint(p.Token)
	}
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
