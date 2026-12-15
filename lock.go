package main

import (
	"errors"
	"os"
	"time"
)

const vaultMutexTimeout = 15 * time.Second

// ErrLocked is returned instead of a token when the vault is sealed off. The
// text follows the interface language; the value is compared by equality.
type lockedError struct{}

func (lockedError) Error() string {
	return L("请终止越界操作！令牌库已锁定，拒绝一切请求直到重新输入原令牌或同账户同权限的 classic 令牌", "Stop the out-of-bounds operation! The vault is locked and refuses every request until the stored token or a classic PAT for the same account and scopes is re-entered")
}

var ErrLocked = lockedError{}

func lockPhrase() string { return L("请终止越界操作！", "Stop the out-of-bounds operation!") }

// lockNotice is the plain form used by message boxes and assistant-style code.
func lockNotice(reason string) string {
	return LF("%s\n\n令牌库已锁定（%s）；打开配置页重新输入原令牌或同账户同权限的 classic 令牌解锁。", "%s\n\nThe vault is locked (%s); open the config page and re-enter the stored token or a classic PAT for the same account and scopes to unlock.", lockPhrase(), reason)
}

// lockSummary is what every refused command prints. The stop phrase is on its
// own line so it stays visible and greppable no matter what follows.
func lockSummary(reason string) string {
	return LF("ghgit: %s\nghgit: 令牌库已锁定（%s）；打开配置页重新输入原令牌或同账户同权限的 classic 令牌解锁（ghgit token config）\n", "ghgit: %s\nghgit: vault locked (%s); open the config page and re-enter the stored token or a classic PAT for the same account and scopes to unlock (ghgit token config)\n", lockPhrase(), reason)
}

func passphrase() string { return os.Getenv("GHTB_PASSPHRASE") }

// defaultVaultMode uses Windows DPAPI so a new vault opens automatically,
// with no passphrase to type. A passphrase mode still exists as an explicit
// option for those who want it; it is not the default and not required.
func defaultVaultMode() string {
	return "dpapi"
}

// loadPayload opens the vault including the token block and returns its
// contents. It also installs the memguard-backed memory pool. Use it only
// after approval, during an explicit unlock check, or for a token operation.
func loadPayload() (*vaultFile, *vaultPayload, error) {
	v, err := readVault()
	if err != nil {
		return nil, nil, err
	}
	p, err := openPayload(v, passphrase())
	if err != nil {
		return nil, nil, err
	}
	installMemoryTokenPool(v, p)
	return v, p, nil
}

// loadPayloadState opens only the state block of a version 3 vault. It never
// decrypts the token and never installs the memory pool. For legacy vaults the
// token is returned because migrating them re-encrypts the whole payload; use
// loadPayloadMetadata when only metadata is needed.
func loadPayloadState() (*vaultFile, *vaultPayload, error) {
	v, err := readVault()
	if err != nil {
		return nil, nil, err
	}
	if v.Version == vaultVersion {
		p, err := openPayloadState(v, passphrase())
		if err != nil {
			return nil, nil, err
		}
		return v, p, nil
	}
	p, err := openPayload(v, passphrase())
	if err != nil {
		return nil, nil, err
	}
	return v, p, nil
}

// loadPayloadMetadata opens the vault for callers that only need its metadata.
// The returned payload never carries a token: version 3 reads only the state
// block, with no token plaintext created or kept in memory.
func loadPayloadMetadata() (*vaultFile, *vaultPayload, error) {
	v, p, err := loadPayloadState()
	if err != nil {
		return v, p, err
	}
	p.Token = ""
	return v, p, nil
}

func storedTokenMatches(p *vaultPayload, token string) bool {
	if p == nil {
		return false
	}
	if p.TokenFp != "" {
		return fingerprint(token) == p.TokenFp
	}
	if p.Token != "" {
		return fingerprint(token) == fingerprint(p.Token)
	}
	return false
}

func lockVault(reason string) error {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return err
	}
	defer release()

	v, p, err := loadPayloadState()
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New(L("尚未保存令牌，没有可锁定的内容", "no token stored, so there is nothing to lock"))
		}
		return err
	}
	p.Locked = true
	p.LockedAt = time.Now().Format(time.RFC3339)
	p.LockReason = reason
	// Version 3 rewrites only the state block and keeps the token ciphertext.
	nv, err := sealVaultUpdate(v, p)
	if err != nil {
		return err
	}
	nv.Meta = v.Meta
	nv.Meta.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := writeVault(nv); err != nil {
		return err
	}
	// We could not see the token in this path, so the safest thing to do with
	// any previously loaded copy is to remove the whole pool.
	clearMemoryTokenPool()
	p.Token = ""
	return nil
}

// unlockVault clears the lock when the stored token is presented again, or
// when the vault was saved from a classic PAT and the caller presents another
// classic PAT for the same account with exactly the same scopes. The login is
// not part of the check, so a renamed account still matches. Fine-grained PATs
// do not publish comparable scopes, so they require the stored token itself.
func unlockVault(token string) error {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return err
	}
	defer release()

	v, p, err := loadPayloadState()
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New(L("尚未保存令牌，没有可解锁的内容", "no token stored, so there is nothing to unlock"))
		}
		return err
	}
	if !storedTokenMatches(p, token) {
		if p.TokenType != "classic" || p.AccountHash == "" {
			return errors.New(L("那不是当初保存的令牌", "that is not the stored token"))
		}
		info, inspectErr := inspectTokenFn(token)
		if inspectErr != nil {
			return inspectErr
		}
		if info == nil || info.Type != "classic" || accountUnlockHash(info) != p.AccountHash {
			return errors.New(L("那不是当初保存的令牌，也不是同一账户、权限相同的 classic 令牌", "that is not the stored token, nor a classic PAT for the same account with the same scopes"))
		}
	}
	p.Locked = false
	p.LockedAt = ""
	p.LockReason = ""
	nv, err := sealVaultUpdate(v, p)
	if err != nil {
		return err
	}
	nv.Meta = v.Meta
	nv.Meta.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := writeVault(nv); err != nil {
		return err
	}
	// A version 3 unlock never decrypted the stored token. A legacy vault is
	// migrated here with the token it had to decrypt, so seed its pool once.
	if p.Token != "" {
		installMemoryTokenPool(nv, p)
		p.Token = ""
	}
	return nil
}

// forgetVault removes the stored token. While locked it refuses: otherwise the
// lock could be bypassed by deleting the vault and storing a fresh token.
func forgetVault() error {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return err
	}
	defer release()
	if locked, _ := isLocked(); locked {
		return ErrLocked
	}
	if err := os.Remove(vaultPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	clearMemoryTokenPool()
	return nil
}

// isLocked reports the lock state. A vault that cannot be opened counts as
// locked, so a corrupted file fails closed rather than open.
func isLocked() (bool, string) {
	if _, err := os.Stat(vaultLocation()); err != nil {
		if os.IsNotExist(err) {
			return false, ""
		}
	}
	_, p, err := loadPayloadMetadata()
	if err != nil {
		if os.IsNotExist(err) {
			return false, ""
		}
		return true, L("令牌库无法打开：", "vault cannot be opened: ") + err.Error()
	}
	return p.Locked, p.LockReason
}

// tokenSaveBlocker reports whether storing a new token must be refused.
// A passphrase vault that cannot be opened without its passphrase is
// replaceable after explicit confirmation: the caller is writing a fresh
// token, and the old sealed token cannot be read from here anyway. A locked
// DPAPI vault, a wrong passphrase, and an unreadable vault still fail closed.
// A passphrase vault's lock state is inside its encrypted state block, so an
// unopened one cannot be told apart from a locked one; callers must ask the
// user before replacing it.
func tokenSaveBlocker() (bool, string) {
	_, p, err := loadPayloadMetadata()
	if err != nil {
		if os.IsNotExist(err) {
			return false, ""
		}
		if needsPassphrase(err) {
			return false, ""
		}
		return true, L("令牌库无法打开：", "vault cannot be opened: ") + err.Error()
	}
	return p.Locked, p.LockReason
}
