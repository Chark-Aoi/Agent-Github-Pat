package main

import (
	"errors"
	"os"
	"time"
)

// ErrLocked is returned instead of a token when the vault is sealed off. The
// text follows the interface language; the value is compared by equality.
type lockedError struct{}

func (lockedError) Error() string {
	return L("已锁定：令牌库拒绝一切请求，直到重新输入令牌", "locked: the vault refuses every request until the token is re-entered")
}

var ErrLocked = lockedError{}

func passphrase() string { return os.Getenv("GHTB_PASSPHRASE") }

// loadPayload opens the vault and returns its contents.
func loadPayload() (*vaultFile, *vaultPayload, error) {
	v, err := readVault()
	if err != nil {
		return nil, nil, err
	}
	p, err := openPayload(v, passphrase())
	if err != nil {
		return nil, nil, err
	}
	return v, p, nil
}

func lockVault(reason string) error {
	v, p, err := loadPayload()
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New(L("尚未保存令牌，没有可锁定的内容", "no token stored, so there is nothing to lock"))
		}
		return err
	}
	p.Locked = true
	p.LockedAt = time.Now().Format(time.RFC3339)
	p.LockReason = reason
	// Re-seal under a fresh salt and nonce.
	nv, err := sealPayload(p, v.Mode, passphrase())
	if err != nil {
		return err
	}
	nv.Meta = v.Meta
	nv.Meta.UpdatedAt = time.Now().Format(time.RFC3339)
	return writeVault(nv)
}

// unlockVault clears the lock only when the same token is presented again.
//
// Comparing the token itself (not just the login) means a freshly minted token
// for the same account does not silently unlock the vault, which is the point:
// the person who unlocks is the person who still holds the original secret.
func unlockVault(token string) error {
	v, p, err := loadPayload()
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New(L("尚未保存令牌，没有可解锁的内容", "no token stored, so there is nothing to unlock"))
		}
		return err
	}
	if fingerprint(token) != fingerprint(p.Token) {
		return errors.New(L("那不是当初保存的令牌", "that is not the stored token"))
	}
	p.Locked = false
	p.LockedAt = ""
	p.LockReason = ""
	nv, err := sealPayload(p, v.Mode, passphrase())
	if err != nil {
		return err
	}
	nv.Meta = v.Meta
	nv.Meta.UpdatedAt = time.Now().Format(time.RFC3339)
	return writeVault(nv)
}

// isLocked reports the lock state. A vault that cannot be opened counts as
// locked, so a corrupted file fails closed rather than open.
func isLocked() (bool, string) {
	_, p, err := loadPayload()
	if err != nil {
		if os.IsNotExist(err) {
			return false, ""
		}
		return true, L("令牌库无法打开：", "vault cannot be opened: ") + err.Error()
	}
	return p.Locked, p.LockReason
}

func lockSummary(reason string) string {
	return LF("令牌库已锁定（%s）；打开配置页解锁（ghgit token config）", "vault locked (%s); open the config page to unlock", reason)
}
