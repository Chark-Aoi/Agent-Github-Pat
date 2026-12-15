package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// The approval shortcut is never stored, only the hash of what it was.
//
// Be clear about what that buys. The chord space is small - a handful of
// modifiers times a hundred-odd keys - so anyone holding the file can grind
// every combination and find the hash in seconds. It is not a secret.
//
// What the hash does buy is twofold: the plaintext combination never has to be
// written anywhere, and the gate can recognise a press without calling
// RegisterHotKey. Not registering anything is what makes a conflict with another
// program impossible - the previous design lost that fight and refused to run.
//
// A chord is any set of keys held at once, with or without modifiers. Pressing
// ten numpad digits together is as valid a shortcut as Ctrl+Alt+G, which is what
// makes it possible to pick something no other program wants.

// comboFromKeys renders a key press in the one form that is hashed.
//
// The keys are sorted, so the same set produces the same string no matter which
// finger landed first - otherwise holding 1+2 and 2+1 would be two shortcuts.
func comboFromKeys(ctrl, alt, shift, win bool, vks []int) string {
	parts := make([]string, 0, 4+len(vks))
	if ctrl {
		parts = append(parts, "ctrl")
	}
	if alt {
		parts = append(parts, "alt")
	}
	if shift {
		parts = append(parts, "shift")
	}
	if win {
		parts = append(parts, "win")
	}
	keys := append([]int(nil), vks...)
	sort.Ints(keys)
	last := -1
	for _, vk := range keys {
		if vk == last {
			continue // the same key twice is still one key
		}
		last = vk
		parts = append(parts, fmt.Sprintf("vk%d", vk))
	}
	return strings.Join(parts, "+")
}

// vkLabel renders one key the way a person would say it. The shortcut has to be
// recognisable while it is being set: the stored form is a hash, so the label
// only ever exists in memory, for the confirmation the person sees.
func vkLabel(vk int) string {
	switch {
	case vk >= 0x41 && vk <= 0x5A: // A-Z
		return string(rune(vk))
	case vk >= 0x30 && vk <= 0x39: // 0-9 on the main row
		return string(rune(vk))
	case vk >= 0x60 && vk <= 0x69: // numpad 0-9
		return fmt.Sprintf("Num %d", vk-0x60)
	case vk >= 0x70 && vk <= 0x87: // F1-F24
		return fmt.Sprintf("F%d", vk-0x70+1)
	}
	if s, ok := vkNames[vk]; ok {
		return s
	}
	return fmt.Sprintf("VK 0x%02X", vk)
}

var vkNames = map[int]string{
	0x08: "Backspace", 0x09: "Tab", 0x0D: "Enter", 0x13: "Pause", 0x14: "CapsLock",
	0x1B: "Esc", 0x20: "Space", 0x21: "PageUp", 0x22: "PageDown", 0x23: "End",
	0x24: "Home", 0x25: "Left", 0x26: "Up", 0x27: "Right", 0x28: "Down",
	0x2C: "PrintScreen", 0x2D: "Insert", 0x2E: "Delete", 0x90: "NumLock",
	0x91: "ScrollLock", 0x6A: "Num *", 0x6B: "Num +", 0x6D: "Num -",
	0x6E: "Num .", 0x6F: "Num /", 0xBA: ";", 0xBB: "=", 0xBC: ",", 0xBD: "-",
	0xBE: ".", 0xBF: "/", 0xC0: "`", 0xDB: "[", 0xDC: "\\", 0xDD: "]",
	0xDE: "'", 0xE2: "\\ (102nd)",
}

// comboLabel is the human form of a chord: "Ctrl + Alt + G", or "Num 1 + Num 2".
func comboLabel(ctrl, alt, shift, win bool, vks []int) string {
	parts := modifierParts(ctrl, alt, shift, win)
	keys := append([]int(nil), vks...)
	sort.Ints(keys)
	last := -1
	for _, vk := range keys {
		if vk == last {
			continue
		}
		last = vk
		parts = append(parts, vkLabel(vk))
	}
	return strings.Join(parts, " + ")
}

// modifierParts is the held-modifier half of a label, used on its own while a
// chord is being captured so the person can see the keys register.
func modifierParts(ctrl, alt, shift, win bool) []string {
	var parts []string
	if ctrl {
		parts = append(parts, "Ctrl")
	}
	if alt {
		parts = append(parts, "Alt")
	}
	if shift {
		parts = append(parts, "Shift")
	}
	if win {
		parts = append(parts, "Win")
	}
	return parts
}

// hashCombo is the stored form. The prefix keeps a hash from another purpose
// (the token fingerprint, say) from ever colliding with this one.
func hashCombo(combo string) string {
	sum := sha256.Sum256([]byte("ghgit-hotkey/v1:" + combo))
	return hex.EncodeToString(sum[:])
}

// defaultHotkeyHash is Ctrl+Alt+G, kept as a hash like any other so there is no
// special case where a plaintext chord survives.
func defaultHotkeyHash() string {
	return hashCombo(comboFromKeys(true, true, false, false, []int{0x47}))
}

// setHotkeyHash seals a new shortcut hash into the vault.
func setHotkeyHash(h string) error {
	release, err := acquireStateMutex("vault", vaultMutexTimeout)
	if err != nil {
		return err
	}
	defer release()
	v, p, err := loadPayload()
	if err != nil {
		if os.IsNotExist(err) {
			// The shortcut is stored inside the vault, so there is nowhere to
			// put it until a token exists. Without this the page showed the raw
			// "open ... vault.json: The system cannot find the file specified".
			return errors.New(L("尚未保存令牌，没有地方保存快捷键；请先保存令牌", "no token stored yet, so there is nowhere to keep the shortcut; save a token first"))
		}
		return err
	}
	if p.Locked {
		return ErrLocked
	}
	p.HotkeyHash = h
	nv, err := sealPayload(p, v.Mode, passphrase())
	if err != nil {
		return err
	}
	nv.Meta = v.Meta
	nv.Meta.UpdatedAt = time.Now().Format(time.RFC3339)
	return writeVault(nv)
}

// hotkeyHash returns the stored shortcut hash, or the default.
func hotkeyHash() string {
	_, p, err := loadPayloadMetadata()
	if err != nil || p.HotkeyHash == "" {
		return defaultHotkeyHash()
	}
	return p.HotkeyHash
}

// shortHash is what the config page shows: enough to tell two settings apart,
// nothing that reveals the keys.
func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
