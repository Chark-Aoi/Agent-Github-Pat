package main

import "testing"

func TestComboForm(t *testing.T) {
	if got := comboFromKeys(true, true, false, false, []int{0x47}); got != "ctrl+alt+vk71" {
		t.Fatalf("got %q", got)
	}
	if got := comboFromKeys(false, false, true, true, []int{0x41}); got != "shift+win+vk65" {
		t.Fatalf("got %q", got)
	}
}

// The keys of a chord are a set, not a sequence: holding 1 then 2 has to hash
// the same as 2 then 1, or the same shortcut would only work one way round.
func TestKeyOrderDoesNotMatter(t *testing.T) {
	a := comboFromKeys(false, false, false, false, []int{0x31, 0x32, 0x33})
	b := comboFromKeys(false, false, false, false, []int{0x33, 0x31, 0x32})
	if a != b {
		t.Fatalf("order changed the chord: %q vs %q", a, b)
	}
	if a != "vk49+vk50+vk51" {
		t.Fatalf("got %q", a)
	}
}

// Ten numpad digits at once is a legal shortcut - that is the whole point of
// allowing modifier-less multi-key chords.
func TestTenNumpadKeys(t *testing.T) {
	keys := []int{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69}
	combo := comboFromKeys(false, false, false, false, keys)
	if want := "vk96+vk97+vk98+vk99+vk100+vk101+vk102+vk103+vk104+vk105"; combo != want {
		t.Fatalf("got %q want %q", combo, want)
	}
	if got := comboLabel(false, false, false, false, keys); got !=
		"Num 0 + Num 1 + Num 2 + Num 3 + Num 4 + Num 5 + Num 6 + Num 7 + Num 8 + Num 9" {
		t.Fatalf("label: %q", got)
	}
}

// A repeated key is one key: the numpad and the main row both report a key twice
// while it is held, and that must not invent a longer chord.
func TestRepeatedKeyCollapses(t *testing.T) {
	if got := comboFromKeys(false, false, false, false, []int{0x41, 0x41}); got != "vk65" {
		t.Fatalf("got %q", got)
	}
}

func TestHashIsStableAndDistinct(t *testing.T) {
	a := hashCombo(comboFromKeys(true, true, false, false, []int{0x47}))
	b := hashCombo(comboFromKeys(true, true, false, false, []int{0x47}))
	c := hashCombo(comboFromKeys(true, true, false, false, []int{0x48}))
	if a != b {
		t.Fatal("same chord hashed differently")
	}
	if a == c {
		t.Fatal("different chords collided")
	}
	if len(a) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(a))
	}
}

// The default chord must be the hash of Ctrl+Alt+G and nothing else, so there is
// no code path where a plaintext shortcut exists.
func TestDefaultHotkeyIsCtrlAltG(t *testing.T) {
	want := hashCombo("ctrl+alt+vk71")
	if defaultHotkeyHash() != want {
		t.Fatalf("default hash is not Ctrl+Alt+G")
	}
}

func TestShortHashHidesTheRest(t *testing.T) {
	h := hashCombo("ctrl+alt+vk71")
	if got := shortHash(h); got != h[:12] {
		t.Fatalf("got %q", got)
	}
	if shortHash("abc") != "abc" {
		t.Fatal("short input should pass through")
	}
}

func TestKeyLabels(t *testing.T) {
	cases := map[int]string{
		0x41: "A", 0x30: "0", 0x60: "Num 0", 0x69: "Num 9",
		0x70: "F1", 0x1B: "Esc", 0x20: "Space",
	}
	for vk, want := range cases {
		if got := vkLabel(vk); got != want {
			t.Fatalf("vk 0x%02X: got %q want %q", vk, got, want)
		}
	}
}
