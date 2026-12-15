//go:build windows

package main

import "testing"

func TestChordFinishedOnKeyRelease(t *testing.T) {
	ctrlAltF9 := chordState{ctrl: true, alt: true, keys: []int{0x78}}
	ctrlAlt := chordState{ctrl: true, alt: true}
	f9 := chordState{keys: []int{0x78}}
	ctrlAltShiftF9 := chordState{ctrl: true, alt: true, shift: true, keys: []int{0x78}}

	if chordFinished(chordState{}, ctrlAltF9) {
		t.Fatal("initial press must not finish capture")
	}
	if chordFinished(ctrlAlt, ctrlAltF9) {
		t.Fatal("adding a key must not finish capture")
	}
	if !chordFinished(ctrlAltF9, ctrlAlt) {
		t.Fatal("releasing the main key must finish capture")
	}
	if !chordFinished(ctrlAltF9, f9) {
		t.Fatal("releasing a modifier must finish capture")
	}
	if !chordFinished(ctrlAltF9, chordState{}) {
		t.Fatal("releasing all keys must finish capture")
	}
	if chordFinished(ctrlAltF9, ctrlAltShiftF9) {
		t.Fatal("adding a modifier must not finish capture")
	}
}
