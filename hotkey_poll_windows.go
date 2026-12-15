//go:build windows

package main

import "time"

var (
	pGetAsyncKeyState = user32.NewProc("GetAsyncKeyState")
	pPeekMessageW     = user32.NewProc("PeekMessageW")
)

const (
	vkEscape = 0x1B
)

const (
	vkShift   = 0x10
	vkControl = 0x11
	vkMenu    = 0x12
	vkLShift  = 0xA0
	vkRShift  = 0xA1
	vkLContrl = 0xA2
	vkRContrl = 0xA3
	vkLMenu   = 0xA4
	vkRMenu   = 0xA5
	vkLWin    = 0x5B
	vkRWin    = 0x5C
)

func keyDown(vk int) bool {
	r, _, _ := pGetAsyncKeyState.Call(uintptr(vk))
	return int16(r) < 0
}

func isModifier(vk int) bool {
	switch vk {
	case vkShift, vkControl, vkMenu, vkLShift, vkRShift,
		vkLContrl, vkRContrl, vkLMenu, vkRMenu, vkLWin, vkRWin:
		return true
	}
	return false
}

// isMouseButton keeps the mouse out of a keyboard chord. GetAsyncKeyState
// reports the mouse buttons in the same table as the keys (VK_LBUTTON is 1),
// so scanning the whole range otherwise lets a click pollute the held set.
func isMouseButton(vk int) bool {
	switch vk {
	case 1, 2, 4, 5, 6: // left, right, middle, X1, X2
		return true
	}
	return false
}

// chordState is the keyboard as it stands right now: the four modifier groups
// plus every other key that is held.
type chordState struct {
	ctrl, alt, shift, win bool
	keys                  []int
}

// readChord samples the keyboard once.
//
// Modifier groups are folded together (either Shift counts as Shift), but the
// ordinary keys are kept as a set: the shortcut may be any number of keys held
// at the same time, up to all ten numpad digits at once.
func readChord() chordState {
	var c chordState
	c.ctrl = keyDown(vkControl) || keyDown(vkLContrl) || keyDown(vkRContrl)
	c.alt = keyDown(vkMenu) || keyDown(vkLMenu) || keyDown(vkRMenu)
	c.shift = keyDown(vkShift) || keyDown(vkLShift) || keyDown(vkRShift)
	c.win = keyDown(vkLWin) || keyDown(vkRWin)
	for vk := 1; vk < 255; vk++ {
		if isModifier(vk) || isMouseButton(vk) {
			continue
		}
		if keyDown(vk) {
			c.keys = append(c.keys, vk)
		}
	}
	return c
}

// readChordIgnoring samples the keyboard but leaves out keys that were already
// down when the capture started, until they are released. The click that opened
// the capture can leave a key down (Enter on a focused button), and that key is
// not part of the shortcut the user is about to press.
func readChordIgnoring(ignore *[256]bool) chordState {
	// Every key is sampled before the || folds so the ignore table is updated
	// for all of them, not just the first branch that wins.
	down := func(vk int) bool {
		d := keyDown(vk)
		if ignore[vk] {
			if d {
				return false
			}
			ignore[vk] = false
		}
		return d
	}
	var c chordState
	ctrlL, ctrlR, ctrlG := down(vkLContrl), down(vkRContrl), down(vkControl)
	c.ctrl = ctrlG || ctrlL || ctrlR
	altL, altR, altG := down(vkLMenu), down(vkRMenu), down(vkMenu)
	c.alt = altG || altL || altR
	shiftL, shiftR, shiftG := down(vkLShift), down(vkRShift), down(vkShift)
	c.shift = shiftG || shiftL || shiftR
	winL, winR := down(vkLWin), down(vkRWin)
	c.win = winL || winR
	for vk := 1; vk < 255; vk++ {
		if isModifier(vk) || isMouseButton(vk) {
			continue
		}
		if down(vk) {
			c.keys = append(c.keys, vk)
		}
	}
	return c
}

func (c chordState) combo() string {
	return comboFromKeys(c.ctrl, c.alt, c.shift, c.win, c.keys)
}

func (c chordState) label() string {
	return comboLabel(c.ctrl, c.alt, c.shift, c.win, c.keys)
}

func (c chordState) empty() bool {
	return len(c.keys) == 0 && !c.ctrl && !c.alt && !c.shift && !c.win
}

// sameKeys reports whether two samples hold exactly the same set of keys. The
// scan runs from 1 to 254, so both slices come out sorted and a plain compare is
// enough.
func sameKeys(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameChord(a, b chordState) bool {
	return a.ctrl == b.ctrl && a.alt == b.alt && a.shift == b.shift &&
		a.win == b.win && sameKeys(a.keys, b.keys)
}

// pollHotkey watches the keyboard until the hashed shortcut is held.
//
// This reads key state only while the gate is open - a few seconds, never in the
// background - so the program is not a keylogger and does not have to be
// trusted like one. Nothing is registered with Windows, which means no other
// application can be in conflict with the shortcut.
//
// A multi-key chord cannot be matched key by key: the shortcut is only complete
// once every key is down, so the whole held set is hashed and compared each
// time it changes.
func pollHotkey(target string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)

	// Whatever is held when the wait starts must not count, otherwise approving
	// a command while leaning on a key would fire instantly. Keep ignoring those
	// keys until they are released: leaving them in the held set would change
	// the chord's hash, so a key that never got released (or was left down by a
	// test) would make the shortcut impossible to press.
	var ignore [256]bool
	for vk := 1; vk < 256; vk++ {
		if !isMouseButton(vk) {
			ignore[vk] = keyDown(vk)
		}
	}
	for time.Now().Before(deadline) {
		c := readChordIgnoring(&ignore)
		if !c.empty() && hashCombo(c.combo()) == target {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

// --- shortcut capture -------------------------------------------------------
//
// Capture runs on the window timer, sampling the keyboard the same way the gate
// does. A synchronous loop inside the button handler would freeze repainting and
// give no feedback while the keys go down; a low level keyboard hook could be
// installed, but in practice it was flaky and it duplicates a sampler that
// already exists. The timer lets the message loop keep running, so the page can
// show each key as it appears.

const (
	hotkeyTimerID = 2
	hotkeyTickMS  = 50
	// hotkeySettle is how long the same set has to stay down. Ten keys pressed
	// together never land on the same millisecond, so committing on the first
	// sample would capture only the first two fingers.
	hotkeySettle = 500 * time.Millisecond
)

var (
	captureActive       bool
	captureBaselineKeys [256]bool
	capturePending      chordState
	captureTicks        int
	captureChangedAt    time.Time
	captureLast         string
	captureOnLabel      func(string)
	captureOnDone       func(combo, label string, ok bool)
)

// beginHotkeyCapture arms the capture. onLabel is called with the human form of
// the keys currently held ("" when nothing is down), onDone with the result.
func beginHotkeyCapture(onLabel func(string), onDone func(combo, label string, ok bool)) bool {
	if captureActive {
		return false
	}
	for vk := 1; vk < 256; vk++ {
		captureBaselineKeys[vk] = keyDown(vk)
	}
	capturePending = chordState{}
	captureTicks = 0
	captureChangedAt = time.Now()
	captureLast = ""
	captureOnLabel = onLabel
	captureOnDone = onDone
	captureActive = true
	if r, _, _ := pSetTimer.Call(uintptr(mainHwnd), hotkeyTimerID, hotkeyTickMS, 0); r == 0 {
		captureActive = false
		uiLog("shortcut capture could not arm: SetTimer failed")
		return false
	}
	uiLog("shortcut capture armed")
	return true
}

// endHotkeyCapture tears the timer down. Safe to call when nothing is armed.
func endHotkeyCapture() {
	if !captureActive {
		return
	}
	pKillTimer.Call(uintptr(mainHwnd), hotkeyTimerID)
	captureActive = false
}

// tickHotkeyCapture is called from the window's timer. It reports what is held
// and commits the set once it has stopped changing.
func tickHotkeyCapture() {
	if !captureActive {
		return
	}
	if keyDown(vkEscape) {
		finishHotkeyCapture("", "", false)
		return
	}

	c := readChordIgnoring(&captureBaselineKeys)

	if captureOnLabel != nil && !c.empty() {
		if label := c.label(); label != captureLast {
			captureLast = label
			captureOnLabel(label)
		}
	}

	if c.empty() {
		capturePending = chordState{}
		captureTicks = 0
		if captureLast != "" && captureOnLabel != nil {
			captureLast = ""
			captureOnLabel("")
		}
		return
	}

	if sameChord(c, capturePending) {
		captureTicks++
	} else {
		capturePending = c
		captureTicks = 0
		captureChangedAt = time.Now()
	}

	// Settle on elapsed time rather than on a count of timer ticks. WM_TIMER is
	// coalesced and skipped while the queue is busy, so counting ticks made the
	// commit depend on how many messages happened to go by; the wall clock does
	// not care.
	if captureTicks >= 10 || time.Since(captureChangedAt) >= hotkeySettle {
		finishHotkeyCapture(c.combo(), c.label(), true)
	}
}

func finishHotkeyCapture(combo, label string, ok bool) {
	done := captureOnDone
	captureOnDone = nil
	captureOnLabel = nil
	endHotkeyCapture()
	if done != nil {
		done(combo, label, ok)
	}
}
