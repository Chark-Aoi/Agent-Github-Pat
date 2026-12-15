package main

import "testing"

func TestScaleForDPI(t *testing.T) {
	cases := []struct{ v, dpi, want int32 }{
		{580, 96, 580},
		{580, 120, 725},
		{580, 144, 870},
		{580, 192, 1160},
		{0, 144, 0},
		{21, 150, 33},
		{21, 0, 21},
	}
	for _, c := range cases {
		if got := scaleForDPI(c.v, c.dpi); got != c.want {
			t.Errorf("scaleForDPI(%d, %d) = %d, want %d", c.v, c.dpi, got, c.want)
		}
	}
}

func TestFontHeightForDPI(t *testing.T) {
	if got := fontHeightForDPI(9, 96); got != -12 {
		t.Errorf("9pt at 96 DPI = %d, want -12", got)
	}
	if got := fontHeightForDPI(9, 144); got != -18 {
		t.Errorf("9pt at 144 DPI = %d, want -18", got)
	}
	if got := fontHeightForDPI(9, 192); got != -24 {
		t.Errorf("9pt at 192 DPI = %d, want -24", got)
	}
}
