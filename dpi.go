package main

// scaleForDPI converts a measurement designed at 96 DPI to the given DPI,
// rounding to the nearest pixel the same way Windows' MulDiv does.
func scaleForDPI(v, dpi int32) int32 {
	if dpi <= 0 {
		dpi = 96
	}
	if v >= 0 {
		return (v*dpi + 48) / 96
	}
	return -((-v*dpi + 48) / 96)
}

// fontHeightForDPI turns a point size into the negative character height
// CreateFontW expects. 9pt is 12px at 96 DPI and scales from there.
func fontHeightForDPI(pt, dpi int32) int32 {
	if dpi <= 0 {
		dpi = 96
	}
	return -((pt*dpi + 36) / 72)
}
