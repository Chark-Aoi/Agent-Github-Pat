//go:build windows

package main

// systemLang follows the Windows display language: primary language id 0x04 is
// Chinese. Everything else starts in English.
func systemLang() string {
	r, _, _ := pGetUserDefaultUILanguage.Call()
	if uint16(r)&0x03ff == 0x04 {
		return "zh"
	}
	return "en"
}

var pGetUserDefaultUILanguage = kernel32.NewProc("GetUserDefaultUILanguage")
