package main

import "testing"

func TestLocalPanelURL(t *testing.T) {
	for s, want := range map[string]bool{
		"https://127.0.0.1:2020/abc/": true,
		"http://127.0.0.1:2096/":      true,
		"https://evil.example:2020/":  false,
		"https://127.0.0.1/":          false,
		"ftp://127.0.0.1:21/":         false,
	} {
		if localPanelURL(s) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}
