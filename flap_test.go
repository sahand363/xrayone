package main

import (
	"reflect"
	"testing"
)

func TestFlapOrder(t *testing.T) {
	ways := []string{"", "xhttp", "reality", "wg", "kcp", "hy2", "gre", "frp"}
	got := flapOrder(ways, "")
	want := []string{"gre", "wg", "kcp", "hy2", "xhttp", "reality", "frp", ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("from admin's way: %v", got)
	}
	got = flapOrder(ways, "gre")
	want = []string{"wg", "kcp", "hy2", "", "xhttp", "reality", "frp", "gre"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("from gre: %v", got)
	}
}

func TestHealthWin(t *testing.T) {
	var h healthWin
	h.add(false)
	h.add(true) // a success does not clear the bad ones
	h.add(false)
	h.add(false)
	if n := h.bad(flapWindow); n != 3 {
		t.Fatalf("bad = %d", n)
	}
	h.reset()
	if h.bad(flapWindow) != 0 {
		t.Fatal("reset")
	}
}
