package main

import "testing"

func TestCloseTunneled(t *testing.T) {
	a := &App{store: &Store{dir: t.TempDir()}}
	root := NewOMap()
	root.Set("inbounds", []any{
		om("tag", "a", "port", 443, "protocol", "vless"),
		om("tag", "b", "listen", "0.0.0.0", "port", 8443, "protocol", "vless"),
		om("tag", "c", "listen", "127.0.0.1", "port", 9000, "protocol", "vless"),
	})
	use := map[string][]TunnelUse{"a": {{Server: "m"}}, "b": {{Server: "m"}}, "c": {{Server: "m"}}}
	a.closeTunneled(root, use)
	ibs := asArr(root.Get("inbounds"))
	for i, want := range []string{"127.0.0.1", "127.0.0.1", "127.0.0.1"} {
		if got := asStr(asMap(ibs[i]).Get("listen")); got != want {
			t.Fatalf("inbound %d listen %q, want %q", i, got, want)
		}
	}
	a.closeTunneled(root, map[string][]TunnelUse{})
	if asMap(ibs[0]).Get("listen") != nil {
		t.Fatalf("a: listen not removed: %v", asMap(ibs[0]).Get("listen"))
	}
	if got := asStr(asMap(ibs[1]).Get("listen")); got != "0.0.0.0" {
		t.Fatalf("b: listen %q", got)
	}
	if got := asStr(asMap(ibs[2]).Get("listen")); got != "127.0.0.1" {
		t.Fatalf("c: listen %q (was local by choice)", got)
	}
	if len(a.store.TunnelListen) != 0 {
		t.Fatalf("leftover %v", a.store.TunnelListen)
	}
}

func TestSubLinksRelayOnly(t *testing.T) {
	if got := subLinks("d", []string{"r"}, []Relay{{Address: "1.2.3.4"}}); len(got) != 1 || got[0] != "r" {
		t.Fatalf("manual relay: %v", got)
	}
	if got := subLinks("d", nil, nil); len(got) != 1 || got[0] != "d" {
		t.Fatalf("plain: %v", got)
	}
}
