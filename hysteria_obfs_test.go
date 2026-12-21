package main

import (
	"strings"
	"testing"
)

func TestSetSalamanderKeepsOtherMasks(t *testing.T) {
	v, err := ParseOrdered([]byte(`{"network":"hysteria","finalmask":{"tcp":[{"type":"x"}],"udp":[{"type":"header-dns"},{"type":"salamander","settings":{"password":"old","packetSize":"100-200"}}],"quicParams":{"congestion":"bbr"}},"sockopt":{"mark":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	st := asMap(v)
	setSalamander(st, "newpass1")
	got := string(EncodeIndent(st))
	for _, want := range []string{`"password": "newpass1"`, `"packetSize": "100-200"`, `"header-dns"`, `"quicParams"`, `"tcp"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	if strings.Index(got, "header-dns") > strings.Index(got, "salamander") {
		t.Fatalf("mask order changed: %s", got)
	}
	if strings.Index(got, "finalmask") > strings.Index(got, "sockopt") {
		t.Fatalf("key order changed: %s", got)
	}
	ib := om("protocol", "hysteria", "streamSettings", st)
	if hyObfsOf(ib) != "newpass1" {
		t.Fatal("read back")
	}
	setSalamander(st, "")
	got = string(EncodeIndent(st))
	if strings.Contains(got, "salamander") || !strings.Contains(got, "quicParams") || !strings.Contains(got, "header-dns") {
		t.Fatalf("off: %s", got)
	}
	// off with nothing else left drops finalmask entirely
	st2 := om("network", "hysteria")
	setSalamander(st2, "abcd1234")
	setSalamander(st2, "")
	if st2.Has("finalmask") {
		t.Fatal("empty finalmask kept")
	}
}

func TestHysteriaObfsLink(t *testing.T) {
	st := om("network", "hysteria", "security", "tls", "tlsSettings", om("serverName", "ex.com", "alpn", []any{"h3"}))
	setSalamander(st, "s3cr+t/x")
	ib := om("tag", "hy", "port", 8443, "protocol", "hysteria", "settings", om("version", 2, "clients", []any{}), "streamSettings", st)
	c := om("auth", "pw1", "email", "ali")
	link, _ := ClientLinks(ib, c, "ex.com", nil)
	if !strings.Contains(link, "obfs=salamander&obfs-password=s3cr%2Bt%2Fx") {
		t.Fatalf("link: %v", link)
	}
	if err := checkHyObfs("a b c d"); err == nil {
		t.Fatal("space accepted")
	}
	if err := checkHyObfs("abc"); err == nil {
		t.Fatal("short accepted")
	}
}
