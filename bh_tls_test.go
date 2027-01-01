package main

import (
	"os"
	"strings"
	"testing"
)

func TestBHServerConfTLS(t *testing.T) {
	d := t.TempDir()
	c, k, err := bhCert(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c); err != nil {
		t.Fatal(err)
	}
	s := bhServerConf(&bhSpec{Port: 443, Proto: "wssmux", Token: "x", Local: 1, Target: 2}, c, k)
	if !strings.Contains(s, "tls_cert = ") || !strings.Contains(s, `transport = "wssmux"`) {
		t.Fatal(s)
	}
	if strings.Contains(bhServerConf(&bhSpec{Proto: "tcpmux"}, c, k), "tls_cert") {
		t.Fatal("tls on tcpmux")
	}
}
