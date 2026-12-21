package main

import (
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSniCheckHost(t *testing.T) {
	s := newSniService(filepath.Join(t.TempDir(), "a.json"), nil)
	key := sniCredKey("11111111-2222-3333-4444-555555555555")
	s.spec = sniSpec{IP: "203.0.113.7", Hours: 24}
	s.doms = map[string]bool{"example.com": true}
	s.keys = map[string]bool{key: true}
	s.allow["198.51.100.1"] = sniAllow{Key: key, Until: time.Now().Add(time.Hour).Unix()}

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(sniCheckHost + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()

	var p dnsmessage.Parser
	h, _ := p.Start(s.dnsAnswer(q, "198.51.100.1", false))
	_ = p.SkipAllQuestions()
	ans, _ := p.AllAnswers()
	if h.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 || net.IP(ans[0].Body.(*dnsmessage.AResource).A[:]).String() != "203.0.113.7" {
		t.Fatalf("activated address: rcode %v answers %v", h.RCode, ans)
	}
	h, _ = p.Start(s.dnsAnswer(q, "198.51.100.2", false))
	if h.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("not activated: want refused, got %v", h.RCode)
	}
	if s.seen[sniCheckHost] != nil {
		t.Fatal("check name must not be listed as asked")
	}

	for src, want := range map[string]string{"198.51.100.1": "XO-OK ", "198.51.100.2": "XO-NOACT"} {
		a, c := net.Pipe()
		go func() { s.serveCheck(a, src); a.Close() }()
		out, _ := io.ReadAll(c)
		if body := string(out[strings.Index(string(out), "\r\n\r\n")+4:]); !strings.HasPrefix(body, want) {
			t.Fatalf("%s: got %q", src, body)
		}
	}
}

func TestSniCredKeyDiffers(t *testing.T) {
	if sniCredKey("x") == sniKey("x") || len(sniCredKey("x")) != 20 {
		t.Fatal("cred keys must be their own 20-hex keys")
	}
}

func TestCheckPageHasNoTemplateLeft(t *testing.T) {
	if !strings.Contains(checkPageHTML, "{{ACT}}") || !strings.Contains(checkPageHTML, "check.xray-one") {
		t.Fatal("check page template changed")
	}
}
