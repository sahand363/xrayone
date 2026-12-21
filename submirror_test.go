package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFromCloudflare(t *testing.T) {
	for ip, want := range map[string]bool{"104.16.1.1": true, "172.67.1.1": true, "2606:4700::1": true, "8.8.8.8": false, "bad": false} {
		if got := fromCloudflare(ip); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestSubMirrorURL(t *testing.T) {
	if u := subMirrorURL(agentState{SubDomain: "s.example.ir"}); u != "https://s.example.ir:2096" {
		t.Fatal(u)
	}
	if u := subMirrorURL(agentState{SubDomain: "s.example.ir", SubPort: 443}); u != "https://s.example.ir" {
		t.Fatal(u)
	}
	if subMirrorURL(agentState{}) != "" {
		t.Fatal("off")
	}
}

// the mirror forwards /sub/<token> with the agent's credentials, passes the
// subscription headers, refuses other paths, and serves its copy while the
// panel is unreachable
func TestSubMirrorServe(t *testing.T) {
	var down atomic.Bool
	var gotMirror, gotID string
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			hj, _ := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			c.Close()
			return
		}
		gotMirror, gotID = r.Header.Get("X-XO-Mirror"), r.Header.Get("X-Agent-ID")
		if r.URL.Path != "/sub/goodtoken" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=1")
		w.Header().Set("Set-Cookie", "x=1")
		io.WriteString(w, "BODY")
	}))
	defer panel.Close()
	st := agentState{Join: joinInfo{ID: "mid1", Panel: panel.URL, Join: "j"}, Token: "tok", SubDomain: "s.example.ir"}
	m := &subMirror{st: st, clients: []*http.Client{panel.Client()}, cache: map[string]subCached{}, hits: map[string][]time.Time{}, bad: map[string]int{}}

	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("User-Agent", "v2rayNG/1.9")
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		return w
	}
	w := get("/sub/goodtoken")
	if w.Code != 200 || w.Body.String() != "BODY" || w.Header().Get("Subscription-Userinfo") != "upload=1" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("first: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	if gotMirror != "https://s.example.ir:2096" || gotID != "mid1" {
		t.Fatalf("headers to panel: %q %q", gotMirror, gotID)
	}
	if w := get("/api/status"); w.Code != 404 {
		t.Fatal("other paths must not pass", w.Code)
	}
	if w := get("/sub/unknowntoken"); w.Code != 404 {
		t.Fatal("unknown token", w.Code)
	}
	down.Store(true)
	if w := get("/sub/goodtoken"); w.Code != 200 || w.Body.String() != "BODY" {
		t.Fatalf("cached copy while down: %d %q", w.Code, w.Body.String())
	}
	if w := get("/sub/othertoken1"); w.Code != 503 {
		t.Fatal("no copy, down: want 503, got", w.Code)
	}
}

func TestSubMirrorRateLimit(t *testing.T) {
	m := &subMirror{cache: map[string]subCached{}, hits: map[string][]time.Time{}, bad: map[string]int{}}
	for i := 0; i < subPerMin; i++ {
		if !m.allow("1.2.3.4") {
			t.Fatal("blocked too early", i)
		}
	}
	if m.allow("1.2.3.4") {
		t.Fatal("not limited")
	}
	if !m.allow("5.6.7.8") {
		t.Fatal("other address limited")
	}
	m.bad["9.9.9.9"] = subBadMax
	if m.allow("9.9.9.9") {
		t.Fatal("token guesser not blocked")
	}
}

func TestSubOnlyHandler(t *testing.T) {
	a := &App{store: &Store{}}
	h := a.subOnlyHandler(true)
	r := httptest.NewRequest("GET", "/sub/abcdef", nil)
	r.RemoteAddr = "8.8.8.8:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatal("non-Cloudflare address answered", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/status", nil)
	r.RemoteAddr = "104.16.0.1:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 || strings.Contains(w.Body.String(), "core") {
		t.Fatal("panel API reachable on the subscription listener")
	}
}

func TestSubMirrorBaseNeedsAgent(t *testing.T) {
	a := &App{store: &Store{Tunnels: []*TunnelServer{{ID: "mid1", Token: "tok"}}}}
	r := httptest.NewRequest("GET", "/sub/x", nil)
	r.Header.Set("X-XO-Mirror", "https://s.example.ir:2096")
	if a.subMirrorBase(r) != "" {
		t.Fatal("accepted without agent token")
	}
	r.Header.Set("X-Agent-ID", "mid1")
	r.Header.Set("X-Agent-Token", "tok")
	if b := a.subMirrorBase(r); b != "https://s.example.ir:2096" {
		t.Fatal(b)
	}
	r.Header.Set("X-XO-Mirror", "javascript:alert(1)")
	if a.subMirrorBase(r) != "" {
		t.Fatal("bad base accepted")
	}
}
