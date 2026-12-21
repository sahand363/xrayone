package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStripTunnelParts(t *testing.T) {
	v, err := ParseOrdered([]byte(`{"inbounds":[{"tag":"vless-reality","port":443},{"tag":"` + tunnelTag + `","port":8443},{"tag":"` + tunnelTagXH + `","port":8888}]}`))
	if err != nil {
		t.Fatal(err)
	}
	root := asMap(v)
	stripTunnelParts(root)
	ibs := asArr(root.Get("inbounds"))
	if len(ibs) != 1 || asStr(asMap(ibs[0]).Get("tag")) != "vless-reality" {
		t.Fatalf("left %s", EncodeIndent(root))
	}
}

func TestParseSnapshot(t *testing.T) {
	if _, err := parseSnapshot([]byte(`{"kind":"other","xray":{}}`)); err == nil {
		t.Fatal("accepted a foreign file")
	}
	if _, err := parseSnapshot([]byte(`{"inbounds":[]}`)); err == nil {
		t.Fatal("accepted an Xray config")
	}
	s, err := parseSnapshot([]byte(`{"kind":"` + snapKind + `","v":1,"xray":{"inbounds":[]}}`))
	if err != nil || s.Clients == nil {
		t.Fatal(err)
	}
}

func TestSnapHashIgnoresTime(t *testing.T) {
	a := &panelSnapshot{Kind: snapKind, Made: 1, Clients: map[string]*ClientMeta{"a": {Email: "a", SubToken: "t"}}}
	b := *a
	b.Made = 99
	if snapHash(a) != snapHash(&b) {
		t.Fatal("hash depends on the time")
	}
	b.Clients = map[string]*ClientMeta{"b": {Email: "b"}}
	if snapHash(a) == snapHash(&b) {
		t.Fatal("hash ignores clients")
	}
}

func TestRemapTunnelUse(t *testing.T) {
	old := map[string][]TunnelUse{
		"vless-reality": {{Server: "old1", Port: 2001}, {Server: "old2", Port: 2001}, {Server: "old2", Port: 2002}},
		"hy2":           {{Server: "old1"}},
	}
	got := remapTunnelUse(old, "new")
	if len(got["vless-reality"]) != 2 || got["vless-reality"][0].Server != "new" || got["vless-reality"][1].Port != 2002 {
		t.Fatalf("got %+v", got)
	}
	if len(got["hy2"]) != 1 || got["hy2"][0].Server != "new" {
		t.Fatalf("got %+v", got)
	}
	if len(remapTunnelUse(old, "")) != 0 {
		t.Fatal("kept uses with no middle server")
	}
}

// the middle server keeps the old panel's copy and hands it to a new, empty one
func TestAgentSnapSync(t *testing.T) {
	dir := t.TempDir()
	defer func(o string) { agentSnapFile = o }(agentSnapFile)
	agentSnapFile = filepath.Join(dir, "mid-backup.json")
	body := `{"kind":"` + snapKind + `","v":1,"from":"old.example.com","xray":{"inbounds":[]},"clients":{"ali":{"email":"ali","subToken":"abc"}}}`
	var offered string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/snapshot":
			if r.Header.Get("X-Agent-ID") != "old" {
				w.WriteHeader(403)
				return
			}
			w.Header().Set("X-Snap-Hash", "h1")
			_, _ = w.Write([]byte(body))
		case "/api/agent/snapshot-offer":
			b := make([]byte, 4096)
			n, _ := r.Body.Read(b)
			offered = r.Header.Get("X-Agent-ID") + ":" + string(b[:n])
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	wait := func() {
		for i := 0; i < 100 && agentSnapBusy.Load(); i++ {
			time.Sleep(20 * time.Millisecond)
		}
	}
	old := agentState{Join: joinInfo{ID: "old", Panel: srv.URL, Domain: "old.example.com"}, Token: "t"}
	agentSnapSync(srv.Client(), old, &beatResp{Snap: "h1"})
	wait()
	cur := loadAgentSnap()
	if cur == nil || cur.Hash != "h1" || cur.From != "old" {
		t.Fatalf("copy not kept: %+v", cur)
	}
	// the same panel asking again does nothing; a new empty panel gets it once
	nw := agentState{Join: joinInfo{ID: "new", Panel: srv.URL, Domain: "new.example.com"}, Token: "t2"}
	agentSnapSync(srv.Client(), old, &beatResp{WantSnap: true})
	wait()
	if offered != "" {
		t.Fatal("offered to the panel it came from")
	}
	agentSnapSync(srv.Client(), nw, &beatResp{WantSnap: true})
	wait()
	if !strings.HasPrefix(offered, "new:") || !strings.Contains(offered, `"abc"`) {
		t.Fatalf("offer: %q", offered)
	}
	offered = ""
	agentSnapSync(srv.Client(), nw, &beatResp{WantSnap: true})
	wait()
	if offered != "" {
		t.Fatal("offered twice")
	}
	var st agentSnap
	b, _ := os.ReadFile(agentSnapFile)
	_ = json.Unmarshal(b, &st)
	if len(st.Offered) != 1 || st.Offered[0] != "new" {
		t.Fatalf("offered list %v", st.Offered)
	}
}

func TestOfferRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "b.json")
	_ = os.WriteFile(f, []byte(`{"kind":"`+snapKind+`","v":1,"from":"old","xray":{"inbounds":[]},"clients":{"a":{"email":"a"}}}`), 0o600)
	if err := cliRestore(dir, f); err != nil {
		t.Fatal(err)
	}
	a := &App{store: &Store{dir: dir}}
	o := a.loadOffer()
	if o == nil || o.Via != "file" || len(o.Snap.Clients) != 1 {
		t.Fatalf("offer %+v", o)
	}
}
