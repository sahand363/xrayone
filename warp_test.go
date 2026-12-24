package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWarpDomains(t *testing.T) {
	got := warpDomains([]string{"OpenAI.com", "https://chatgpt.com/x", "*.claude.ai", "geosite:openai", "openai.com", "", "#note"})
	want := []any{"domain:openai.com", "domain:chatgpt.com", "domain:claude.ai", "geosite:openai"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

func TestSetWarpParts(t *testing.T) {
	v, err := ParseOrdered([]byte(`{"outbounds":[{"protocol":"freedom","tag":"direct"}],
	"routing":{"rules":[{"type":"field","ruleTag":"xo-tunnel-allow","outboundTag":"x"},{"type":"field","ruleTag":"xo-tunnel-block","outboundTag":"b"},{"type":"field","domain":["geosite:category-ir"],"outboundTag":"block"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	root := asMap(v)
	w := &WarpSettings{On: true, Domains: []string{"openai.com"}, Acct: &WarpAccount{Secret: "s", PeerPub: "p", Addr4: "172.16.0.2", Addr6: "2606::1", Reserved: []int{1, 2, 3}}}
	setWarpParts(root, w)
	setWarpParts(root, w) // twice: no duplicates
	obs := asArr(root.Get("outbounds"))
	if len(obs) != 2 || asStr(asMap(obs[0]).Get("tag")) != "direct" || asStr(asMap(obs[1]).Get("tag")) != warpOut {
		t.Fatalf("outbounds %s", EncodeIndent(root))
	}
	rules := asArr(asMap(root.Get("routing")).Get("rules"))
	tags := []string{}
	for _, r := range rules {
		tags = append(tags, asStr(asMap(r).Get("ruleTag")))
	}
	if strings.Join(tags, ",") != "xo-tunnel-allow,xo-tunnel-block,xo-warp," {
		t.Fatalf("rule order %v", tags)
	}
	setWarpParts(root, nil)
	if s := string(EncodeIndent(root)); strings.Contains(s, "xo-warp") {
		t.Fatalf("not removed: %s", s)
	}
}

func TestWarpRegister(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["key"] == "" {
			w.WriteHeader(400)
			return
		}
		w.Write([]byte(`{"id":"i","token":"t","config":{"client_id":"AQID","peers":[{"public_key":"PK"}],"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606::2"}}}}`))
	}))
	defer srv.Close()
	a, err := warpRegister(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if a.PeerPub != "PK" || a.Addr4 != "172.16.0.2" || len(a.Reserved) != 3 || a.Reserved[2] != 3 || len(a.Secret) != 44 {
		t.Fatalf("%+v", a)
	}
}

func TestWarpProbe(t *testing.T) {
	root := NewOMap()
	root.Set("inbounds", []any{om("tag", "a", "port", 1)})
	root.Set("routing", om("rules", []any{}))
	w := &WarpSettings{On: true, Probe: 4242, Acct: &WarpAccount{Addr4: "172.16.0.2", Secret: "x", PeerPub: "y"}}
	setWarpParts(root, w)
	ibs := asArr(root.Get("inbounds"))
	if len(ibs) != 2 || asStr(asMap(ibs[1]).Get("tag")) != warpProbe || asStr(asMap(ibs[1]).Get("listen")) != "127.0.0.1" {
		t.Fatalf("probe inbound missing: %v", ibs)
	}
	rules := asArr(asMap(root.Get("routing")).Get("rules"))
	if len(rules) != 1 || asStr(asMap(rules[0]).Get("ruleTag")) != warpProbe {
		t.Fatalf("probe rule: %v", rules)
	}
	if !isSystemTag(warpProbe) || isTunnelTag(warpProbe) {
		t.Fatal("probe tag class")
	}
	setWarpParts(root, nil)
	if len(asArr(root.Get("inbounds"))) != 1 || len(asArr(asMap(root.Get("routing")).Get("rules"))) != 0 {
		t.Fatal("probe not removed")
	}
}

// the WARP outbound is userspace (no kernel tun on the host) and uses the
// endpoint the panel found working
func TestWarpEndpointUserspace(t *testing.T) {
	root := ipsTestRoot(t)
	ws := &WarpSettings{On: true, Acct: &WarpAccount{Secret: "s", PeerPub: "p", Addr4: "172.16.0.2"}}
	setWarpParts(root, ws)
	s := string(EncodeIndent(root))
	if !strings.Contains(s, `"noKernelTun": true`) || !strings.Contains(s, `"endpoint": "162.159.192.1:2408"`) {
		t.Fatalf("default: %s", s)
	}
	ws.Endpoint = "162.159.192.1:4500"
	setWarpParts(root, ws)
	if s := string(EncodeIndent(root)); !strings.Contains(s, `"endpoint": "162.159.192.1:4500"`) || strings.Count(s, `"tag": "xo-warp"`) != 1 {
		t.Fatalf("endpoint: %s", s)
	}
}
