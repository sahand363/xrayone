package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func ipsTestRoot(t *testing.T) *OMap {
	v, err := ParseOrdered([]byte(`{"inbounds":[{"tag":"a","port":1},{"tag":"b","port":2},{"tag":"c","port":3},{"tag":"w","port":4}],
	"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"socks","tag":"xo-psx-ca"}],
	"routing":{"rules":[{"type":"field","ruleTag":"xo-tunnel-allow","outboundTag":"x"},{"type":"field","ruleTag":"xo-tunnel-block","outboundTag":"b"},{"type":"field","ruleTag":"xo-psx-ca-in","inboundTag":["a"],"outboundTag":"xo-psx-ca"},{"type":"field","domain":["geosite:category-ir"],"outboundTag":"block"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	return asMap(v)
}

func ruleTags(root *OMap) []string {
	var tags []string
	for _, r := range asArr(asMap(root.Get("routing")).Get("rules")) {
		tags = append(tags, asStr(asMap(r).Get("ruleTag")))
	}
	return tags
}

func obTags(root *OMap) string {
	var obs []string
	for _, o := range asArr(root.Get("outbounds")) {
		obs = append(obs, asStr(asMap(o).Get("tag")))
	}
	return strings.Join(obs, ",")
}

func TestSetIpsParts(t *testing.T) {
	root := ipsTestRoot(t)
	p := &IpsSettings{Routes: map[string]string{"a": "psi-ca", "b": "wg-gb", "gone": "psi-ca"},
		Domains: map[string][]string{"wg-gb": {"openai.com"}}, Ports: map[string]int{"psi-ca": 40101, "wg-gb": 41105}}
	setIpsParts(root, p)
	setIpsParts(root, p) // twice: no duplicates
	got := strings.Join(ruleTags(root), ",")
	want := "xo-tunnel-allow,xo-tunnel-block,xo-ips-psi-ca-dns,xo-ips-psi-ca-udp,xo-ips-psi-ca-in,xo-ips-wg-gb-dns,xo-ips-wg-gb-udp,xo-ips-wg-gb-in,xo-ips-wg-gb-dom,"
	if got != want {
		t.Fatalf("rule order\n got %s\nwant %s", got, want)
	}
	seen := map[string]bool{}
	for _, tg := range ruleTags(root) {
		if tg != "" && seen[tg] {
			t.Fatalf("duplicate ruleTag %s", tg)
		}
		seen[tg] = true
	}
	if o := obTags(root); o != "direct,xo-ips-psi-ca,xo-ips-dns-psi-ca,xo-ips-wg-gb,xo-ips-dns-wg-gb,xo-ips-block" {
		t.Fatalf("outbounds %v", o)
	}
	s := string(EncodeIndent(root))
	for _, k := range []string{`"rewriteNetwork": "tcp"`, `"rewriteAddress": "1.1.1.1"`, `"rewritePort": 53`, `"action": "direct"`,
		`"dialerProxy": "xo-ips-psi-ca"`, `"dialerProxy": "xo-ips-wg-gb"`, `"port": 41105`, `"address": "127.0.0.1"`} {
		if !strings.Contains(s, k) {
			t.Fatalf("missing %s in %s", k, s)
		}
	}
	if strings.Contains(s, `"gone"`) || strings.Contains(s, "xo-psx") {
		t.Fatalf("stale inbound or old prefix: %s", s)
	}
	setIpsParts(root, nil)
	if s := string(EncodeIndent(root)); strings.Contains(s, "xo-ips") {
		t.Fatalf("not removed: %s", s)
	}
}

// WARP stays its own part: when WARP saves its rules (they go right after
// the tunnel rules), ipsFirst puts ours back in front, so an inbound on
// both lists leaves through its ipsiphon exit.
func TestIpsBeforeWarp(t *testing.T) {
	root := ipsTestRoot(t)
	setIpsParts(root, &IpsSettings{Routes: map[string]string{"w": "psi-ca"}, Ports: map[string]int{"psi-ca": 40101}})
	setWarpParts(root, &WarpSettings{On: true, Inbounds: []string{"w"}, Domains: []string{"x.ai"}, Acct: &WarpAccount{Secret: "s", PeerPub: "p", Addr4: "172.16.0.2"}})
	if got := strings.Join(ruleTags(root), ","); !strings.HasPrefix(got, "xo-tunnel-allow,xo-tunnel-block,xo-warp") {
		t.Fatalf("setup: warp should have gone first here: %s", got)
	}
	ipsFirst(root)
	got := strings.Join(ruleTags(root), ",")
	want := "xo-tunnel-allow,xo-tunnel-block,xo-ips-psi-ca-dns,xo-ips-psi-ca-udp,xo-ips-psi-ca-in,xo-warp-in,xo-warp,"
	if got != want {
		t.Fatalf("order\n got %s\nwant %s", got, want)
	}
	// WARP's own parts are untouched by ours
	setIpsParts(root, nil)
	if got := strings.Join(ruleTags(root), ","); got != "xo-tunnel-allow,xo-tunnel-block,xo-warp-in,xo-warp," {
		t.Fatalf("warp rules changed: %s", got)
	}
	if !strings.Contains(obTags(root), "warp") {
		t.Fatal("warp outbound removed")
	}
}

// a down or gone exit keeps its outbound: the inbound fails closed and
// never falls back to the default outbound
func TestIpsFailClosed(t *testing.T) {
	root := ipsTestRoot(t)
	setIpsParts(root, &IpsSettings{Routes: map[string]string{"c": "wg-fi"}, Ports: map[string]int{"wg-fi": 41107}})
	var inRule *OMap
	for _, r := range asArr(asMap(root.Get("routing")).Get("rules")) {
		if asStr(asMap(r).Get("ruleTag")) == "xo-ips-wg-fi-in" {
			inRule = asMap(r)
		}
	}
	if inRule == nil || asStr(inRule.Get("outboundTag")) != "xo-ips-wg-fi" || inRule.Get("network") != nil {
		t.Fatalf("catch-all rule missing: %s", EncodeIndent(root))
	}
	if s := string(EncodeIndent(root)); strings.Contains(s, "fallback") || strings.Contains(s, "balancer") {
		t.Fatal("no fallback expected")
	}
	setIpsParts(root, &IpsSettings{Routes: map[string]string{"c": "wg-fi"}})
	if strings.Contains(string(EncodeIndent(root)), "xo-ips") {
		t.Fatal("rule without port")
	}
	setIpsParts(root, &IpsSettings{Routes: map[string]string{"c": "../x"}, Ports: map[string]int{"../x": 1}})
	if strings.Contains(string(EncodeIndent(root)), "xo-ips") {
		t.Fatal("bad exit id accepted")
	}
}

func TestIpsExitOf(t *testing.T) {
	ps := IpsSettings{Routes: map[string]string{"a": "psi-ca", "b": "wg-nl"}}
	for tag, want := range map[string]string{"a": "ips:psi-ca", "b": "ips:wg-nl", "x": "direct"} {
		if got := ipsExitOf(tag, ps); got != want {
			t.Fatalf("%s: %s want %s", tag, got, want)
		}
	}
	ws := WarpSettings{On: true, Inbounds: []string{"a"}, Acct: &WarpAccount{}}
	if !onWarpList("a", ws) || onWarpList("b", ws) {
		t.Fatal("warp list")
	}
	ws.On = false
	if onWarpList("a", ws) {
		t.Fatal("warp off")
	}
}

func TestPsxList(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "exits.list"), []byte("ca:40101\njunk\njp:40106\nca:1\nXX:5\n"), 0o644)
	l := psxList(d)
	if len(l) != 2 || l[0] != (psxExit{"ca", 40101}) || l[1] != (psxExit{"jp", 40106}) {
		t.Fatalf("%v", l)
	}
	if err := psxWriteList(d, []psxExit{{"jp", 40106}, {"ca", 40101}, {"fi", 40102}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(d, "exits.list"))
	if string(b) != "ca:40101\nfi:40102\njp:40106\n" {
		t.Fatalf("%q", b)
	}
}

func TestIpsCountries(t *testing.T) {
	var got []string
	for _, c := range psxCountries {
		got = append(got, c.CC)
	}
	if strings.Join(got, ",") != "ca,fi,sg,jp,nl,us,se" {
		t.Fatalf("psiphon list %v", got)
	}
	got = nil
	for _, l := range wgLocations {
		got = append(got, l.CC)
	}
	if strings.Join(got, ",") != "nl,gb,fi" {
		t.Fatalf("wg list %v", got)
	}
}

func TestIpsPrune(t *testing.T) {
	ps := IpsSettings{Routes: map[string]string{"a": "psi-ca"}, Domains: map[string][]string{"wg-nl": {"x.com"}}, Ports: map[string]int{"psi-ca": 1, "wg-nl": 2, "psi-fi": 3}}
	ipsPrune(&ps)
	if len(ps.Ports) != 2 || ps.Ports["psi-fi"] != 0 {
		t.Fatalf("%v", ps.Ports)
	}
}

func TestIpsEmbedded(t *testing.T) {
	s := string(psxScript)
	for _, k := range []string{"DIR=/opt/psiphon-exits", "psiphon-exit-$cc", "uninstall_exits", "x86_64"} {
		if !strings.Contains(s, k) {
			t.Fatalf("psiphon script lacks %q", k)
		}
	}
	h := string(hrScript)
	for _, k := range []string{"COMMIT=8b17b6aabb46d094b3bbaa5b771b0b700946bb7e", "codeload.github.com/icubaby/HideRoute", "sha256sum -c", "patch -p1", "verify"} {
		if !strings.Contains(h, k) {
			t.Fatalf("hideroute script lacks %q", k)
		}
	}
	// only our diff is embedded, never HideRoute's files
	p := string(hrPatch)
	if !strings.HasPrefix(p, "--- a/core/netns.sh\n+++ b/core/netns.sh\n") || strings.Count(p, "\n--- a/") != 0 {
		t.Fatalf("patch should touch core/netns.sh only")
	}
	if n := len(strings.Split(p, "\n")); n > 160 {
		t.Fatalf("patch too large (%d lines): only our diff belongs here", n)
	}
}

// the Go check and the script's verify agree on what "patched" means
func TestHrPatchedText(t *testing.T) {
	var added []string
	for _, ln := range strings.Split(string(hrPatch), "\n") {
		if strings.HasPrefix(ln, "+") && !strings.HasPrefix(ln, "+++") {
			added = append(added, ln[1:])
		}
	}
	good := "#!/bin/bash\n" + strings.Join(added, "\n") + "\n"
	if err := hrPatchedText(good); err != nil {
		t.Fatalf("patched text refused: %v", err)
	}
	if hrPatchedText("#!/bin/bash\nmicrosocks -i x\n") == nil {
		t.Fatal("unpatched text accepted")
	}
	if hrPatchedText(good+"    sysctl -w net.ipv4.conf.all.route_localnet=1\n") == nil {
		t.Fatal("global route_localnet accepted")
	}
}

func hrTestDirs(t *testing.T) {
	d := t.TempDir()
	od, oc, os_, oh := hrDir, hrConf, hrState, hrHideMe
	hrDir, hrConf, hrState, hrHideMe = filepath.Join(d, "opt"), filepath.Join(d, "etc"), filepath.Join(d, "state"), filepath.Join(d, "hm")
	t.Cleanup(func() { hrDir, hrConf, hrState, hrHideMe = od, oc, os_, oh })
	os.MkdirAll(filepath.Join(hrConf, "accounts", "hm1"), 0o700)
	os.MkdirAll(filepath.Join(hrConf, "accounts", "hm2"), 0o700)
	os.WriteFile(filepath.Join(hrConf, "accounts", "hm1", "accessToken.txt"), []byte("tok"), 0o600)
	os.WriteFile(filepath.Join(hrConf, "accounts", "hm1", "meta.env"), []byte("tier=\"free\"\nmax_conn=\"1\"\nusername=\"u1\"\ncreated_at=\"2026-12-21 10:59:21\"\n"), 0o600)
	os.WriteFile(filepath.Join(hrConf, "locations.db"), []byte(
		"1|NL-FREE|Netherlands (Free)|free|free-nl.hideservers.net|41101|0|hm1\n"+
			"5|UK-FREE|United Kingdom (Free)|free|free-uk.hideservers.net|41105|0|hm2\n"+
			"7|FI-FREE|Finland (Free)|free|free-fi.hideservers.net|41107|0|auto\n"+
			"8|CH-FREE|Switzerland (Free)|free|free-ch.hideservers.net|41108|0|hm9\n"), 0o644)
}

func TestWGExits(t *testing.T) {
	hrTestDirs(t)
	if l := wgExits(); len(l) != 0 {
		t.Fatalf("unpatched/absent HideRoute must give no exits: %v", l)
	}
	os.MkdirAll(filepath.Join(hrDir, "core"), 0o755)
	os.WriteFile(filepath.Join(hrDir, "core", "netns.sh"), []byte("microsocks\n"), 0o755)
	if l := wgExits(); len(l) != 0 {
		t.Fatalf("unpatched HideRoute must give no exits: %v", l)
	}
	var added []string
	for _, ln := range strings.Split(string(hrPatch), "\n") {
		if strings.HasPrefix(ln, "+") && !strings.HasPrefix(ln, "+++") {
			added = append(added, ln[1:])
		}
	}
	os.WriteFile(filepath.Join(hrDir, "core", "netns.sh"), []byte("#!/bin/bash\n"+strings.Join(added, "\n")+"\n"), 0o755)
	l := wgExits()
	// nl: pinned + token; gb: pinned, no token; fi: auto; ch: not ours
	if len(l) != 1 || l[0].ID != "wg-nl" || l[0].Port != 41101 || l[0].Unit != "hideroute@1" {
		t.Fatalf("%+v", l)
	}
	if err := hrSetAccount(7, "xo-fi"); err != nil {
		t.Fatal(err)
	}
	db := hrReadDB()
	if db[7].Account != "xo-fi" || db[1].Account != "hm1" || db[8].Account != "hm9" || len(db) != 4 {
		t.Fatalf("db %+v", db)
	}
	b, _ := os.ReadFile(filepath.Join(hrConf, "locations.db"))
	if !strings.Contains(string(b), "7|FI-FREE|Finland (Free)|free|free-fi.hideservers.net|41107|0|xo-fi\n8|CH-FREE") {
		t.Fatalf("db rewritten badly: %s", b)
	}
	if hrSetAccount(42, "x") == nil {
		t.Fatal("unknown location accepted")
	}
	if m := hrMeta("hm1"); m["username"] != "u1" || m["tier"] != "free" {
		t.Fatalf("meta %v", m)
	}
	if hrHasToken("../hm1") || hrHasToken("auto") || !hrHasToken("hm1") {
		t.Fatal("token check")
	}
}

// the password reaches the program on its pty, never in argv or output
func TestPtyRun(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no pty")
	}
	out, err := ptyRun(10*time.Second, []byte("s3cr3t-pw"), "bash", "-c",
		`[ -t 0 ] || { echo "not a tty"; exit 3; }; printf "Password: "; read -s p; echo; [ "$p" = s3cr3t-pw ] && echo GOT-IT || echo "wrong:$p"`)
	if err != nil || !strings.Contains(out, "GOT-IT") {
		t.Fatalf("err=%v out=%q", err, out)
	}
	if strings.Contains(out, "s3cr3t-pw") {
		t.Fatalf("password leaked to output: %q", out)
	}
}

// Psiphon install is refused off amd64 (its Linux client is x86_64-only)
func TestPsxArch(t *testing.T) {
	info := psxInfo()
	if runtime.GOARCH == "amd64" {
		if info["archOK"] != true {
			t.Fatal("amd64 must allow Psiphon")
		}
		return
	}
	if info["archOK"] != false || info["archMsg"] == nil {
		t.Fatalf("%v", info)
	}
	rec := httptest.NewRecorder()
	(&App{}).handlePsxInstall(rec, httptest.NewRequest("POST", "/api/ipsiphon/psiphon/install", strings.NewReader(`{"exits":[{"cc":"ca","port":40101}]}`)))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "x86_64") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}
