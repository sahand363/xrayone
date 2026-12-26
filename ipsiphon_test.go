package main

import (
	"encoding/json"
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
	// an exit with no port (gone / off) blocks its inbound
	setIpsParts(root, &IpsSettings{Routes: map[string]string{"c": "wg-fi"}})
	if got := strings.Join(ruleTags(root), ","); !strings.Contains(got, "xo-ips-off-in") || strings.Contains(got, "xo-ips-wg-fi") {
		t.Fatalf("dead exit not blocked: %s", got)
	}
	if !strings.Contains(obTags(root), "xo-ips-block") {
		t.Fatal("block outbound missing")
	}
	setIpsParts(root, &IpsSettings{Routes: map[string]string{"c": "../x"}, Ports: map[string]int{"../x": 1}})
	if strings.Contains(string(EncodeIndent(root)), "xo-ips") {
		t.Fatal("bad exit id accepted")
	}
}

func TestIpsExitOf(t *testing.T) {
	ps := IpsSettings{Routes: map[string]string{"a": "psi-ca", "b": "wg-nl"}}
	for tag, want := range map[string]string{"a": "ips:psi-ca", "b": "ips:wg-nl", "x": "direct"} {
		if got := ipsExitOf(tag, ps, WarpSettings{}); got != want {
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

func TestIpsCountries(t *testing.T) {
	var got []string
	for _, c := range psxCountries {
		got = append(got, c.CC)
	}
	if strings.Join(got, ",") != "ca,us,gb,fr,de,be,ch,se,dk,at" {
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
	u := psxUnitText("jp", 40210)
	for _, k := range []string{"ExecStartPre=/usr/bin/find /opt/psiphon-exits/xo/jp -mindepth 1 -maxdepth 1 ! -name psiphon.config -exec rm -rf {} +",
		"MemoryMax=60M", "-config /opt/psiphon-exits/xo/jp/psiphon.config"} {
		if !strings.Contains(u, k) {
			t.Fatalf("psiphon unit lacks %q", k)
		}
	}
	if c := psxConfig("jp", 40210); !strings.Contains(c, `"EgressRegion": "JP"`) || !strings.Contains(c, `"ListenInterface": "lo"`) || !strings.Contains(c, `"LocalSocksProxyPort": 40210`) {
		t.Fatalf("psiphon config %s", c)
	}
	if !strings.Contains(psxWatchdog, "systemctl restart") || strings.Contains(psxWatchdog, "psiphon-exit-$") {
		t.Fatal("watchdog must restart only the panel's own exits")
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

// Psiphon is refused off amd64 (its Linux client is x86_64-only)
func TestPsxArch(t *testing.T) {
	info := psxInfo(IpsSettings{})
	if runtime.GOARCH == "amd64" {
		if info["archOK"] != true {
			t.Fatal("amd64 must allow Psiphon")
		}
		return
	}
	if info["archOK"] != false || info["archMsg"] == nil {
		t.Fatalf("%v", info)
	}
	if err := psxEnsureBase(); err == nil || !strings.Contains(err.Error(), "x86_64") {
		t.Fatalf("%v", err)
	}
}

// a plan: exits that are on get rules; a route to one that is off is blocked
func TestIpsPlanLive(t *testing.T) {
	root := ipsTestRoot(t)
	p := &IpsSettings{Routes: map[string]string{"a": "psi-ca", "b": "pv-pl"}, Ports: map[string]int{"psi-ca": 40201, "pv-pl": 42107},
		live: map[string]int{"psi-ca": 40201}}
	setIpsParts(root, p)
	got := strings.Join(ruleTags(root), ",")
	if !strings.Contains(got, "xo-ips-psi-ca-in") || strings.Contains(got, "xo-ips-pv-pl-in") || !strings.Contains(got, "xo-ips-off-in") {
		t.Fatalf("%s", got)
	}
	p.live["pv-pl"] = 42107
	setIpsParts(root, p)
	s := string(EncodeIndent(root))
	if !strings.Contains(s, `"rewriteAddress": "10.2.0.1"`) || !strings.Contains(s, `"port": 42107`) || strings.Contains(s, "xo-ips-off-in") {
		t.Fatalf("proton exit: %s", s)
	}
}

func ipsExtraRoot(t *testing.T) *OMap {
	v, err := ParseOrdered([]byte(`{"inbounds":[{"tag":"api","port":1,"protocol":"dokodemo-door"},
	{"tag":"r","port":2,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"ali","flow":"xtls-rprx-vision"},{"id":"22222222-2222-4222-8222-222222222222","email":"bob"}]}},
	{"tag":"t","port":3,"protocol":"trojan","settings":{"clients":[{"password":"pw","email":"ali"},{"password":"pw2","email":"eve"}]}}],
	"api":{"tag":"api"},"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	return asMap(v)
}

// per-country configs: one hidden client per exit that is on, on the
// client's first VLESS/VMess/Trojan inbound, stable secrets, user rules
func TestIpsExtras(t *testing.T) {
	root := ipsExtraRoot(t)
	p := &IpsSettings{live: map[string]int{"psi-ca": 40201, "wg-gb": 41105}, cx: map[string]bool{"ali": true, "eve": true}}
	setIpsParts(root, p)
	s1 := string(EncodeIndent(root))
	setIpsParts(root, p)
	if s2 := string(EncodeIndent(root)); s1 != s2 {
		t.Fatal("not idempotent")
	}
	var emails []string
	ids := map[string]string{}
	for _, v := range asArr(root.Get("inbounds")) {
		for _, c := range clientsOf(asMap(v)) {
			e := asStr(asMap(c).Get("email"))
			emails = append(emails, asStr(asMap(v).Get("tag"))+":"+e)
			ids[e] = asStr(asMap(c).Get("id")) + asStr(asMap(c).Get("password"))
		}
	}
	want := "r:ali,r:bob,r:ali~psi-ca,r:ali~wg-gb,t:ali,t:eve,t:eve~psi-ca,t:eve~wg-gb"
	if strings.Join(emails, ",") != want {
		t.Fatalf("clients\n got %s\nwant %s", strings.Join(emails, ","), want)
	}
	if ids["ali~psi-ca"] == ids["ali"] || ids["ali~psi-ca"] == ids["ali~wg-gb"] || len(ids["ali~psi-ca"]) != 36 || len(ids["eve~psi-ca"]) != 32 {
		t.Fatalf("secrets %v", ids)
	}
	if ids["ali~psi-ca"] != ipsDeriveUUID("11111111-1111-4111-8111-111111111111", "psi-ca") {
		t.Fatal("secret not derived")
	}
	got := strings.Join(ruleTags(root), ",")
	if !strings.HasPrefix(got, "xo-ips-psi-ca-udns,xo-ips-psi-ca-uudp,xo-ips-psi-ca-user,xo-ips-wg-gb-udns") {
		t.Fatalf("rules %s", got)
	}
	if !strings.Contains(s1, `"flow": "xtls-rprx-vision"`) || strings.Count(s1, "xtls-rprx-vision") != 3 {
		t.Fatal("extra vless clients keep the flow")
	}
	// client off (not in cx) or exit off: extras go
	p.cx = map[string]bool{"eve": true}
	p.live = map[string]int{"psi-ca": 40201}
	setIpsParts(root, p)
	s := string(EncodeIndent(root))
	if strings.Contains(s, "ali~") || strings.Contains(s, "wg-gb") || !strings.Contains(s, "eve~psi-ca") {
		t.Fatalf("stale extras: %s", s)
	}
	setIpsParts(root, nil)
	if s := string(EncodeIndent(root)); strings.Contains(s, "~") || strings.Contains(s, "xo-ips") {
		t.Fatalf("not removed: %s", s)
	}
	if b, id := extraBase("ali~pv-pl"); b != "ali" || id != "pv-pl" || !isExtraEmail("a~b") || isExtraEmail("ali") || reEmail.MatchString("a~b") {
		t.Fatal("names")
	}
	if l := ipsExtraLabel("ali", "pv-pl"); l != "ali · 🇵🇱 Poland · WireGuard·Proton" {
		t.Fatalf("label %q", l)
	}
}

// Proton keys: X25519 from the Ed25519 seed (as Proton's client), and the
// helper Xray has no way out but the tunnel
func TestPvKeysAndHelper(t *testing.T) {
	pemS, sk, pk, err := pvKeys()
	if err != nil || !strings.HasPrefix(pemS, "-----BEGIN PUBLIC KEY-----") || len(sk) != 32 || len(pk) != 32 {
		t.Fatalf("%v %d %d", err, len(sk), len(pk))
	}
	if sk[0]&7 != 0 || sk[31]&128 != 0 || sk[31]&64 == 0 {
		t.Fatal("not clamped")
	}
	c := &pvCountry{CC: "pl", Key: "k", PeerPub: "p", EntryIP: "1.2.3.4"}
	s := string(pvHelperConfig(c, 42107))
	for _, k := range []string{`"noKernelTun": true`, `"listen": "127.0.0.1"`, `"port": 42107`, `"address": "10.2.0.1"`, `"endpoint": "1.2.3.4:51820"`} {
		if !strings.Contains(s, k) {
			t.Fatalf("helper lacks %s: %s", k, s)
		}
	}
	if strings.Contains(s, "freedom") {
		t.Fatal("helper must have no direct outbound")
	}
	if pvPortOf("pl") != 42107 || pvPortOf("xx") != 0 || len(pvCountries) != 10 {
		t.Fatal("countries")
	}
}

func TestPvPick(t *testing.T) {
	var free []pvLogical
	_ = json.Unmarshal([]byte(`[{"Name":"PL#1","ExitCountry":"PL","Status":1,"Load":80,"Servers":[{"EntryIP":"1.1.1.1","X25519PublicKey":"a","Status":1}]},
	{"Name":"PL#2","ExitCountry":"PL","Status":1,"Load":20,"Servers":[{"EntryIP":"2.2.2.2","X25519PublicKey":"","Status":1},{"EntryIP":"3.3.3.3","X25519PublicKey":"b","Status":1}]},
	{"Name":"PL#3","ExitCountry":"PL","Status":0,"Load":1,"Servers":[{"EntryIP":"4.4.4.4","X25519PublicKey":"c","Status":1}]}]`), &free)
	l, i, ok := pvPick(free, "pl")
	if !ok || l.Name != "PL#2" || l.Servers[i].EntryIP != "3.3.3.3" {
		t.Fatalf("%v %d %v", l.Name, i, ok)
	}
	if _, _, ok := pvPick(free, "nl"); ok {
		t.Fatal("no NL server")
	}
}

// Calls (UDP): block by default; warp sends non-DNS UDP of exit inbounds
// and extra configs to WARP only while WARP's outbound is in the config,
// else back to the blackhole (never direct). DNS keeps its exit.
func TestIpsCallsWarp(t *testing.T) {
	udpOuts := func(root *OMap) map[string]string {
		m := map[string]string{}
		for _, r := range asArr(asMap(root.Get("routing")).Get("rules")) {
			rr := asMap(r)
			o := asStr(rr.Get("outboundTag"))
			if b := asStr(rr.Get("balancerTag")); b != "" {
				o = "bal:" + b
			}
			m[asStr(rr.Get("ruleTag"))] = o
		}
		return m
	}
	root := ipsExtraRoot(t)
	p := &IpsSettings{Routes: map[string]string{"t": "wg-gb"}, Ports: map[string]int{"wg-gb": 41105},
		live: map[string]int{"psi-ca": 40201, "wg-gb": 41105}, cx: map[string]bool{"ali": true}, Calls: ipsCallsWarp}
	// WARP off: block
	setIpsParts(root, p)
	m := udpOuts(root)
	if m["xo-ips-wg-gb-udp"] != ipsBlock || m["xo-ips-psi-ca-uudp"] != ipsBlock || !strings.Contains(obTags(root), ipsBlock) {
		t.Fatalf("warp off must block: %v", m)
	}
	// WARP on: warp
	setWarpParts(root, &WarpSettings{On: true, Acct: &WarpAccount{Secret: "s", PeerPub: "p", Addr4: "172.16.0.2"}})
	setIpsParts(root, p)
	m = udpOuts(root)
	if m["xo-ips-wg-gb-udp"] != "bal:"+ipsUBal+"wg-gb" || m["xo-ips-psi-ca-uudp"] != "bal:"+ipsUBal+"psi-ca" {
		t.Fatalf("warp on: %v", m)
	}
	// the exit's loopback: UDP -> WARP, TCP (probe) -> the exit; first in our rules
	if m[ipsLB+"wg-gb-u"] != warpOut || m[ipsLB+"wg-gb-t"] != "xo-ips-wg-gb" || m[ipsLB+"psi-ca-u"] != warpOut {
		t.Fatalf("loopback rules: %v", m)
	}
	first := ""
	for _, r := range asArr(asMap(root.Get("routing")).Get("rules")) {
		if tg := asStr(asMap(r).Get("ruleTag")); strings.HasPrefix(tg, ipsPrefix) {
			first = tg
			break
		}
	}
	if !strings.HasPrefix(first, ipsLB) {
		t.Fatalf("loopback rules must come first, got %s", first)
	}
	bals := asArr(asMap(root.Get("routing")).Get("balancers"))
	if len(bals) != 2 || asStr(asMap(bals[0]).Get("fallbackTag")) != ipsBlock {
		t.Fatalf("balancers: %v", bals)
	}
	ob := asMap(root.Get("observatory"))
	if ob == nil || len(asArr(ob.Get("subjectSelector"))) != 2 || !hasOutbound(root, ipsLB+"wg-gb") || !hasOutbound(root, ipsBlock) {
		t.Fatalf("observatory/outbounds: %v %s", ob, obTags(root))
	}
	if m["xo-ips-wg-gb-dns"] != ipsDNS+"wg-gb" || m["xo-ips-psi-ca-udns"] != ipsDNS+"psi-ca" || m["xo-ips-wg-gb-in"] != "xo-ips-wg-gb" {
		t.Fatalf("dns/tcp must keep the exit: %v", m)
	}
	// setting block with WARP on: block
	q := *p
	q.Calls = ""
	setIpsParts(root, &q)
	if m = udpOuts(root); m["xo-ips-wg-gb-udp"] != ipsBlock || m["xo-ips-psi-ca-uudp"] != ipsBlock {
		t.Fatalf("block mode: %v", m)
	}
	if root.Has("observatory") || asMap(root.Get("routing")).Has("balancers") || hasOutbound(root, ipsLB+"wg-gb") {
		t.Fatalf("block mode must drop balancers/observatory/loopbacks")
	}
	// WARP turned off again (hook runs after setWarpParts): block
	setIpsParts(root, p)
	setWarpParts(root, &WarpSettings{On: false})
	setIpsParts(root, p)
	m = udpOuts(root)
	if m["xo-ips-wg-gb-udp"] != ipsBlock || strings.Contains(obTags(root), warpOut+",") || hasOutbound(root, warpOut) || root.Has("observatory") {
		t.Fatalf("after warp off: %v %s", m, obTags(root))
	}
	for k, v := range m {
		if strings.HasSuffix(k, "udp") && v != ipsBlock {
			t.Fatalf("%s -> %s", k, v)
		}
	}
}
