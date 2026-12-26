package main

// WARP exit: chosen sites leave the main server through Cloudflare WARP
// (an Xray wireguard outbound), for services that refuse the server's own
// address (some AI services, Google). The free WARP account is registered
// once from the panel and kept in state.json.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	warpOut  = "xo-warp"
	warpRule = "xo-warp"
	// warpProbe: a loopback-only SOCKS inbound routed to WARP, so the panel
	// can check WARP is up and read its exit IP and location.
	warpProbe = "xo-warp-probe"
	// Cloudflare's WARP endpoint as an address, so the outbound needs no DNS.
	warpEndpoint = "162.159.192.1:2408"

	warpRegURL = "https://api.cloudflareclient.com/v0a2158/reg"
)

// warpEndpoints: other WARP ports/addresses tried, in order, when WARP does
// not answer on the current one (some networks get "port unreachable" on
// 2408 while other WARP ports work).
var warpEndpoints = []string{"162.159.192.1:2408", "162.159.192.1:4500", "162.159.192.1:1701", "162.159.192.1:854", "162.159.195.1:500"}

// warpDefaultDomains: a starting list shown when the box is empty.
var warpDefaultDomains = []string{
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"anthropic.com", "claude.ai",
	"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
	"grok.com", "x.ai", "perplexity.ai",
}

type WarpAccount struct {
	ID       string `json:"id"`
	Token    string `json:"token"`
	Secret   string `json:"secret"` // wireguard private key (base64)
	PeerPub  string `json:"peerPub"`
	Addr4    string `json:"addr4"`
	Addr6    string `json:"addr6,omitempty"`
	Reserved []int  `json:"reserved"`
	Made     int64  `json:"made"`
}

type WarpSettings struct {
	On       bool         `json:"on,omitempty"`
	Domains  []string     `json:"domains,omitempty"`
	Inbounds []string     `json:"inbounds,omitempty"` // inbound tags sent wholly through WARP
	License  string       `json:"license,omitempty"`  // WARP+ key
	Probe    int          `json:"probe,omitempty"`    // loopback port of warpProbe
	Endpoint string       `json:"endpoint,omitempty"` // WARP endpoint in use ("" = warpEndpoint)
	Acct     *WarpAccount `json:"acct,omitempty"`
}

// isSystemTag: inbounds XRay One owns (tunnel parts and the WARP probe);
// they never get clients and are not shown for editing.
func isSystemTag(t string) bool { return isTunnelTag(t) || t == warpProbe }

func (w *WarpSettings) endpoint() string {
	if w.Endpoint != "" {
		return w.Endpoint
	}
	return warpEndpoint
}

// warpFind: when WARP does not answer through the probe, try the other
// endpoints one by one and keep the first that answers. ok=false: none did
// (the settings come back with the endpoint they had).
func warpFind(ws WarpSettings, apply func(WarpSettings) error, wait time.Duration) (WarpSettings, bool) {
	if ws.Probe == 0 || warpReady(ws.Probe, wait) {
		return ws, true
	}
	cur := ws.endpoint()
	for _, ep := range warpEndpoints {
		if ep == cur {
			continue
		}
		try := ws
		try.Endpoint = ep
		if apply(try) != nil {
			continue
		}
		if warpReady(ws.Probe, 12*time.Second) {
			return try, true
		}
	}
	_ = apply(ws)
	return ws, false
}

func (s *Store) warpCopy() WarpSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.Warp
	w.Domains = append([]string{}, w.Domains...)
	w.Inbounds = append([]string{}, w.Inbounds...)
	if w.Acct != nil {
		a := *w.Acct
		w.Acct = &a
	}
	return w
}

// warpRegister makes a new free WARP account.
func warpRegister(url string) (*WarpAccount, error) {
	priv, pub, err := wgKeyPair()
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{
		"key": pub, "install_id": "", "fcm_token": "", "type": "Android", "locale": "en_US",
		"tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	})
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-2158")
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("WARP registration failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("WARP registration failed: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(raw[:min(len(raw), 200)])))
	}
	var r struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Config struct {
			ClientID string `json:"client_id"`
			Peers    []struct {
				PublicKey string `json:"public_key"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("WARP registration: bad answer: %w", err)
	}
	if len(r.Config.Peers) == 0 || r.Config.Peers[0].PublicKey == "" || r.Config.Interface.Addresses.V4 == "" {
		return nil, errors.New("WARP registration: answer has no peer or address")
	}
	a := &WarpAccount{ID: r.ID, Token: r.Token, Secret: priv, PeerPub: r.Config.Peers[0].PublicKey,
		Addr4: r.Config.Interface.Addresses.V4, Addr6: r.Config.Interface.Addresses.V6, Made: time.Now().Unix()}
	if b, err := base64.StdEncoding.DecodeString(r.Config.ClientID); err == nil && len(b) == 3 {
		a.Reserved = []int{int(b[0]), int(b[1]), int(b[2])}
	} else {
		a.Reserved = []int{0, 0, 0}
	}
	return a, nil
}

// warpDomains turns the user's list into Xray rule entries: a plain name
// matches the name and its subdomains; geosite:, full:, regexp:, keyword:,
// domain: and ext: entries pass through.
// warpLicense moves the account to a WARP+ key.
func warpLicense(base string, a *WarpAccount, key string) error {
	body, _ := json.Marshal(map[string]string{"license": key})
	req, _ := http.NewRequest("PUT", base+"/"+a.ID+"/account", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-2158")
	req.Header.Set("Authorization", "Bearer "+a.Token)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("WARP+ key: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("WARP+ key refused: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func warpDomains(in []string) []any {
	var out []any
	seen := map[string]bool{}
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
		if i := strings.IndexByte(d, '/'); i >= 0 && !strings.HasPrefix(d, "regexp:") {
			d = d[:i]
		}
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		if !strings.Contains(d, ":") {
			d = "domain:" + d
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(c rune) bool { return c == '\n' || c == ',' || c == ' ' || c == '\r' || c == '\t' })
}

// setWarpParts writes (or with w == nil / off removes) the WARP outbound and
// its routing rule. The rule sits after XRay One's tunnel rules and before
// the user's own rules; the outbound goes at the end so the default
// (first) outbound never changes.
func setWarpParts(root *OMap, w *WarpSettings) {
	on := w != nil && w.On && w.Acct != nil
	doms := []any{}
	if on {
		doms = warpDomains(w.Domains)
	}
	var ibs []any
	for _, v := range asArr(root.Get("inbounds")) {
		if asStr(asMap(v).Get("tag")) != warpProbe {
			ibs = append(ibs, v)
		}
	}
	probe := on && w.Probe > 0
	if probe {
		ibs = append(ibs, om("tag", warpProbe, "listen", "127.0.0.1", "port", w.Probe, "protocol", "socks",
			"settings", om("auth", "noauth", "udp", false)))
	}
	if ibs == nil {
		ibs = []any{}
	}
	root.Set("inbounds", ibs)
	var obs []any
	for _, v := range asArr(root.Get("outbounds")) {
		if asStr(asMap(v).Get("tag")) != warpOut {
			obs = append(obs, v)
		}
	}
	if on {
		a := w.Acct
		addr := []any{a.Addr4 + "/32"}
		if a.Addr6 != "" {
			addr = append(addr, a.Addr6+"/128")
		}
		res := []any{}
		for _, n := range a.Reserved {
			res = append(res, n)
		}
		obs = append(obs, om("protocol", "wireguard", "tag", warpOut, "settings", om(
			"secretKey", a.Secret, "address", addr, "mtu", 1280, "reserved", res,
			"domainStrategy", "ForceIPv4",
			// userspace WireGuard: as root Xray would otherwise make a kernel
			// tun (wg0) on the host, whose handshake got no answer on some
			// servers (and it puts WARP's address on the host)
			"noKernelTun", true,
			"peers", []any{om("publicKey", a.PeerPub, "endpoint", w.endpoint(), "allowedIPs", []any{"0.0.0.0/0", "::/0"})})))
	}
	if obs == nil {
		obs = []any{}
	}
	root.Set("outbounds", obs)

	rt := asMap(root.Get("routing"))
	if rt == nil {
		if !on {
			return
		}
		rt = NewOMap()
		root.Set("routing", rt)
	}
	var rest []any
	cut := 0
	for _, v := range asArr(rt.Get("rules")) {
		tag := asStr(asMap(v).Get("ruleTag"))
		if tag == warpRule || tag == warpRule+"-in" || tag == warpProbe {
			continue
		}
		rest = append(rest, v)
		if strings.HasPrefix(tag, "xo-tunnel") {
			cut = len(rest)
		}
	}
	rules := append([]any{}, rest[:cut]...)
	if probe {
		rules = append(rules, om("type", "field", "ruleTag", warpProbe, "inboundTag", []any{warpProbe}, "outboundTag", warpOut))
	}
	if on && len(w.Inbounds) > 0 {
		var in []any
		for _, t := range w.Inbounds {
			in = append(in, t)
		}
		rules = append(rules, om("type", "field", "ruleTag", warpRule+"-in", "inboundTag", in, "outboundTag", warpOut))
	}
	if on && len(doms) > 0 {
		rules = append(rules, om("type", "field", "ruleTag", warpRule, "domain", doms, "outboundTag", warpOut))
	}
	tail := rest[cut:]
	rules = append(rules, tail...)
	if rules == nil {
		rules = []any{}
	}
	rt.Set("rules", rules)
}

func (a *App) handleWarpGet(w http.ResponseWriter, r *http.Request) {
	ws := a.store.warpCopy()
	var tags []string
	if root, _, err := a.cfg.Load(); err == nil {
		for _, v := range asArr(root.Get("inbounds")) {
			if t := asStr(asMap(v).Get("tag")); t != "" && t != "api" && !isSystemTag(t) {
				tags = append(tags, t)
			}
		}
	}
	out := map[string]any{"on": ws.On, "domains": strings.Join(ws.Domains, "\n"), "defaults": strings.Join(warpDefaultDomains, "\n"),
		"inbounds": ws.Inbounds, "tags": tags, "license": ws.License != ""}
	if ws.Acct != nil {
		out["addr"] = ws.Acct.Addr4
		out["since"] = ws.Acct.Made
	}
	if ws.On && ws.Acct != nil && ws.Probe == 0 && r.URL.Query().Get("trace") == "1" {
		out["traceErr"] = "press Save once to turn on the exit check"
	} else if ws.On && ws.Acct != nil && r.URL.Query().Get("trace") == "1" {
		if tr, err := warpTrace(ws.Probe, 8*time.Second); err == nil {
			out["trace"] = tr
		} else {
			out["traceErr"] = err.Error()
		}
	}
	writeJSONResp(w, 200, out)
}

func (a *App) handleWarpSet(w http.ResponseWriter, r *http.Request) {
	var b struct {
		On       bool     `json:"on"`
		Domains  string   `json:"domains"`
		Renew    bool     `json:"renew"`
		Inbounds []string `json:"inbounds"`
		License  *string  `json:"license"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	doms := splitList(b.Domains)
	if len(doms) > 2000 {
		fail(w, 400, errors.New("too many domains (2000 at most)"))
		return
	}
	cur := a.store.warpCopy()
	acct := cur.Acct
	lic := cur.License
	if b.License != nil {
		lic = strings.TrimSpace(*b.License)
	}
	fresh := false
	var err error
	if b.On && (acct == nil || b.Renew) {
		n, err := warpRegister(warpRegURL)
		if err != nil {
			fail(w, 502, err)
			return
		}
		acct, fresh = n, true
	}
	if b.On && lic != "" && (fresh || lic != cur.License) {
		if err := warpLicense(warpRegURL, acct, lic); err != nil {
			fail(w, 400, err)
			return
		}
	}
	probe := cur.Probe
	if b.On && (probe == 0 || !portFreeOrOurs(probe, cur.On)) {
		if probe, err = freeLoopPort(); err != nil {
			fail(w, 500, err)
			return
		}
	}
	next := WarpSettings{On: b.On, Domains: doms, Acct: acct, Inbounds: b.Inbounds, License: lic, Probe: probe, Endpoint: cur.Endpoint}
	apply := func(ws WarpSettings) error {
		if err := a.cfg.Mutate(func(root *OMap) error { setWarpParts(root, &ws); return nil }); err != nil {
			return err
		}
		a.store.mu.Lock()
		a.store.Warp = ws
		err := a.store.saveLocked()
		a.store.mu.Unlock()
		return err
	}
	// A new account (first use or Change IP): bring WARP up on its own first
	// and only move inbounds and sites over once it answers, so a slow or
	// failed handshake never takes those inbounds down.
	if b.On && (fresh || !cur.On) && (len(next.Inbounds) > 0 || len(warpDomains(doms)) > 0) {
		stage := next
		stage.Inbounds, stage.Domains = nil, nil
		if err := apply(stage); err != nil {
			fail(w, 500, err)
			return
		}
		found, ok := warpFind(stage, apply, 20*time.Second)
		if !ok {
			fail(w, 502, errors.New("WARP did not answer yet, so inbounds and sites were not moved to it; press Save again in a minute"))
			return
		}
		next.Endpoint = found.Endpoint
	}
	if err := apply(next); err != nil {
		fail(w, 500, err)
		return
	}
	if b.On && probe > 0 {
		// WARP on with nothing moved yet (or already checked above): make
		// sure it answers, trying the other endpoints if not
		_, _ = warpFind(next, apply, 15*time.Second)
	}
	a.handleWarpGet(w, r)
}

// freeLoopPort: a free TCP port on 127.0.0.1.
func freeLoopPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// portFreeOrOurs: p can serve as the probe port (free, or already ours
// because WARP is on and Xray holds it).
func portFreeOrOurs(p int, on bool) bool {
	if on {
		return true
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// warpTrace asks Cloudflare, through the probe inbound, which exit it sees.
func warpTrace(port int, to time.Duration) (map[string]string, error) {
	pu, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	cl := &http.Client{Timeout: to, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := cl.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	out := map[string]string{}
	for _, ln := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "="); ok {
			switch k {
			case "ip", "loc", "colo", "warp":
				out[k] = v
			}
		}
	}
	if out["ip"] == "" {
		return nil, errors.New("no answer from Cloudflare")
	}
	return out, nil
}

// warpReady: the probe answers through WARP within d.
func warpReady(port int, d time.Duration) bool {
	end := time.Now().Add(d)
	for {
		tr, err := warpTrace(port, 5*time.Second)
		if err == nil && (tr["warp"] == "on" || tr["warp"] == "plus") {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(1500 * time.Millisecond)
	}
}

// warpWatchLoop keeps WARP answering: Cloudflare sometimes refuses one
// connection ("port unreachable" for that source port) and keeps refusing it,
// so a WARP that stops answering for about a minute is moved to the next
// endpoint (the rewrite also restarts Xray, which gives a new source port).
// While WARP is down its traffic, and the country exits' UDP sent to it, just
// fails: nothing falls back to direct.
func (a *App) warpWatchLoop() {
	fails, tries := 0, 0
	var last time.Time
	for {
		time.Sleep(30 * time.Second)
		ws := a.store.warpCopy()
		if !ws.On || ws.Acct == nil || ws.Probe == 0 {
			fails, tries = 0, 0
			continue
		}
		if _, err := warpTrace(ws.Probe, 8*time.Second); err == nil {
			fails, tries = 0, 0
			continue
		}
		fails++
		// after a full round of endpoints, try again only every 10 minutes
		gap := 90 * time.Second
		if tries >= len(warpEndpoints) {
			gap = 10 * time.Minute
		}
		if fails < 2 || time.Since(last) < gap {
			continue
		}
		next := warpEndpoints[0]
		for i, ep := range warpEndpoints {
			if ep == ws.endpoint() {
				next = warpEndpoints[(i+1)%len(warpEndpoints)]
			}
		}
		ws.Endpoint = next
		last, fails = time.Now(), 0
		tries++
		if err := a.cfg.Mutate(func(root *OMap) error { setWarpParts(root, &ws); return nil }); err != nil {
			log.Printf("warp watch: %v", err)
			continue
		}
		a.store.mu.Lock()
		if a.store.Warp.On && a.store.Warp.Acct != nil {
			a.store.Warp.Endpoint = next
			_ = a.store.saveLocked()
		}
		a.store.mu.Unlock()
		log.Printf("warp watch: WARP did not answer, moved to endpoint %s", next)
	}
}
