package main

// ipsiphon: country exits per inbound, in two models.
//
//   - Psiphon (ipsiphon_psiphon.go): a local Psiphon client per country,
//     systemd unit psiphon-exit-<cc>, SOCKS5 127.0.0.1:<port>, installed by
//     the embedded ipsiphon-psiphon.sh into /opt/psiphon-exits.
//   - WireGuard / hide.me (ipsiphon_wg.go): HideRoute locations (a hide.me
//     WireGuard tunnel + microsocks in a network namespace per location,
//     unit hideroute@<id>, SOCKS5 127.0.0.1:<port>), HideRoute downloaded
//     from upstream at a pinned commit and patched by us (kill switch + DNS).
//
// Both run outside the panel and keep working without it. An inbound picks
// its exit (Direct or one country) and sites can be sent to a country for
// every inbound. Exit ids: "psi-<cc>" and "wg-<cc>"; in the API "ips:<id>".
//
// For an inbound routed to an exit:
//   - UDP port 53 goes to a dns outbound that rewrites every query to TCP
//     1.1.1.1:53 sent through the same exit (rewrite* + rule action
//     "direct" are needed on Xray 25+, or A/AAAA queries go to the server's
//     own resolver),
//   - any other UDP is blocked (neither SOCKS server has UDP, so apps fall
//     back to TCP fast),
//   - the rest goes to the exit's SOCKS outbound.
// There is no fallback outbound: when an exit is down its inbounds fail
// closed instead of leaving through the server's own address.
//
// WARP is separate (warp.go, its own card and inbound list). Our rules are
// kept right after XRay One's tunnel rules, before WARP's (ipsFirst runs on
// every config write), so an inbound on WARP's list that also has an
// ipsiphon exit leaves through the ipsiphon exit.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	ipsPrefix    = "xo-ips-"      // outbounds xo-ips-<id>, rules xo-ips-<id>-*
	ipsDNS       = "xo-ips-dns-"  // dns outbound of an exit
	ipsBlock     = "xo-ips-block" // blackhole for UDP that is not DNS
	ipsOldPrefix = "xo-psx-"      // pre-release builds; removed on write
	ipsExitPref  = "ips:"         // exit id in the API: ips:<id>
	ipsModelPsi  = "psi"
	ipsModelWG   = "wg"
)

var ipsIDRe = regexp.MustCompile(`^(psi|wg)-[a-z]{2}$`)

type IpsSettings struct {
	Routes  map[string]string   `json:"routes,omitempty"`  // inbound tag -> exit id
	Domains map[string][]string `json:"domains,omitempty"` // exit id -> sites
	// Ports: the port of every exit in use, kept so the config keeps
	// pointing at it (and fails closed) even if the exit vanished.
	Ports map[string]int `json:"ports,omitempty"`
	// WGExpiry: plan expiry the admin entered per WireGuard exit (hide.me
	// does not report it to the client), YYYY-MM-DD.
	WGExpiry map[string]string `json:"wgExpiry,omitempty"`
}

func (s *Store) ipsCopy() IpsSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Ips.clone()
}

func (p IpsSettings) clone() IpsSettings {
	n := IpsSettings{Routes: map[string]string{}, Domains: map[string][]string{}, Ports: map[string]int{}, WGExpiry: map[string]string{}}
	for k, v := range p.Routes {
		n.Routes[k] = v
	}
	for k, v := range p.Domains {
		n.Domains[k] = append([]string{}, v...)
	}
	for k, v := range p.Ports {
		n.Ports[k] = v
	}
	for k, v := range p.WGExpiry {
		n.WGExpiry[k] = v
	}
	return n
}

// ipsExit: one usable exit, of either model.
type ipsExit struct {
	ID    string `json:"id"`    // psi-ca, wg-gb
	Model string `json:"model"` // psi | wg
	CC    string `json:"cc"`
	Port  int    `json:"port"`
	Unit  string `json:"unit"`
	State string `json:"state,omitempty"` // systemctl is-active
}

func ipsModelOf(id string) string { m, _, _ := strings.Cut(id, "-"); return m }
func ipsCCOf(id string) string    { _, cc, _ := strings.Cut(id, "-"); return cc }

// ipsAllExits: every exit the panel can route to right now (installed;
// for WireGuard also patched and with an account), with unit states.
func ipsAllExits() []ipsExit {
	var l []ipsExit
	for _, e := range psxExits() {
		l = append(l, ipsExit{ID: ipsModelPsi + "-" + e.CC, Model: ipsModelPsi, CC: e.CC, Port: e.Port, Unit: psxUnit + e.CC})
	}
	l = append(l, wgExits()...)
	ipsFillStates(l)
	return l
}

func ipsFillStates(l []ipsExit) {
	if len(l) == 0 {
		return
	}
	args := []string{"is-active"}
	for _, e := range l {
		args = append(args, e.Unit)
	}
	res, _ := run(5*time.Second, "systemctl", args...)
	lines := strings.Split(res, "\n")
	for i := range l {
		if i < len(lines) {
			l[i].State = strings.TrimSpace(lines[i])
		}
	}
}

func ipsPortOf(id string) int {
	for _, e := range ipsAllExits() {
		if e.ID == id {
			return e.Port
		}
	}
	return 0
}

// setIpsParts writes (or with p == nil removes) the exit outbounds and their
// routing rules. Rules sit right after XRay One's tunnel rules (before WARP
// and the user's own rules); outbounds go at the end so the default (first)
// outbound never changes. Every ruleTag is unique.
func setIpsParts(root *OMap, p *IpsSettings) {
	have := map[string]bool{}
	for _, v := range asArr(root.Get("inbounds")) {
		if t := asStr(asMap(v).Get("tag")); t != "" {
			have[t] = true
		}
	}
	ins := map[string][]any{} // exit id -> inbound tags
	doms := map[string][]any{}
	var used []string
	if p != nil {
		tags := make([]string, 0, len(p.Routes))
		for t := range p.Routes {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		for _, t := range tags {
			id := p.Routes[t]
			if ipsIDRe.MatchString(id) && have[t] && !isSystemTag(t) && t != apiTag(root) && p.Ports[id] > 0 {
				ins[id] = append(ins[id], t)
			}
		}
		for id, d := range p.Domains {
			if l := warpDomains(d); len(l) > 0 && ipsIDRe.MatchString(id) && p.Ports[id] > 0 {
				doms[id] = l
			}
		}
		for id := range p.Ports {
			if len(ins[id]) > 0 || len(doms[id]) > 0 {
				used = append(used, id)
			}
		}
	}
	sort.Strings(used)
	mine := func(tag string) bool {
		return strings.HasPrefix(tag, ipsPrefix) || strings.HasPrefix(tag, ipsOldPrefix)
	}

	var obs []any
	for _, v := range asArr(root.Get("outbounds")) {
		if !mine(asStr(asMap(v).Get("tag"))) {
			obs = append(obs, v)
		}
	}
	anyIn := false
	for _, id := range used {
		out := ipsPrefix + id
		// flat address/port: Xray 26 refuses the old settings.servers form
		obs = append(obs, om("tag", out, "protocol", "socks", "settings", om("address", "127.0.0.1", "port", p.Ports[id])))
		obs = append(obs, om("tag", ipsDNS+id, "protocol", "dns", "settings", om(
			"network", "tcp", "address", "1.1.1.1", "port", 53,
			"rewriteNetwork", "tcp", "rewriteAddress", "1.1.1.1", "rewritePort", 53,
			"rules", []any{om("action", "direct")}),
			"streamSettings", om("sockopt", om("dialerProxy", out))))
		if len(ins[id]) > 0 {
			anyIn = true
		}
	}
	if anyIn {
		obs = append(obs, om("tag", ipsBlock, "protocol", "blackhole", "settings", om()))
	}
	if obs == nil {
		obs = []any{}
	}
	root.Set("outbounds", obs)

	rt := asMap(root.Get("routing"))
	if rt == nil {
		if len(used) == 0 {
			return
		}
		rt = NewOMap()
		root.Set("routing", rt)
	}
	var rest []any
	for _, v := range asArr(rt.Get("rules")) {
		if !mine(asStr(asMap(v).Get("ruleTag"))) {
			rest = append(rest, v)
		}
	}
	var ours []any
	// whole inbounds first, so a pinned inbound never takes another exit
	for _, id := range used {
		if in := ins[id]; len(in) > 0 {
			ours = append(ours,
				om("type", "field", "ruleTag", ipsPrefix+id+"-dns", "inboundTag", in, "network", "udp", "port", "53", "outboundTag", ipsDNS+id),
				om("type", "field", "ruleTag", ipsPrefix+id+"-udp", "inboundTag", in, "network", "udp", "outboundTag", ipsBlock),
				om("type", "field", "ruleTag", ipsPrefix+id+"-in", "inboundTag", in, "outboundTag", ipsPrefix+id))
		}
	}
	for _, id := range used {
		if d := doms[id]; len(d) > 0 {
			ours = append(ours, om("type", "field", "ruleTag", ipsPrefix+id+"-dom", "domain", d, "outboundTag", ipsPrefix+id))
		}
	}
	rt.Set("rules", ipsInsert(rest, ours))
}

// ipsInsert puts our rules right after the last xo-tunnel rule.
func ipsInsert(rest, ours []any) []any {
	cut := 0
	for i, v := range rest {
		if strings.HasPrefix(asStr(asMap(v).Get("ruleTag")), "xo-tunnel") {
			cut = i + 1
		}
	}
	rules := append([]any{}, rest[:cut]...)
	rules = append(rules, ours...)
	rules = append(rules, rest[cut:]...)
	if rules == nil {
		rules = []any{}
	}
	return rules
}

// ipsFirst runs on every config write: it moves our rules back right after
// the tunnel rules when another part (WARP saving its own rules) inserted
// its rules ahead of them. Nothing else changes.
func ipsFirst(root *OMap) {
	rt := asMap(root.Get("routing"))
	if rt == nil {
		return
	}
	var rest, ours []any
	for _, v := range asArr(rt.Get("rules")) {
		if strings.HasPrefix(asStr(asMap(v).Get("ruleTag")), ipsPrefix) {
			ours = append(ours, v)
		} else {
			rest = append(rest, v)
		}
	}
	if len(ours) == 0 {
		return
	}
	rt.Set("rules", ipsInsert(rest, ours))
}

// ipsExitOf: the exit an inbound uses ("direct" or "ips:<id>").
func ipsExitOf(tag string, ps IpsSettings) string {
	if id := ps.Routes[tag]; id != "" {
		return ipsExitPref + id
	}
	return "direct"
}

// onWarpList: the inbound is on WARP's own inbound list (WARP card).
func onWarpList(tag string, ws WarpSettings) bool {
	if !ws.On || ws.Acct == nil {
		return false
	}
	for _, t := range ws.Inbounds {
		if t == tag {
			return true
		}
	}
	return false
}

// exitOptions: what the per-inbound exit menu offers: Direct and ipsiphon
// exits only (WARP keeps its own inbound list on its own card).
func (a *App) exitOptions() []map[string]any {
	opts := []map[string]any{{"id": "direct"}}
	for _, e := range ipsAllExits() {
		opts = append(opts, map[string]any{"id": ipsExitPref + e.ID, "model": e.Model, "cc": e.CC, "port": e.Port, "state": e.State})
	}
	return opts
}

// ---------- exit probe ----------

type ipsTrace struct {
	IP      string `json:"ip"`
	CC      string `json:"cc"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`
	At      int64  `json:"at"`
}

var ipsCache = struct {
	sync.Mutex
	m map[string]ipsTrace
}{m: map[string]ipsTrace{}}

// ipsProbe asks, through the exit's SOCKS port, which address the world
// sees. ipwho.is gives the city; Cloudflare's trace is the fallback (ipinfo
// refuses many Psiphon addresses).
func ipsProbe(port int, to time.Duration) (ipsTrace, error) {
	pu, _ := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", port))
	cl := &http.Client{Timeout: to, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	tr := ipsTrace{At: time.Now().Unix()}
	if resp, err := cl.Get("https://ipwho.is/"); err == nil {
		var j struct {
			IP      string `json:"ip"`
			CC      string `json:"country_code"`
			Country string `json:"country"`
			City    string `json:"city"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&j)
		resp.Body.Close()
		if err == nil && j.IP != "" {
			tr.IP, tr.CC, tr.Country, tr.City = j.IP, strings.ToUpper(j.CC), j.Country, j.City
			return tr, nil
		}
	}
	resp, err := cl.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		return tr, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	for _, ln := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), "="); ok {
			switch k {
			case "ip":
				tr.IP = v
			case "loc":
				tr.CC = v
			}
		}
	}
	if tr.IP == "" {
		return tr, errors.New("no answer")
	}
	return tr, nil
}

// ---------- background jobs (Psiphon install, HideRoute install) ----------

type ipsJobT struct {
	sync.Mutex
	Running bool
	Action  string
	Log     string
	OK      bool
	Done    int64
}

var ipsJob ipsJobT

func ipsJobView() map[string]any {
	ipsJob.Lock()
	defer ipsJob.Unlock()
	return map[string]any{"running": ipsJob.Running, "action": ipsJob.Action, "log": ipsJob.Log, "ok": ipsJob.OK, "done": ipsJob.Done}
}

// ipsStartJob runs fn in the background unless another job runs.
func ipsStartJob(action string, fn func() (string, error)) error {
	ipsJob.Lock()
	if ipsJob.Running {
		ipsJob.Unlock()
		return errors.New("another install is running")
	}
	ipsJob.Running, ipsJob.Action, ipsJob.Log, ipsJob.OK = true, action, "", false
	ipsJob.Unlock()
	go func() {
		out, err := fn()
		ipsJob.Lock()
		ipsJob.Running, ipsJob.Log, ipsJob.OK, ipsJob.Done = false, tailLines(out, 40), err == nil, time.Now().Unix()
		if err != nil {
			ipsJob.Log += "\n" + err.Error()
		}
		ipsJob.Unlock()
	}()
	return nil
}

func ipsBusy() bool {
	ipsJob.Lock()
	defer ipsJob.Unlock()
	return ipsJob.Running
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// ---------- HTTP ----------

func (a *App) handleIpsGet(w http.ResponseWriter, r *http.Request) {
	ps := a.store.ipsCopy()
	ws := a.store.warpCopy()
	l := ipsAllExits()
	if r.URL.Query().Get("probe") == "1" {
		var mu sync.Mutex
		var wg sync.WaitGroup
		errs := map[string]string{}
		for _, e := range l {
			if e.State != "active" {
				continue
			}
			wg.Add(1)
			go func(e ipsExit) {
				defer wg.Done()
				tr, err := ipsProbe(e.Port, 15*time.Second)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs[e.ID] = err.Error()
					return
				}
				ipsCache.Lock()
				ipsCache.m[e.ID] = tr
				ipsCache.Unlock()
			}(e)
		}
		wg.Wait()
		ipsCache.Lock()
		for id, m := range errs {
			ipsCache.m[id] = ipsTrace{At: -1, City: m}
		}
		ipsCache.Unlock()
	}
	ipsCache.Lock()
	cache := map[string]ipsTrace{}
	for k, v := range ipsCache.m {
		cache[k] = v
	}
	ipsCache.Unlock()
	use := map[string][]string{}
	for t, id := range ps.Routes {
		use[id] = append(use[id], t)
	}
	exits := []map[string]any{}
	for _, e := range l {
		sort.Strings(use[e.ID])
		x := map[string]any{"id": e.ID, "model": e.Model, "cc": e.CC, "port": e.Port, "unit": e.Unit, "state": e.State,
			"inbounds": use[e.ID], "domains": strings.Join(ps.Domains[e.ID], "\n")}
		var both []string
		for _, t := range use[e.ID] {
			if onWarpList(t, ws) {
				both = append(both, t)
			}
		}
		if len(both) > 0 {
			x["alsoWarp"] = both
		}
		if tr, ok := cache[e.ID]; ok && e.State == "active" {
			if tr.At == -1 {
				x["traceErr"] = tr.City
			} else {
				x["trace"] = tr
			}
		}
		exits = append(exits, x)
	}
	// exits that are routed but no longer usable (fail closed)
	var missing []string
	for id := range ps.Ports {
		found := false
		for _, e := range l {
			found = found || e.ID == id
		}
		if !found && (len(use[id]) > 0 || len(ps.Domains[id]) > 0) {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	writeJSONResp(w, 200, map[string]any{"exits": exits, "missing": missing, "job": ipsJobView(),
		"psiphon": psxInfo(), "wireguard": wgInfo(ps)})
}

func (a *App) handleIpsDomains(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID      string `json:"id"`
		Domains string `json:"domains"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil || !ipsIDRe.MatchString(b.ID) {
		fail(w, 400, errors.New("bad request"))
		return
	}
	doms := splitList(b.Domains)
	port := ipsPortOf(b.ID)
	if port == 0 && len(doms) > 0 {
		fail(w, 400, errors.New("this exit is not installed"))
		return
	}
	if len(doms) > 2000 {
		fail(w, 400, errors.New("too many domains (2000 at most)"))
		return
	}
	ps := a.store.ipsCopy()
	if len(doms) == 0 {
		delete(ps.Domains, b.ID)
	} else {
		ps.Domains[b.ID] = doms
		ps.Ports[b.ID] = port
	}
	if err := a.applyIps(ps); err != nil {
		fail(w, 500, err)
		return
	}
	a.handleIpsGet(w, r)
}

// applyIps writes the config, then the state (Mutate keeps the old config
// when Xray refuses the new one, so the state never runs ahead of it).
func (a *App) applyIps(ps IpsSettings) error {
	ipsPrune(&ps)
	if err := a.cfg.Mutate(func(root *OMap) error { setIpsParts(root, &ps); return nil }); err != nil {
		return err
	}
	a.store.mu.Lock()
	a.store.Ips = ps
	err := a.store.saveLocked()
	a.store.mu.Unlock()
	return err
}

// ipsPrune drops ports no route or site list uses.
func ipsPrune(ps *IpsSettings) {
	for id := range ps.Ports {
		used := len(ps.Domains[id]) > 0
		for _, c := range ps.Routes {
			used = used || c == id
		}
		if !used {
			delete(ps.Ports, id)
		}
	}
}

// ipsSyncPorts: when a routed exit now listens on another port, rewrite the
// config to follow it.
func (a *App) ipsSyncPorts() {
	ps := a.store.ipsCopy()
	changed := false
	for _, e := range ipsAllExits() {
		if p, ok := ps.Ports[e.ID]; ok && p != e.Port {
			ps.Ports[e.ID] = e.Port
			changed = true
		}
	}
	if changed {
		_ = a.applyIps(ps)
	}
}

// ipsInUse: the inbounds or sites that still use an exit.
func ipsInUse(ps IpsSettings, id string) error {
	for t, x := range ps.Routes {
		if x == id {
			return fmt.Errorf("inbound %s still uses this exit: move it to another exit first", t)
		}
	}
	return nil
}

// handleExitSet: the per-inbound exit menu (Direct / an ipsiphon exit).
// WARP's own inbound list is not touched.
func (a *App) handleExitSet(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Tag  string `json:"tag"`
		Exit string `json:"exit"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil || b.Tag == "" {
		fail(w, 400, errors.New("bad request"))
		return
	}
	if isSystemTag(b.Tag) || strings.HasPrefix(b.Tag, "#") {
		fail(w, 400, errors.New("give this inbound a tag first"))
		return
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		fail(w, 409, err)
		return
	}
	if ib, _ := findInbound(root, b.Tag); ib == nil {
		fail(w, 404, errors.New("inbound not found"))
		return
	}
	if b.Tag == apiTag(root) {
		fail(w, 400, errors.New("the API inbound has no exit"))
		return
	}
	ps := a.store.ipsCopy()
	delete(ps.Routes, b.Tag)
	switch {
	case b.Exit == "" || b.Exit == "direct":
	case strings.HasPrefix(b.Exit, ipsExitPref) && ipsIDRe.MatchString(strings.TrimPrefix(b.Exit, ipsExitPref)):
		id := strings.TrimPrefix(b.Exit, ipsExitPref)
		port := ipsPortOf(id)
		if port == 0 {
			fail(w, 400, fmt.Errorf("%s is not installed", id))
			return
		}
		ps.Routes[b.Tag] = id
		ps.Ports[id] = port
	default:
		fail(w, 400, errors.New("unknown exit"))
		return
	}
	if err := a.applyIps(ps); err != nil {
		fail(w, 500, err)
		return
	}
	ws := a.store.warpCopy()
	writeJSONResp(w, 200, map[string]any{"exit": ipsExitOf(b.Tag, ps), "alsoWarp": b.Exit != "" && b.Exit != "direct" && onWarpList(b.Tag, ws)})
}

// ipsUninstallCLI: offered by `xray-one uninstall`.
func ipsUninstallCLI() {
	psxUninstallCLI()
	wgUninstallCLI()
}
