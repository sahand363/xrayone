package main

// ipsiphon: country exits, in three models, each with a master switch and a
// switch per country (Settings → Exits):
//
//   - Psiphon (ipsiphon_psiphon.go): the panel's own Psiphon client per
//     country, unit xo-psiphon-<cc>, SOCKS5 127.0.0.1:<port>.
//   - WireGuard · hide.me (ipsiphon_wg.go): HideRoute locations (hide.me
//     WireGuard + microsocks in a netns, unit hideroute@<id>).
//   - WireGuard · Proton (ipsiphon_proton.go): Proton VPN Free, one helper
//     Xray per country (unit xo-proton-<cc>) with a userspace WireGuard
//     outbound and a SOCKS5 inbound on 127.0.0.1:<port>.
//
// All run outside the panel and keep working without it. An inbound picks
// its exit (Direct, WARP or one country), sites can be sent to a country for
// every inbound, and a client can get one extra config per country
// (ipsiphon_users.go). Exit ids: "psi-<cc>", "wg-<cc>" (hide.me) and
// "pv-<cc>" (Proton); in the API "ips:<id>".
//
// For an inbound routed to an exit:
//   - UDP port 53 goes to a dns outbound that rewrites every query to TCP
//     <resolver>:53 sent through the same exit (rewrite* + rule action
//     "direct" are needed on Xray 25+, or A/AAAA queries go to the server's
//     own resolver),
//   - any other UDP (voice/video calls, QUIC, games) follows the "Calls
//     (UDP)" setting: blocked (default; the SOCKS servers have no UDP, so
//     apps fall back to TCP fast) or sent to the panel's WARP outbound. WARP
//     is used only while its outbound is in the config (WARP card on); when
//     WARP is off the rules point back to the blackhole, never to direct.
//   - the rest goes to the exit's SOCKS outbound.
// There is no fallback outbound: when an exit is down, switched off, or its
// whole model is off, its inbounds and extra configs fail closed (blocked)
// instead of leaving through the server's own address.
//
// WARP keeps its own card. Our rules are kept right after XRay One's tunnel
// rules, before WARP's, and are rewritten on every config write (ipsHook),
// so the config always matches the exits that are on.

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
	ipsBlock     = "xo-ips-block" // blackhole for UDP that is not DNS, and for exits that are off
	ipsOldPrefix = "xo-psx-"      // pre-release builds; removed on write
	ipsExitPref  = "ips:"         // exit id in the API: ips:<id>
	ipsModelPsi  = "psi"
	ipsModelWG   = "wg" // hide.me
	ipsModelPV   = "pv" // Proton
)

var ipsModels = []string{ipsModelPsi, ipsModelWG, ipsModelPV}

var ipsIDRe = regexp.MustCompile(`^(psi|wg|pv)-[a-z]{2}$`)

type IpsSettings struct {
	Routes  map[string]string   `json:"routes,omitempty"`  // inbound tag -> exit id
	Domains map[string][]string `json:"domains,omitempty"` // exit id -> sites
	// Ports: the port of every exit in use, kept so the config keeps
	// pointing at it (and fails closed) even if the exit vanished.
	Ports map[string]int `json:"ports,omitempty"`
	// WGExpiry: plan expiry the admin entered per hide.me exit (hide.me
	// does not report it to the client), YYYY-MM-DD.
	WGExpiry map[string]string `json:"wgExpiry,omitempty"`
	// ModelOff: a model's master switch is off (psi | wg | pv).
	ModelOff map[string]bool `json:"modelOff,omitempty"`
	// Off: one exit's switch is off (exit id).
	Off map[string]bool `json:"off,omitempty"`
	// Calls: where non-DNS UDP of country-exit traffic goes: "" (block)
	// or "warp" (the panel's WARP outbound, only while WARP is on).
	Calls string `json:"calls,omitempty"`

	live map[string]int  // exits that are on now: id -> port (set by ipsPlan)
	cx   map[string]bool // clients with per-country configs (set by ipsPlan)
}

func (s *Store) ipsCopy() IpsSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Ips.clone()
}

func (p IpsSettings) clone() IpsSettings {
	n := IpsSettings{Routes: map[string]string{}, Domains: map[string][]string{}, Ports: map[string]int{}, WGExpiry: map[string]string{},
		ModelOff: map[string]bool{}, Off: map[string]bool{}, Calls: p.Calls}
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
	for k, v := range p.ModelOff {
		if v {
			n.ModelOff[k] = true
		}
	}
	for k, v := range p.Off {
		if v {
			n.Off[k] = true
		}
	}
	return n
}

// ipsExit: one exit the panel knows, of any model.
type ipsExit struct {
	ID    string `json:"id"`    // psi-ca, wg-gb, pv-pl
	Model string `json:"model"` // psi | wg | pv
	CC    string `json:"cc"`
	Port  int    `json:"port"`
	Unit  string `json:"unit"`
	State string `json:"state,omitempty"` // systemctl is-active
	On    bool   `json:"on"`              // model and country switched on
}

func ipsModelOf(id string) string { m, _, _ := strings.Cut(id, "-"); return m }
func ipsCCOf(id string) string    { _, cc, _ := strings.Cut(id, "-"); return cc }

// ipsAvail: every exit that exists (installed / has an account), no states.
func ipsAvail() []ipsExit {
	var l []ipsExit
	l = append(l, psxExits()...)
	l = append(l, wgExits()...)
	l = append(l, pvExits()...)
	return l
}

// ipsLive: the exits that are on (model and country switch): id -> port.
func ipsLive(ps IpsSettings) map[string]int {
	m := map[string]int{}
	for _, e := range ipsAvail() {
		if !ps.ModelOff[e.Model] && !ps.Off[e.ID] {
			m[e.ID] = e.Port
		}
	}
	return m
}

// ipsAllExits: every exit with its unit state and switch.
func ipsAllExits(ps IpsSettings) []ipsExit {
	l := ipsAvail()
	for i := range l {
		l[i].On = !ps.ModelOff[l[i].Model] && !ps.Off[l[i].ID]
	}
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
	for _, e := range ipsAvail() {
		if e.ID == id {
			return e.Port
		}
	}
	return 0
}

// ipsResolver: the DNS server an exit's DNS goes to (inside the exit).
func ipsResolver(id string) string {
	if ipsModelOf(id) == ipsModelPV {
		return "10.2.0.1" // Proton's resolver inside the tunnel
	}
	return "1.1.1.1"
}

// setIpsParts writes (or with p == nil removes) the exit outbounds, the
// extra client configs and their routing rules. Rules sit right after XRay
// One's tunnel rules (before WARP and the user's own rules); outbounds go at
// the end so the default (first) outbound never changes. Every ruleTag is
// unique. p.live (nil: every port in p.Ports) are the exits that are on; an
// inbound routed to any other exit is blocked.
func setIpsParts(root *OMap, p *IpsSettings) {
	have := map[string]bool{}
	for _, v := range asArr(root.Get("inbounds")) {
		if t := asStr(asMap(v).Get("tag")); t != "" {
			have[t] = true
		}
	}
	ins := map[string][]any{} // exit id -> inbound tags
	doms := map[string][]any{}
	var dead []any // inbounds routed to an exit that is off or gone
	var used []string
	live := map[string]int{}
	var cx map[string]bool
	if p != nil {
		live = p.live
		if live == nil {
			live = p.Ports
		}
		cx = p.cx
		tags := make([]string, 0, len(p.Routes))
		for t := range p.Routes {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		for _, t := range tags {
			id := p.Routes[t]
			if !ipsIDRe.MatchString(id) || !have[t] || isSystemTag(t) || t == apiTag(root) {
				continue
			}
			if live[id] > 0 {
				ins[id] = append(ins[id], t)
			} else {
				dead = append(dead, t)
			}
		}
		for id, d := range p.Domains {
			if l := warpDomains(d); len(l) > 0 && ipsIDRe.MatchString(id) && live[id] > 0 {
				doms[id] = l
			}
		}
	}
	var liveIDs []string
	for id := range live {
		if ipsIDRe.MatchString(id) && live[id] > 0 {
			liveIDs = append(liveIDs, id)
		}
	}
	sort.Strings(liveIDs)
	if p == nil || p.live == nil {
		liveIDs = nil // extra configs only from a real plan
	}
	users := ipsSetExtras(root, cx, liveIDs)
	for _, id := range liveIDs {
		if len(ins[id]) > 0 || len(doms[id]) > 0 || len(users[id]) > 0 {
			used = append(used, id)
		}
	}
	if p != nil && p.live == nil {
		for id := range live {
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
	// non-DNS UDP: blackhole, or WARP when the setting asks for it and
	// WARP's outbound is in this config (never direct)
	udpOut := ipsBlock
	if p != nil && p.Calls == ipsCallsWarp && hasOutbound(root, warpOut) {
		udpOut = warpOut
	}
	// In WARP mode each exit's UDP goes through a balancer that follows the
	// exit's health: its only member is a loopback outbound whose TCP (the
	// observatory's probe) goes through the exit and whose UDP goes to
	// WARP. When the probe through the exit fails, the balancer has no live
	// member and uses its fallback, the blackhole; when the exit answers
	// again, UDP goes back to WARP. No config rewrite or restart per flap.
	var udpBal []string // exits whose UDP rules point to a balancer
	if udpOut == warpOut {
		for _, id := range used {
			if len(ins[id]) > 0 || len(users[id]) > 0 {
				udpBal = append(udpBal, id)
			}
		}
	}
	needBlock := len(dead) > 0 || len(udpBal) > 0
	for _, id := range used {
		out := ipsPrefix + id
		dns := ipsResolver(id)
		// flat address/port: Xray 26 refuses the old settings.servers form
		obs = append(obs, om("tag", out, "protocol", "socks", "settings", om("address", "127.0.0.1", "port", live[id])))
		obs = append(obs, om("tag", ipsDNS+id, "protocol", "dns", "settings", om(
			"network", "tcp", "address", dns, "port", 53,
			"rewriteNetwork", "tcp", "rewriteAddress", dns, "rewritePort", 53,
			"rules", []any{om("action", "direct")}),
			"streamSettings", om("sockopt", om("dialerProxy", out))))
		if (len(ins[id]) > 0 || len(users[id]) > 0) && udpOut == ipsBlock {
			needBlock = true
		}
	}
	for _, id := range udpBal {
		obs = append(obs, om("tag", ipsLB+id, "protocol", "loopback", "settings", om("inboundTag", ipsLB+id)))
	}
	if needBlock {
		obs = append(obs, om("tag", ipsBlock, "protocol", "blackhole", "settings", om()))
	}
	ipsSetObservatory(root, udpBal)
	if obs == nil {
		obs = []any{}
	}
	root.Set("outbounds", obs)

	rt := asMap(root.Get("routing"))
	if rt == nil {
		if len(used) == 0 && len(dead) == 0 {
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
	var bals []any
	for _, v := range asArr(rt.Get("balancers")) {
		if !mine(asStr(asMap(v).Get("tag"))) {
			bals = append(bals, v)
		}
	}
	for _, id := range udpBal {
		bals = append(bals, om("tag", ipsUBal+id, "selector", []any{ipsLB + id},
			"strategy", om("type", "random"), "fallbackTag", ipsBlock))
	}
	if len(bals) > 0 {
		rt.Set("balancers", bals)
	} else {
		rt.Delete("balancers")
	}
	// UDP rule of an exit: its balancer in WARP mode, else the blackhole
	udpRule := func(tag, key string, val []any, id string) *OMap {
		r := om("type", "field", "ruleTag", tag, key, val, "network", "udp")
		if udpOut == warpOut {
			r.Set("balancerTag", ipsUBal+id)
		} else {
			r.Set("outboundTag", ipsBlock)
		}
		return r
	}
	var ours []any
	// loopback re-entry first: it keeps the client's user, so it must be
	// matched before the per-user rules (or UDP would loop)
	for _, id := range udpBal {
		ours = append(ours,
			om("type", "field", "ruleTag", ipsLB+id+"-u", "inboundTag", []any{ipsLB + id}, "network", "udp", "outboundTag", warpOut),
			om("type", "field", "ruleTag", ipsLB+id+"-t", "inboundTag", []any{ipsLB + id}, "outboundTag", ipsPrefix+id))
	}
	// extra client configs first: they sit on inbounds that may use
	// another exit
	for _, id := range used {
		if u := users[id]; len(u) > 0 {
			ours = append(ours,
				om("type", "field", "ruleTag", ipsPrefix+id+"-udns", "user", u, "network", "udp", "port", "53", "outboundTag", ipsDNS+id),
				udpRule(ipsPrefix+id+"-uudp", "user", u, id),
				om("type", "field", "ruleTag", ipsPrefix+id+"-user", "user", u, "outboundTag", ipsPrefix+id))
		}
	}
	// then whole inbounds, so a pinned inbound never takes another exit
	for _, id := range used {
		if in := ins[id]; len(in) > 0 {
			ours = append(ours,
				om("type", "field", "ruleTag", ipsPrefix+id+"-dns", "inboundTag", in, "network", "udp", "port", "53", "outboundTag", ipsDNS+id),
				udpRule(ipsPrefix+id+"-udp", "inboundTag", in, id),
				om("type", "field", "ruleTag", ipsPrefix+id+"-in", "inboundTag", in, "outboundTag", ipsPrefix+id))
		}
	}
	if len(dead) > 0 {
		ours = append(ours, om("type", "field", "ruleTag", ipsPrefix+"off-in", "inboundTag", dead, "outboundTag", ipsBlock))
	}
	for _, id := range used {
		if d := doms[id]; len(d) > 0 {
			ours = append(ours, om("type", "field", "ruleTag", ipsPrefix+id+"-dom", "domain", d, "outboundTag", ipsPrefix+id))
		}
	}
	rt.Set("rules", ipsInsert(rest, ours))
}

const (
	ipsCallsWarp = "warp"
	ipsLB        = "xo-ips-lb-" // loopback outbound (and its inbound tag) of an exit's UDP
	ipsUBal      = "xo-ips-ub-" // balancer for an exit's UDP: WARP while the exit is up, else block
	ipsProbeURL  = "https://www.google.com/generate_204"
	ipsProbeIntv = "15s"
)

// ipsSetObservatory keeps the observatory probing the exits whose UDP uses
// a balancer (prefix selectors of anyone else are kept). With no subjects
// left the observatory is removed when it was only ours.
func ipsSetObservatory(root *OMap, ids []string) {
	o := asMap(root.Get("observatory"))
	var keep []any
	if o != nil {
		for _, v := range asArr(o.Get("subjectSelector")) {
			if !strings.HasPrefix(asStr(v), ipsPrefix) {
				keep = append(keep, v)
			}
		}
	}
	subj := append([]any{}, keep...)
	for _, id := range ids {
		subj = append(subj, ipsLB+id)
	}
	if len(subj) == 0 {
		root.Delete("observatory")
		return
	}
	if o == nil || len(keep) == 0 {
		o = om("subjectSelector", subj, "probeUrl", ipsProbeURL, "probeInterval", ipsProbeIntv, "enableConcurrency", true)
	} else {
		o.Set("subjectSelector", subj)
	}
	root.Set("observatory", o)
}

// hasOutbound: root has an outbound with this tag.
func hasOutbound(root *OMap, tag string) bool {
	for _, v := range asArr(root.Get("outbounds")) {
		if asStr(asMap(v).Get("tag")) == tag {
			return true
		}
	}
	return false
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

// ipsFirst moves our rules back right after the tunnel rules when another
// part (WARP saving its own rules) inserted its rules ahead of them.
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

// ipsHook runs inside every ConfigStore.Mutate, after the change: the App
// sets it to rewrite our parts from the current state (tests keep ipsFirst).
var ipsHook = ipsFirst

// ipsOverride: the settings an applyIps is writing (the store is updated
// only after Xray accepted the config). Read and cleared by the hook; only
// touched under ConfigStore.mu.
var ipsOverride *IpsSettings

// ipsPlan fills in what setIpsParts needs from the live system.
func (a *App) ipsPlan(ps IpsSettings) IpsSettings {
	ps.live = ipsLive(ps)
	ps.cx = map[string]bool{}
	for _, m := range a.store.All() {
		if m.CountryExits && !m.Disabled {
			ps.cx[m.Email] = true
		}
	}
	return ps
}

// ipsWrite is the App's ipsHook.
func (a *App) ipsWrite(root *OMap) {
	var ps IpsSettings
	if ipsOverride != nil {
		ps = ipsOverride.clone()
		ipsOverride = nil
	} else {
		ps = a.store.ipsCopy()
	}
	ps = a.ipsPlan(ps)
	setIpsParts(root, &ps)
}

// ipsExitOf: the exit an inbound uses ("direct", "warp" or "ips:<id>").
func ipsExitOf(tag string, ps IpsSettings, ws WarpSettings) string {
	if id := ps.Routes[tag]; id != "" {
		return ipsExitPref + id
	}
	if onWarpList(tag, ws) {
		return "warp"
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

// exitOptions: what the per-inbound exit menu offers: Direct, WARP (when
// WARP is on) and every exit that is on.
func (a *App) exitOptions() []map[string]any {
	opts := []map[string]any{{"id": "direct"}}
	if ws := a.store.warpCopy(); ws.On && ws.Acct != nil {
		opts = append(opts, map[string]any{"id": "warp"})
	}
	ps := a.store.ipsCopy()
	for _, e := range ipsAllExits(ps) {
		o := map[string]any{"id": ipsExitPref + e.ID, "model": e.Model, "cc": e.CC, "port": e.Port, "state": e.State, "on": e.On}
		opts = append(opts, o)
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
	Ms      int64  `json:"ms,omitempty"` // time to first answer
	// DNS leak check: the resolver a unique name was resolved by
	DNSIP  string `json:"dnsIP,omitempty"`
	DNSGeo string `json:"dnsGeo,omitempty"`
	Leak   *bool  `json:"leak,omitempty"`
	DNSErr string `json:"dnsErr,omitempty"`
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
	t0 := time.Now()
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
			tr.Ms = time.Since(t0).Milliseconds()
			return tr, nil
		}
	}
	t0 = time.Now()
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
	tr.Ms = time.Since(t0).Milliseconds()
	return tr, nil
}

// ipsResolverSeen: edns.ip-api.com redirects to a random 32-letter name and
// answers with the resolver that looked that name up. Through an exit
// (socks5h) the exit side resolves it; port 0 asks from this server.
func ipsResolverSeen(port int, to time.Duration) (ip, geo string, err error) {
	tp := &http.Transport{DisableKeepAlives: true}
	if port > 0 {
		pu, _ := url.Parse(fmt.Sprintf("socks5h://127.0.0.1:%d", port))
		tp.Proxy = http.ProxyURL(pu)
	}
	cl := &http.Client{Timeout: to, Transport: tp}
	resp, err := cl.Get("http://edns.ip-api.com/json")
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var j struct {
		DNS struct {
			IP  string `json:"ip"`
			Geo string `json:"geo"`
		} `json:"dns"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&j); err != nil || j.DNS.IP == "" {
		return "", "", errors.New("no resolver answer")
	}
	return j.DNS.IP, j.DNS.Geo, nil
}

var ipsOwnDNS struct {
	sync.Mutex
	ips map[string]bool
	at  time.Time
}

// ipsOwnResolvers: the resolvers this server itself uses (a few lookups,
// cached 30 minutes), plus its own public address.
func ipsOwnResolvers() map[string]bool {
	ipsOwnDNS.Lock()
	defer ipsOwnDNS.Unlock()
	if ipsOwnDNS.ips != nil && time.Since(ipsOwnDNS.at) < 30*time.Minute {
		return ipsOwnDNS.ips
	}
	m := map[string]bool{}
	for i := 0; i < 3; i++ {
		if ip, _, err := ipsResolverSeen(0, 8*time.Second); err == nil {
			m[ip] = true
		}
	}
	cl := &http.Client{Timeout: 8 * time.Second}
	if resp, err := cl.Get("https://api.ipify.org"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 100))
		resp.Body.Close()
		if s := strings.TrimSpace(string(b)); s != "" {
			m[s] = true
		}
	}
	ipsOwnDNS.ips, ipsOwnDNS.at = m, time.Now()
	return m
}

// ipsTest: exit IP/city plus the DNS leak check for one exit.
func ipsTest(port int) (ipsTrace, error) {
	tr, err := ipsProbe(port, 20*time.Second)
	if err != nil {
		return tr, err
	}
	own := ipsOwnResolvers()
	ip, geo, derr := ipsResolverSeen(port, 20*time.Second)
	if derr != nil {
		tr.DNSErr = derr.Error()
		return tr, nil
	}
	leak := own[ip]
	tr.DNSIP, tr.DNSGeo, tr.Leak = ip, geo, &leak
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
	l := ipsAllExits(ps)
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
		x := map[string]any{"id": e.ID, "model": e.Model, "cc": e.CC, "port": e.Port, "unit": e.Unit, "state": e.State, "on": e.On,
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
		if tr, ok := cache[e.ID]; ok {
			if tr.At == -1 {
				x["traceErr"] = tr.City
			} else {
				x["trace"] = tr
			}
		}
		exits = append(exits, x)
	}
	// exits that are routed but not usable now (fail closed)
	live := ipsLive(ps)
	var blocked []string
	for t, id := range ps.Routes {
		if live[id] == 0 {
			blocked = append(blocked, t+" → "+id)
		}
	}
	sort.Strings(blocked)
	models := map[string]bool{}
	for _, m := range ipsModels {
		models[m] = !ps.ModelOff[m]
	}
	tr := map[string]any{}
	for k, v := range cache {
		if v.At != -1 {
			tr[k] = v
		} else {
			tr[k] = map[string]any{"err": v.City}
		}
	}
	calls := "block"
	if ps.Calls == ipsCallsWarp {
		calls = ipsCallsWarp
	}
	warpOn := ws.On && ws.Acct != nil
	writeJSONResp(w, 200, map[string]any{"exits": exits, "blocked": blocked, "job": ipsJobView(), "models": models, "traces": tr,
		"calls": calls, "warpOn": warpOn, "callsWarpLive": calls == ipsCallsWarp && warpOn,
		"psiphon": psxInfo(ps), "wireguard": wgInfo(ps), "proton": pvInfo(ps)})
}

// handleIpsCalls: the "Calls (UDP)" setting: block (default) or warp.
// WARP can be picked only while the WARP card is on (and answering).
func (a *App) handleIpsCalls(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	ps := a.store.ipsCopy()
	switch b.Mode {
	case "block", "":
		ps.Calls = ""
	case ipsCallsWarp:
		ws := a.store.warpCopy()
		if !ws.On || ws.Acct == nil {
			fail(w, 400, errors.New("turn WARP on first (WARP card)"))
			return
		}
		if ws.Probe > 0 && !warpReady(ws.Probe, 10*time.Second) {
			fail(w, 502, errors.New("WARP is not answering now; UDP stays blocked"))
			return
		}
		ps.Calls = ipsCallsWarp
	default:
		fail(w, 400, errors.New("mode must be block or warp"))
		return
	}
	if err := a.applyIps(ps); err != nil {
		fail(w, 500, err)
		return
	}
	a.handleIpsGet(w, r)
}

// handleIpsModel: a model's master switch. Off stops the model's own
// services (never shared ones) and takes its outbounds away; inbounds and
// extra configs on it are blocked until it is on again.
func (a *App) handleIpsModel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Model string `json:"model"`
		On    bool   `json:"on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	known := false
	for _, m := range ipsModels {
		known = known || m == b.Model
	}
	if !known {
		fail(w, 400, errors.New("unknown model"))
		return
	}
	ps := a.store.ipsCopy()
	if b.On {
		delete(ps.ModelOff, b.Model)
	} else {
		ps.ModelOff[b.Model] = true
	}
	// config first when turning off (traffic is blocked before the services
	// stop), services first when turning on
	if !b.On {
		if err := a.applyIps(ps); err != nil {
			fail(w, 500, err)
			return
		}
	}
	for _, e := range ipsAvail() {
		if e.Model == b.Model {
			ipsUnit(e, b.On && !ps.Off[e.ID])
		}
	}
	if b.On {
		if err := a.applyIps(ps); err != nil {
			fail(w, 500, err)
			return
		}
	}
	a.handleIpsGet(w, r)
}

// ipsUnit starts or stops an exit's own service. hide.me locations whose
// account the panel did not make (shared with another panel) are never
// started or stopped from here: the switch only decides whether the panel
// routes to them.
func ipsUnit(e ipsExit, on bool) {
	if e.Model == ipsModelWG && !wgOwned(e.CC) {
		return
	}
	if on {
		_, _ = run(60*time.Second, "systemctl", "enable", "--now", e.Unit)
	} else {
		_, _ = run(60*time.Second, "systemctl", "disable", "--now", e.Unit)
	}
}

// handleIpsSwitch: one country's switch. A Psiphon country that is not
// installed yet is installed by switching it on.
func (a *App) handleIpsSwitch(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID string `json:"id"`
		On bool   `json:"on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil || !ipsIDRe.MatchString(b.ID) {
		fail(w, 400, errors.New("bad request"))
		return
	}
	model, cc := ipsModelOf(b.ID), ipsCCOf(b.ID)
	ps := a.store.ipsCopy()
	if b.On && model == ipsModelPsi && !psxInstalled(cc) {
		if ipsBusy() {
			fail(w, 409, errors.New("an install is running"))
			return
		}
		if err := psxInstall(cc); err != nil {
			fail(w, 500, err)
			return
		}
	}
	var ex *ipsExit
	for _, e := range ipsAvail() {
		if e.ID == b.ID {
			e := e
			ex = &e
		}
	}
	if ex == nil {
		fail(w, 404, fmt.Errorf("%s is not set up yet", b.ID))
		return
	}
	if b.On {
		delete(ps.Off, b.ID)
		if !ps.ModelOff[model] {
			ipsUnit(*ex, true)
		}
		if err := a.applyIps(ps); err != nil {
			fail(w, 500, err)
			return
		}
	} else {
		ps.Off[b.ID] = true
		if err := a.applyIps(ps); err != nil {
			fail(w, 500, err)
			return
		}
		ipsUnit(*ex, false)
	}
	ipsCache.Lock()
	delete(ipsCache.m, b.ID)
	ipsCache.Unlock()
	a.handleIpsGet(w, r)
}

// handleIpsTest: exit IP, city and DNS leak check through one exit (or all
// exits that are on when id is empty).
func (a *App) handleIpsTest(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b)
	ps := a.store.ipsCopy()
	var todo []ipsExit
	for _, e := range ipsAvail() {
		if (b.ID == "" && !ps.ModelOff[e.Model] && !ps.Off[e.ID]) || e.ID == b.ID {
			todo = append(todo, e)
		}
	}
	if b.ID != "" && len(todo) == 0 {
		fail(w, 404, errors.New("unknown exit"))
		return
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, e := range todo {
		wg.Add(1)
		go func(e ipsExit) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			tr, err := ipsTest(e.Port)
			ipsCache.Lock()
			if err != nil {
				ipsCache.m[e.ID] = ipsTrace{At: -1, City: err.Error()}
			} else {
				ipsCache.m[e.ID] = tr
			}
			ipsCache.Unlock()
		}(e)
	}
	wg.Wait()
	a.handleIpsGet(w, r)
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
		fail(w, 400, errors.New("this exit is not set up"))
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
	if err := a.cfg.Mutate(func(root *OMap) error {
		p := ps.clone()
		ipsOverride = &p
		return nil
	}); err != nil {
		return err
	}
	a.store.mu.Lock()
	a.store.Ips = ps.clone()
	err := a.store.saveLocked()
	a.store.mu.Unlock()
	return err
}

// ipsRewrite: write the config from the current state (after a client's
// per-country switch changed, or an exit came or went).
func (a *App) ipsRewrite() error {
	return a.cfg.Mutate(func(root *OMap) error { return nil })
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

// ipsInUse: the inbounds that still use an exit.
func ipsInUse(ps IpsSettings, id string) error {
	for t, x := range ps.Routes {
		if x == id {
			return fmt.Errorf("inbound %s still uses this exit: move it to another exit first", t)
		}
	}
	return nil
}

// handleExitSet: the per-inbound exit menu (Direct / WARP / a country).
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
	ws := a.store.warpCopy()
	delete(ps.Routes, b.Tag)
	wantWarp := false
	switch {
	case b.Exit == "" || b.Exit == "direct":
	case b.Exit == "warp":
		if !ws.On || ws.Acct == nil {
			fail(w, 400, errors.New("turn WARP on first (WARP card)"))
			return
		}
		wantWarp = true
	case strings.HasPrefix(b.Exit, ipsExitPref) && ipsIDRe.MatchString(strings.TrimPrefix(b.Exit, ipsExitPref)):
		id := strings.TrimPrefix(b.Exit, ipsExitPref)
		port := ipsLive(ps)[id]
		if port == 0 {
			fail(w, 400, fmt.Errorf("%s is not on", id))
			return
		}
		ps.Routes[b.Tag] = id
		ps.Ports[id] = port
	default:
		fail(w, 400, errors.New("unknown exit"))
		return
	}
	// WARP's own list follows the menu
	var wl []string
	for _, t := range ws.Inbounds {
		if t != b.Tag {
			wl = append(wl, t)
		}
	}
	if wantWarp {
		wl = append(wl, b.Tag)
	}
	if len(wl) != len(ws.Inbounds) || wantWarp != onWarpList(b.Tag, ws) {
		ws.Inbounds = wl
		if err := a.cfg.Mutate(func(root *OMap) error { setWarpParts(root, &ws); p := ps.clone(); ipsOverride = &p; return nil }); err != nil {
			fail(w, 500, err)
			return
		}
		a.store.mu.Lock()
		a.store.Warp = ws
		_ = a.store.saveLocked()
		a.store.mu.Unlock()
	}
	if err := a.applyIps(ps); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSONResp(w, 200, map[string]any{"exit": ipsExitOf(b.Tag, ps, ws)})
}

// ipsUninstallCLI: offered by `xray-one uninstall`.
func ipsUninstallCLI() {
	psxUninstallCLI()
	pvUninstallCLI()
	wgUninstallCLI()
}
