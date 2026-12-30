package main

// Tunnels: middle (relay) servers that forward users to this server.
//
//   user -> middle server :P  (dokodemo-door, raw TCP/UDP pass-through)
//        -> VLESS + WebSocket + TLS to this server's tunnel inbound (xo-tunnel)
//        -> 127.0.0.1:P here, the real inbound -> free internet
//
// The user's own protocol (REALITY, TLS, ...) runs end to end, so links only
// change their address. The agent on the middle server reaches the panel
// through the same tunnel (a local SOCKS inbound), so the panel can stay
// private. Methods are pluggable; "wss" is the first.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tunnelTag      = "xo-tunnel"
	tunnelDirect   = "xo-direct"
	tunnelBlock    = "xo-block"
	agentCtlPort   = 10885
	beatEvery      = 30 * time.Second
	onlineWindow   = 130 * time.Second
	joinTTL        = 24 * time.Hour
	tunnelInstall  = "https://raw.githubusercontent.com/sahand363/xrayone/main/tunnel.sh"
	tunnelMethodWS = "wss"
	// XHTTP: same Xray core, its own inbound and port on the main server.
	tunnelTagXH       = "xo-tunnel-xh"
	tunnelMethodXHTTP = "xhttp"
	tunnelTagRT       = "xo-tunnel-rt"
	tunnelMethodRT    = "reality"
	defaultRTarget    = "www.microsoft.com:443"
	// how long a middle server tries a new method before going back
	methodTrial = 90 * time.Second
)

func isTunnelTag(t string) bool {
	return t == tunnelTag || t == tunnelTagXH || t == tunnelTagRT || t == tunnelTagWG || t == tunnelTagWGV || t == tunnelTagKCP || t == tunnelTagDR ||
		t == oldTagWG || t == oldTagKCP || t == tunnelTagGRE || t == tunnelTagHY || isGraceTag(t)
}

func validMethod(m string) bool {
	return inList(allMethods, m)
}

// tunnelMethods: the method cards. Ready ones can be switched on per server.
var tunnelMethods = []map[string]any{
	{"id": tunnelMethodWS, "ready": true},
	{"id": tunnelMethodXHTTP, "ready": true},
	{"id": tunnelMethodRT, "ready": true},
	{"id": tunnelMethodDR, "ready": true, "ver": agentDRVer},
	{"id": tunnelMethodWG, "ready": true, "udp": true, "ver": agentWGVer},
	{"id": tunnelMethodKCP, "ready": true, "udp": true, "ver": agentKCPVer},
	{"id": tunnelMethodHY, "ready": true, "udp": true, "ver": agentHYVer},
	{"id": tunnelMethodGRE, "ready": true, "carrier": true, "ver": agentCarrierVer},
	{"id": tunnelMethodFRP, "ready": true, "carrier": true, "ver": agentCarrierVer, "protos": frpProtos},
	{"id": tunnelMethodBH, "ready": true, "carrier": true, "ver": agentCarrierVer, "protos": bhProtos},
	{"id": tunnelMethodSSH, "ready": true, "carrier": true, "ver": agentCarrierVer},
}

// minimum agent able to try a method and fall back by itself
const agentMethodVer = "0.6.1"

// agents from this version leave the reverse path to try a new method
const agentRevLeaveVer = "0.9.1"

type TunnelServer struct {
	ID       string              `json:"id"`
	Name     string              `json:"name"`
	Method   string              `json:"method"`
	Host     string              `json:"host,omitempty"` // SSH address / public address
	SSHPort  int                 `json:"sshPort,omitempty"`
	SSHUser  string              `json:"sshUser,omitempty"`
	HostKey  string              `json:"hostKey,omitempty"` // TOFU, "ssh-ed25519 AAAA..."
	KeyOK    bool                `json:"keyInstalled,omitempty"`
	UUID     string              `json:"uuid"`
	Token    string              `json:"token,omitempty"`
	Join     string              `json:"join,omitempty"`
	JoinExp  int64               `json:"joinExp,omitempty"`
	LastSeen int64               `json:"lastSeen,omitempty"`
	PublicIP string              `json:"publicIP,omitempty"`
	GREBusy  bool                `json:"greBusy,omitempty"` // another main server's GRE link runs on this middle server
	DDReach  map[string]ddResult `json:"ddReach,omitempty"` // direct download check from there, per inbound id (1.1.1+)
	// starting on SSH: the middle server's host key, made here (it rides in
	// the install command)
	SSHKeyStart string            `json:"sshKeyStart,omitempty"`
	AgentVer    string            `json:"agentVer,omitempty"`
	XrayVer     string            `json:"xrayVer,omitempty"` // Xray on the middle server (agent 0.7.0+)
	XrayOK      bool              `json:"xrayOk,omitempty"`
	XrayErr     string            `json:"xrayErr,omitempty"`
	PrevMethod  string            `json:"prevMethod,omitempty"` // set while a switch is being tried
	SentHash    string            `json:"sentHash,omitempty"`
	SentMethod  string            `json:"sentMethod,omitempty"`
	MethodErr   string            `json:"methodErr,omitempty"`
	Applied     string            `json:"applied,omitempty"`  // config hash the agent runs
	CtlPort     int               `json:"ctlPort,omitempty"`  // agent's local control port
	Busy        []int             `json:"busy,omitempty"`     // ports already taken on the middle server
	PortHint    [2]int            `json:"portHint,omitempty"` // suggested range when the middle server serves several main servers
	Fails       int               `json:"fails,omitempty"`    // heartbeats that failed before the last one got through
	LastFail    string            `json:"lastFail,omitempty"`
	FailAt      int64             `json:"failAt,omitempty"`
	PortState   map[string]string `json:"portState,omitempty"`
	// two-way reconnect (agent 0.6.4+)
	RevPort   int    `json:"revPort,omitempty"` // REALITY listener on the middle server
	RevUUID   string `json:"revUUID,omitempty"`
	RevKey    string `json:"revKey,omitempty"`
	RevPub    string `json:"revPub,omitempty"`
	RevSID    string `json:"revSID,omitempty"`
	Mode      string `json:"mode,omitempty"`   // path the agent uses: "" forward, "rev" reverse
	Bridge    bool   `json:"bridge,omitempty"` // this server is dialing the middle server
	BridgeAt  int64  `json:"bridgeAt,omitempty"`
	BridgeErr string `json:"bridgeErr,omitempty"`
	BridgeVia string `json:"bridgeVia,omitempty"` // method this server dials it with
	RevSet    bool   `json:"revSet,omitempty"`    // the user chose the reverse ports
	RevPortW  int    `json:"revPortW,omitempty"`  // WS+TLS listener (needs the middle server's domain)
	RevPortX  int    `json:"revPortX,omitempty"`  // XHTTP+TLS listener
	RevPath   string `json:"revPath,omitempty"`
	Via       string `json:"via,omitempty"`      // fallback method the agent found when its own failed
	ViaWhy    string `json:"viaWhy,omitempty"`   // why the admin's method was left (the last failure before Via)
	ViaAt     int64  `json:"viaAt,omitempty"`    // since when it runs on Via
	Search    string `json:"search,omitempty"`   // this server looking for it: "search" or "cool"
	SearchAt  int64  `json:"searchAt,omitempty"` // until when it rests
	SearchN   string `json:"searchN,omitempty"`  // "2/3"
	// domain + Let's Encrypt certificate on the middle server
	Domain   string `json:"domain,omitempty"`
	CertOK   bool   `json:"certOk,omitempty"`
	CertExp  int64  `json:"certExp,omitempty"`
	CertErr  string `json:"certErr,omitempty"`
	CertBusy bool   `json:"certBusy,omitempty"`
	// carrier methods (carriers.go): the agent's report, and its SSH host key
	CState  map[string]string `json:"cstate,omitempty"`
	SSHHost string            `json:"sshHost,omitempty"`
	// WireGuard method (udpmethods.go): its keys and address in the tunnel,
	// and a second key for tests
	WGKey  string `json:"wgKey,omitempty"`
	WGPub  string `json:"wgPub,omitempty"`
	WGAddr string `json:"wgAddr,omitempty"`
	WGTKey string `json:"wgTKey,omitempty"`
	WGTPub string `json:"wgTPub,omitempty"`
	// methods taken out of its rotation (the admin unticked them)
	Off []string `json:"off,omitempty"`
	// old dedicated tunnels, read once by migrateDedicated
	Ded []DedTunnel `json:"dedicated,omitempty"`
	// being created: hidden from the panel until xray accepted it, so a
	// failed create never shows a card (and an install command) that vanishes
	Pending bool `json:"pending,omitempty"`
	// anti-sanction entry on this middle server (sni.go), and its report
	SniOn  bool   `json:"sniOn,omitempty"`
	SniErr string `json:"sniErr,omitempty"`
	SniN   int    `json:"sniN,omitempty"`
	// subscription mirror on this middle server (submirror.go)
	SubURL string `json:"subURL,omitempty"`
	// TCP congestion control and queue on the middle server (agent 0.29.0+)
	CC    string `json:"cc,omitempty"`
	Qdisc string `json:"qdisc,omitempty"`
}

// agentHub wakes held heartbeats (long-poll) and lets a manual test wait for
// the next heartbeat of a middle server.
type agentHub struct {
	mu      sync.Mutex
	poke    map[string]chan struct{}
	waiters map[string][]chan struct{}
}

var hub = &agentHub{poke: map[string]chan struct{}{}, waiters: map[string][]chan struct{}{}}

func (h *agentHub) pokeChan(id string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.poke[id]
	if c == nil {
		c = make(chan struct{}, 1)
		h.poke[id] = c
	}
	return c
}

// Poke asks the middle server to send a heartbeat right away.
func (h *agentHub) Poke(id string) {
	select {
	case h.pokeChan(id) <- struct{}{}:
	default:
	}
}

func (h *agentHub) PokeAll(ids []string) {
	for _, id := range ids {
		h.Poke(id)
	}
}

func (h *agentHub) Wait(id string) chan struct{} {
	c := make(chan struct{}, 1)
	h.mu.Lock()
	h.waiters[id] = append(h.waiters[id], c)
	h.mu.Unlock()
	return c
}

func (h *agentHub) Beat(id string) {
	h.mu.Lock()
	ws := h.waiters[id]
	delete(h.waiters, id)
	h.mu.Unlock()
	for _, c := range ws {
		c <- struct{}{}
	}
}

// TunnelUse: one inbound goes through one middle server, listening there on
// Port (0 = same port as the inbound).
type TunnelUse struct {
	Server string `json:"server"`
	Port   int    `json:"port,omitempty"`
	Via    string `json:"via,omitempty"` // old dedicated pin; always "" now
}

func (u TunnelUse) ListenPort(inboundPort int) int {
	if u.Port > 0 {
		return u.Port
	}
	return inboundPort
}

type TunnelSettings struct {
	Port  int    `json:"port,omitempty"`
	Path  string `json:"path,omitempty"`
	XPort int    `json:"xport,omitempty"` // XHTTP inbound
	XPath string `json:"xpath,omitempty"`
	// REALITY inbound
	RPort   int    `json:"rport,omitempty"`
	RTarget string `json:"rtarget,omitempty"` // host:port of the site it looks like
	Frag    bool   `json:"frag,omitempty"`    // WS/XHTTP: split the TLS hello into small pieces
	RKey    string `json:"rkey,omitempty"`    // x25519 private key
	RPub    string `json:"rpub,omitempty"`
	RSID    string `json:"rsid,omitempty"`
	// WireGuard method (udpmethods.go)
	WGPort  int    `json:"wgport,omitempty"`
	WGVPort int    `json:"wgvport,omitempty"` // its local VLESS inbound
	WGOn    bool   `json:"wgOn,omitempty"`    // armed on this server
	KOn     bool   `json:"kOn,omitempty"`     // mKCP armed (this Xray has the mask)
	WGKey   string `json:"wgkey,omitempty"`
	WGPub   string `json:"wgpub,omitempty"`
	WGHost  string `json:"wghost,omitempty"` // address middle servers dial (public IP), WireGuard and mKCP
	// mKCP method (udpmethods.go)
	KPort int    `json:"kport,omitempty"`
	KSeed string `json:"kseed,omitempty"`
	// Hysteria 2 method (hysteria.go): its UDP port and Salamander key
	HPort int    `json:"hport,omitempty"`
	HObfs string `json:"hobfs,omitempty"`
	HOn   bool   `json:"hOn,omitempty"`
	// VLESS Encryption on the mKCP inbound (Xray refuses plain VLESS to a
	// public IP without TLS)
	KDec string `json:"kdec,omitempty"`
	KEnc string `json:"kenc,omitempty"`
	// direct method: plain TCP with the mKCP keys (udpmethods.go)
	DPort int  `json:"dport,omitempty"`
	DOn   bool `json:"dOn,omitempty"`
	Mux   bool `json:"mux,omitempty"` // WS and direct: Xray mux on the middle servers
	// carrier methods (carriers.go): their ports on the middle servers
	FRPPort  int    `json:"frpport,omitempty"`
	FRPProto string `json:"frpproto,omitempty"`
	FRPGre   bool   `json:"frpgre,omitempty"`
	FRPTok   string `json:"frptok,omitempty"`
	BHPort   int    `json:"bhport,omitempty"`
	BHProto  string `json:"bhproto,omitempty"`
	BHGre    bool   `json:"bhgre,omitempty"`
	BHTok    string `json:"bhtok,omitempty"`
	SSHPort  int    `json:"sshport,omitempty"`
	// old ports of moved methods, still listening until Until (tunnelgrace.go)
	Grace []tunnelGrace `json:"grace,omitempty"`
}

// armPort returns the port a pre-armed method listens on: the chosen one
// (free, or already ours) or a free one picked now. A chosen port that turned
// busy (another program took it, an inbound was added on it, the config was
// replaced) moves by itself to a free port when no middle server is on this
// method right now, so one busy pre-armed method never blocks other changes.
// Only a method a middle server uses at this moment stops with an error,
// naming the program that holds the port.
func (a *App) armPort(root *OMap, name, method string, servers []TunnelServer, p int, save func(int), tag string, held map[int]bool, skip ...int) (int, error) {
	ib, _ := findInbound(root, tag)
	if p != 0 {
		// a grace inbound (old port of a moved method) is ours too
		// so is a port another tunnel method held before this change (two
		// methods swapping ports in one save)
		mine := (ib != nil && asStr(ib.Get("port")) == strconv.Itoa(p)) || graceHas(root, p) || (held[p] && !containsInt(skip, p))
		inCfg := usedPorts(root)[strconv.Itoa(p)]
		if mine || (!inCfg && portFreeTCP(p)) {
			return p, nil
		}
		why := "used by another inbound"
		if !inCfg {
			_, who := portHolder(p)
			why = "held by " + who
		}
		if methodActive(servers, method) {
			return 0, fmt.Errorf("%s tunnel port %d is busy (%s) and a middle server uses this method: choose another port in the Tunnels tab", name, p, why)
		}
		np := pickTunnelPort(root, append(skip, p)...)
		if np == 0 {
			return 0, fmt.Errorf("%s tunnel port %d is busy (%s) and no free port was found", name, p, why)
		}
		log.Printf("tunnel: %s port %d is busy (%s); moved to %d", name, p, why, np)
		_ = a.store.EditTunnels(func() error { save(np); return nil })
		return np, nil
	}
	p = pickTunnelPort(root, skip...)
	if p == 0 {
		return 0, fmt.Errorf("no free port for the %s tunnel", name)
	}
	_ = a.store.EditTunnels(func() error { save(p); return nil })
	return p, nil
}

// swapPorts: the ports the WS, XHTTP and REALITY inbounds listen on now,
// before applyTunnelConfig moves any of them.
func swapPorts(root *OMap) map[int]bool {
	m := map[int]bool{}
	for _, t := range []string{tunnelTag, tunnelTagXH, tunnelTagRT} {
		if ib, _ := findInbound(root, t); ib != nil {
			if p, err := strconv.Atoi(asStr(ib.Get("port"))); err == nil && p > 0 {
				m[p] = true
			}
		}
	}
	return m
}

// methodActive: some middle server is on method m right now.
func methodActive(servers []TunnelServer, m string) bool {
	for _, s := range servers {
		if s.Method == m {
			return true
		}
	}
	return false
}

// armInbound finds or adds a tunnel inbound and sets its port.
func armInbound(root *OMap, tag string, port int) *OMap {
	ib, _ := findInbound(root, tag)
	if ib == nil {
		ib = om("tag", tag, "listen", "0.0.0.0", "port", port, "protocol", "vless")
		root.Set("inbounds", append(asArr(root.Get("inbounds")), ib))
	}
	ib.Set("port", port)
	ib.Set("protocol", "vless")
	ib.Delete("sniffing")
	return ib
}

// pickTunnelPort: a free Cloudflare-style HTTPS port, else any free port.
func pickTunnelPort(root *OMap, skip ...int) int {
	used := usedPorts(root)
	bad := func(p int) bool {
		for _, x := range skip {
			if x == p {
				return true
			}
		}
		return used[strconv.Itoa(p)]
	}
	for _, p := range cfPorts {
		if !bad(p) && portFreeTCP(p) {
			return p
		}
	}
	for i := 0; i < 20; i++ {
		if p := suggestPort(); !bad(p) {
			return p
		}
	}
	return 0
}

func usesMethod(servers []TunnelServer, m string) bool {
	for _, s := range servers {
		if s.Method == m || s.PrevMethod == m {
			return true
		}
	}
	return false
}

// ---------- store ----------

func (s *Store) TunnelsCopy() ([]TunnelServer, TunnelSettings, map[string][]TunnelUse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []TunnelServer{}
	for _, t := range s.Tunnels {
		c := *t
		c.Off = append([]string(nil), t.Off...)
		c.Ded = nil
		out = append(out, c)
	}
	m := map[string][]TunnelUse{}
	for k, v := range s.TunnelUse {
		m[k] = append([]TunnelUse{}, v...)
	}
	return out, s.TunnelCfg, m
}

func (s *Store) EditTunnels(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.TunnelUse == nil {
		s.TunnelUse = map[string][]TunnelUse{}
	}
	if err := fn(); err != nil {
		return err
	}
	return s.saveLocked()
}

func (s *Store) tunnelByID(id string) *TunnelServer {
	for _, t := range s.Tunnels {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// ---------- xray config on this server ----------

var cfPorts = []int{2083, 2087, 2096, 8443, 2053}

func (a *App) ensureTunnelSettings(root *OMap) error {
	return a.store.EditTunnels(func() error {
		c := &a.store.TunnelCfg
		if c.Path == "" {
			c.Path = "/" + randHex(6)
		}
		if c.XPath == "" {
			c.XPath = "/" + randHex(6)
		}
		if c.RTarget == "" {
			c.RTarget = defaultRTarget
		}
		if c.RKey == "" || pubFromPriv(c.RKey) == "" {
			pr, pb, err := genX25519()
			if err != nil {
				return err
			}
			c.RKey, c.RPub = pr, pb
		}
		if c.RPub == "" {
			c.RPub = pubFromPriv(c.RKey)
		}
		if c.RSID == "" {
			c.RSID = randHex(4)
		}
		if c.RPort == 0 {
			if ib, _ := findInbound(root, tunnelTagRT); ib != nil {
				c.RPort, _ = strconv.Atoi(asStr(ib.Get("port")))
			}
		}
		if c.XPort == 0 {
			if ib, _ := findInbound(root, tunnelTagXH); ib != nil {
				c.XPort, _ = strconv.Atoi(asStr(ib.Get("port")))
			}
		}
		if c.Port == 0 {
			if ib, _ := findInbound(root, tunnelTag); ib != nil {
				c.Port, _ = strconv.Atoi(asStr(ib.Get("port")))
			}
		}
		if c.Port == 0 {
			c.Port = pickTunnelPort(root)
		}
		if c.Port == 0 {
			return errors.New("no free port for the tunnel")
		}
		return nil
	})
}

// targetOf returns where traffic for a tunneled inbound goes on this server.
// closeTunneled makes a tunneled inbound reachable only through its tunnel:
// it listens on 127.0.0.1 (the tunnel hands traffic over on this server), so
// the direct link to this server's IP stops working. When the inbound has no
// tunnel any more, its old listen address comes back.
func (a *App) closeTunneled(root *OMap, tmap map[string][]TunnelUse) {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil || isSystemTag(asStr(ib.Get("tag"))) {
			continue
		}
		id := inboundID(ib, i)
		listen := asStr(ib.Get("listen"))
		if strings.HasPrefix(listen, "/") || strings.HasPrefix(listen, "@") {
			continue // unix socket
		}
		if _, p := targetOf(ib); len(tmap[id]) > 0 && p > 0 {
			if c := s.DirectDL[id]; c != nil && c.On && ddStreamOK(ib) {
				// direct download: the client downloads from this server's
				// own address, so the inbound stays open to the outside
				if listen == "127.0.0.1" {
					if _, ok := s.TunnelListen[id]; !ok {
						if s.TunnelListen == nil {
							s.TunnelListen = map[string]string{}
						}
						s.TunnelListen[id] = ""
					}
					ib.Set("listen", "0.0.0.0")
					changed = true
				}
				continue
			}
			if listen != "127.0.0.1" {
				if s.TunnelListen == nil {
					s.TunnelListen = map[string]string{}
				}
				if _, ok := s.TunnelListen[id]; !ok {
					s.TunnelListen[id] = listen
				}
				ib.Set("listen", "127.0.0.1")
				changed = true
			}
			continue
		}
		if prev, ok := s.TunnelListen[id]; ok && len(tmap[id]) == 0 {
			if listen == "127.0.0.1" {
				if prev == "" {
					ib.Delete("listen")
				} else {
					ib.Set("listen", prev)
				}
			}
			delete(s.TunnelListen, id)
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
}

func targetOf(ib *OMap) (host string, port int) {
	port, _ = strconv.Atoi(linkPort(ib))
	host = asStr(ib.Get("listen"))
	if host == "" || host == "0.0.0.0" || host == "::" || strings.HasPrefix(host, "/") || strings.HasPrefix(host, "@") {
		host = "127.0.0.1"
	}
	if strings.Contains(asStr(ib.Get("port")), ",") || strings.Contains(asStr(ib.Get("port")), "-") {
		port = 0 // port ranges are not tunneled
	}
	return
}

// applyTunnelConfig writes the tunnel inbound, its clients and the routing
// that only lets tunnel traffic reach the tunneled inbounds and the panel.
func (a *App) applyTunnelConfig(root *OMap) error {
	servers, set, tmap := a.store.TunnelsCopy()
	a.closeTunneled(root, tmap)
	// remove when unused
	if len(servers) == 0 {
		var keep []any
		for _, v := range asArr(root.Get("inbounds")) {
			if !isTunnelTag(asStr(asMap(v).Get("tag"))) {
				keep = append(keep, v)
			}
		}
		if keep == nil {
			keep = []any{}
		}
		root.Set("inbounds", keep)
		setTunnelRules(root, nil)
		setSniOutbound(root, false)
		dropBridges(root)
		dropDedOutbounds(root)
		return nil
	}
	cf, kf := a.store.Cfg.CertFile, a.store.Cfg.KeyFile
	dom := a.store.Cfg.Domain
	if cf == "" || kf == "" || dom == "" {
		return errors.New("the WSS tunnel needs this server's domain and SSL: set SSL in the SSH menu first")
	}
	rcf, rkf, err := xrayReadableCert(cf, kf)
	if err != nil {
		return fmt.Errorf("cannot prepare certificate for xray: %v", err)
	}
	var clients []any
	for _, s := range servers {
		clients = append(clients, om("id", s.UUID, "email", "tunnel-"+s.ID, "level", 0))
	}
	held := swapPorts(root)
	ib, _ := findInbound(root, tunnelTag)
	if ib == nil {
		if usedPorts(root)[strconv.Itoa(set.Port)] {
			return fmt.Errorf("tunnel port %d is already used by another inbound", set.Port)
		}
		ib = om("tag", tunnelTag, "listen", "0.0.0.0", "port", set.Port, "protocol", "vless")
		root.Set("inbounds", append(asArr(root.Get("inbounds")), ib))
	}
	ib.Set("port", set.Port)
	ib.Set("protocol", "vless")
	ib.Set("settings", om("clients", clients, "decryption", "none"))
	ib.Set("streamSettings", om("network", "ws", "security", "tls",
		"tlsSettings", om("serverName", dom, "certificates", []any{om("certificateFile", rcf, "keyFile", rkf)}),
		"wsSettings", om("path", set.Path)))
	ib.Delete("sniffing")

	// every ready method listens all the time (pre-armed), so a middle
	// server can switch at once without touching this server
	xport, err := a.armPort(root, "XHTTP", tunnelMethodXHTTP, servers, set.XPort, func(p int) { a.store.TunnelCfg.XPort = p }, tunnelTagXH, held, set.Port, set.RPort)
	if err != nil {
		return err
	}
	xh := armInbound(root, tunnelTagXH, xport)
	xh.Set("settings", om("clients", clients, "decryption", "none"))
	xh.Set("streamSettings", om("network", "xhttp", "security", "tls",
		"tlsSettings", om("serverName", dom, "alpn", []any{"h2", "http/1.1"}, "certificates", []any{om("certificateFile", rcf, "keyFile", rkf)}),
		"xhttpSettings", om("path", set.XPath, "mode", "auto")))

	rport, err := a.armPort(root, "REALITY", tunnelMethodRT, servers, set.RPort, func(p int) { a.store.TunnelCfg.RPort = p }, tunnelTagRT, held, set.Port, xport)
	if err != nil {
		return err
	}
	var rclients []any
	for _, s := range servers {
		rclients = append(rclients, om("id", s.UUID, "email", "tunnel-"+s.ID, "level", 0, "flow", "xtls-rprx-vision"))
	}
	rt := armInbound(root, tunnelTagRT, rport)
	host, _, _ := strings.Cut(set.RTarget, ":")
	rt.Set("settings", om("clients", rclients, "decryption", "none"))
	rt.Set("streamSettings", om("network", "raw", "security", "reality",
		"realitySettings", om("show", false, "target", set.RTarget, "xver", 0, "serverNames", []any{host},
			"privateKey", set.RKey, "shortIds", []any{set.RSID})))

	// old ports of moved methods keep listening for a while
	_, now, _ := a.store.TunnelsCopy()
	graceTags := applyGrace(root, now)

	// allowed destinations
	ips := map[string]bool{"127.0.0.1": true}
	ports := map[int]bool{}
	if p, err := strconv.Atoi(strings.TrimPrefix(portOf(a.store.Cfg.Listen), ":")); err == nil {
		ports[p] = true
	}
	if p := a.prevPanelPort(); p > 0 { // middle servers still on the old panel address
		ports[p] = true
	}
	for i, v := range asArr(root.Get("inbounds")) {
		x := asMap(v)
		if x == nil || len(tmap[inboundID(x, i)]) == 0 {
			continue
		}
		if h, p := targetOf(x); p > 0 {
			ips[h] = true
			ports[p] = true
		}
	}
	tr := &tunnelRule{ips: keys(ips), ports: intKeys(ports)}
	ensureTaggedOutbounds(root, tr)
	// after ensureTaggedOutbounds, so a bridge is never the default outbound
	tr.extra = append(a.addBridges(root, servers), graceTags...)
	// WireGuard and mKCP: their inbounds, and the WireGuard door
	var udpIn []any
	if udpIn, tr.dt, tr.dtTags, err = a.applyUDPMethods(root, servers); err != nil {
		return err
	}
	tr.extra = append(tr.extra, udpIn...)
	hyIn, err := a.applyHysteria(root, servers, dom, rcf, rkf)
	if err != nil {
		return err
	}
	tr.extra = append(tr.extra, hyIn...)
	tr.extra = append(tr.extra, a.applyCarriers(root, servers)...)
	tr.sni = a.sniTunnelDomains(servers)
	setSniOutbound(root, len(tr.sni) > 0)
	defer pokeCarriers()
	setTunnelRules(root, tr)
	return nil
}

type tunnelRule struct {
	ips   []string
	ports []string
	extra []any // more inbound tags (reverse traffic)
	// dedicated tunnels: their allow rules, and their inbound tags (blocked
	// for anything else)
	dt     []any
	dtTags []any
	sni    []string // anti-sanction domains the tunnels may carry out
}

func keys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func intKeys(m map[int]bool) []string {
	var n []int
	for k := range m {
		n = append(n, k)
	}
	sort.Ints(n)
	out := []string{}
	for _, k := range n {
		out = append(out, strconv.Itoa(k))
	}
	return out
}

func setTunnelRules(root *OMap, r *tunnelRule) {
	rt := asMap(root.Get("routing"))
	if rt == nil {
		if r == nil {
			return
		}
		rt = NewOMap()
		root.Set("routing", rt)
	}
	var rules []any
	if r != nil {
		var ips []any
		for _, ip := range r.ips {
			ips = append(ips, ip)
		}
		in := append([]any{tunnelTag, tunnelTagXH, tunnelTagRT}, r.extra...)
		if len(r.sni) > 0 {
			rules = append(rules, sniRule(in, r.sni))
		}
		rules = append(rules, r.dt...)
		rules = append(rules,
			om("type", "field", "ruleTag", "xo-tunnel-allow", "inboundTag", in, "ip", ips,
				"port", strings.Join(r.ports, ","), "outboundTag", tunnelDirect),
			om("type", "field", "ruleTag", "xo-tunnel-block", "inboundTag", append(append([]any{}, in...), r.dtTags...), "outboundTag", tunnelBlock))
	}
	for _, v := range asArr(rt.Get("rules")) {
		if m := asMap(v); m != nil && strings.HasPrefix(asStr(m.Get("ruleTag")), "xo-tunnel") {
			continue
		}
		rules = append(rules, v)
	}
	if rules == nil {
		rules = []any{}
	}
	rt.Set("rules", rules)
}

// ensureTaggedOutbounds adds our own direct/block outbounds at the end, so the
// default (first) outbound never changes.
func ensureTaggedOutbounds(root *OMap, r *tunnelRule) {
	ensureOutbounds(root)
	have := map[string]bool{}
	for _, v := range asArr(root.Get("outbounds")) {
		have[asStr(asMap(v).Get("tag"))] = true
	}
	obs := asArr(root.Get("outbounds"))
	if !have[tunnelDirect] {
		obs = append(obs, om("protocol", "freedom", "tag", tunnelDirect))
	}
	if !have[tunnelBlock] {
		obs = append(obs, om("protocol", "blackhole", "tag", tunnelBlock))
	}
	// Xray's freedom blocks loopback by default for proxied traffic; allow
	// exactly the tunneled targets (least privilege), nothing else.
	var ips []any
	for _, ip := range r.ips {
		ips = append(ips, ip)
	}
	for _, v := range obs {
		if o := asMap(v); o != nil && asStr(o.Get("tag")) == tunnelDirect {
			o.Set("settings", om("finalRules", []any{
				om("action", "allow", "network", "tcp,udp", "ip", ips, "port", strings.Join(r.ports, ",")),
				om("action", "block")}))
		}
	}
	root.Set("outbounds", obs)
}

// ---------- config for the middle server ----------

type joinInfo struct {
	V      int    `json:"v"`
	ID     string `json:"id"`
	Join   string `json:"join"`
	Domain string `json:"domain"`
	Port   int    `json:"port"`
	Path   string `json:"path"`
	UUID   string `json:"uuid"`
	Method string `json:"method,omitempty"` // wss (default) or xhttp
	XPort  int    `json:"xport,omitempty"`
	XPath  string `json:"xpath,omitempty"`
	RPort  int    `json:"rport,omitempty"`
	RSNI   string `json:"rsni,omitempty"`
	RPub   string `json:"rpub,omitempty"`
	RSID   string `json:"rsid,omitempty"`
	Panel  string `json:"panel"` // URL of the panel as seen from this server, e.g. https://127.0.0.1:24995/base/
	// WireGuard and mKCP (never in an install command)
	UHost  string `json:"uhost,omitempty"` // this server's address for UDP
	KPort  int    `json:"kport,omitempty"`
	DPort  int    `json:"dport,omitempty"` // direct method
	KSeed  string `json:"kseed,omitempty"`
	KEnc   string `json:"kenc,omitempty"`
	WPort  int    `json:"wport,omitempty"`
	WVPort int    `json:"wvport,omitempty"`
	WPub   string `json:"wpub,omitempty"`
	WKey   string `json:"wkey,omitempty"`
	WAddr  string `json:"waddr,omitempty"`
	HPort  int    `json:"hport,omitempty"` // Hysteria 2
	HObfs  string `json:"hobfs,omitempty"`
	// GRE, FRP, Backhaul, SSH: where the carrier delivers VLESS
	CAddr string `json:"caddr,omitempty"`
	CPort int    `json:"cport,omitempty"`
	// GRE: this server's public IP and the middle server's address inside
	// the link, so a server that starts on GRE can bring its end up at install
	GRemote string `json:"gremote,omitempty"`
	GAddr   string `json:"gaddr,omitempty"`
	Frag    bool   `json:"frag,omitempty"` // WS/XHTTP: fragment the TLS hello
	Mux     bool   `json:"mux,omitempty"`  // WS and direct: reuse connections (Xray mux)
	// FRP, Backhaul, SSH as the first method: what the middle server runs
	// before it ever reached us, and its SSH host key (made here)
	CS     *carrierSpec `json:"cs,omitempty"`
	SSHKey string       `json:"sshkey,omitempty"`
}

func (a *App) panelLocalURL() string {
	c := a.store.Cfg
	scheme := "http"
	if a.tls {
		scheme = "https"
	}
	return scheme + "://127.0.0.1" + portOf(c.Listen) + c.BasePath
}

func relayXrayConfig(j joinInfo, fwd []fwdPort, ctl int, rev *revInfo) []byte {
	if ctl == 0 {
		ctl = agentCtlPort
	}
	inbounds := []any{om("tag", "ctl", "listen", "127.0.0.1", "port", ctl, "protocol", "socks",
		"settings", om("auth", "noauth", "udp", false))}
	for _, f := range fwd {
		inbounds = append(inbounds, om("tag", fmt.Sprintf("fwd-%d", f.Listen), "listen", "0.0.0.0", "port", f.Listen,
			"protocol", "dokodemo-door", "settings", om("address", f.Host, "port", f.Port, "network", "tcp,udp")))
	}
	root := om("log", om("loglevel", "warning"),
		"inbounds", inbounds,
		"outbounds", methodOutbounds(j, "main"))
	addRelayReverse(root, rev, ctl)
	return EncodeIndent(root)
}

// methodOutbounds: how a middle server dials this server with j's method, the
// first outbound tagged tag (WireGuard adds the outbound it dials through).
func methodOutbounds(j joinInfo, tag string) []any {
	if j.Method == tunnelMethodHY {
		return hyOutbound(j, tag)
	}
	if isUDPMethod(j.Method) {
		return udpOutbounds(j, tag)
	}
	if isCarrier(j.Method) {
		return carrierOutbound(j, tag)
	}
	if j.Method == tunnelMethodDR {
		outs := drOutbound(j, tag)
		if j.Mux {
			asMap(outs[0]).Set("mux", muxSettings())
		}
		return outs
	}
	o := mainOutbound(j)
	o.Set("tag", tag)
	if j.Mux && orDefault(j.Method, tunnelMethodWS) == tunnelMethodWS {
		o.Set("mux", muxSettings())
	}
	if j.Frag && j.Method != tunnelMethodRT {
		// the TLS hello goes out in small pieces with short gaps: some
		// filters only look for the site name in one whole packet
		ss := asMap(o.Get("streamSettings"))
		ss.Set("sockopt", om("dialerProxy", tag+"-frag"))
		return []any{o, om("tag", tag+"-frag", "protocol", "freedom",
			"settings", om("fragment", om("packets", "tlshello", "length", "100-200", "interval", "10-20")))}
	}
	return []any{o}
}

// muxSettings: many user connections share a few tunnel connections, so a
// new one skips the TLS handshake to this server (lower first-byte delay).
func muxSettings() *OMap {
	return om("enabled", true, "concurrency", 8, "xudpConcurrency", 16, "xudpProxyUDP443", "allow")
}

// mainOutbound: how a middle server dials this server with j's TCP method.
func mainOutbound(j joinInfo) *OMap {
	port := j.Port
	stream := om("network", "ws", "security", "tls",
		"tlsSettings", om("serverName", j.Domain, "fingerprint", "chrome"),
		"wsSettings", om("path", j.Path, "host", j.Domain))
	if j.Method == tunnelMethodXHTTP && j.XPort > 0 {
		port = j.XPort
		stream = om("network", "xhttp", "security", "tls",
			"tlsSettings", om("serverName", j.Domain, "fingerprint", "chrome", "alpn", []any{"h2"}),
			"xhttpSettings", om("path", j.XPath, "host", j.Domain, "mode", "auto"))
	}
	user := om("id", j.UUID, "encryption", "none")
	if j.Method == tunnelMethodRT && j.RPort > 0 {
		port = j.RPort
		user.Set("flow", "xtls-rprx-vision")
		stream = om("network", "raw", "security", "reality",
			"realitySettings", om("serverName", j.RSNI, "fingerprint", "chrome", "publicKey", j.RPub, "shortId", j.RSID))
	}
	return om("tag", "main", "protocol", "vless",
		"settings", vlessTo(j.Domain, port, user),
		"streamSettings", stream)
}

type fwdPort struct {
	Listen int    `json:"listen"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
}

func (a *App) joinFor(s TunnelServer) joinInfo { return a.joinWith(s, false) }

// joinWith: test uses the server's test key for WireGuard.
func (a *App) joinWith(s TunnelServer, test bool) joinInfo {
	_, set, _ := a.store.TunnelsCopy()
	j := joinInfo{V: 1, ID: s.ID, Join: s.Join, Domain: a.store.Cfg.Domain, Port: set.Port, Path: set.Path,
		UUID: s.UUID, Panel: a.panelLocalURL(), Frag: set.Frag, Mux: set.Mux}
	switch s.Method {
	case tunnelMethodXHTTP:
		j.Method, j.XPort, j.XPath = s.Method, set.XPort, set.XPath
	case tunnelMethodRT:
		host, _, _ := strings.Cut(set.RTarget, ":")
		j.Method, j.RPort, j.RSNI, j.RPub, j.RSID = s.Method, set.RPort, host, set.RPub, set.RSID
	case tunnelMethodWG, tunnelMethodKCP, tunnelMethodDR:
		j.Method = s.Method
		if !a.udpJoin(&j, s, set, test) {
			j = joinInfo{V: j.V, ID: j.ID, Join: j.Join, Domain: j.Domain, Port: j.Port, Path: j.Path, UUID: j.UUID, Panel: j.Panel}
		}
	case tunnelMethodHY:
		j.Method = s.Method
		if !hyJoin(&j, set, j.Domain) {
			j = joinInfo{V: j.V, ID: j.ID, Join: j.Join, Domain: j.Domain, Port: j.Port, Path: j.Path, UUID: j.UUID, Panel: j.Panel}
		}
	case tunnelMethodGRE, tunnelMethodFRP, tunnelMethodBH, tunnelMethodSSH:
		j.Method = s.Method
		if !a.carrierJoin(&j, s, set) {
			j = joinInfo{V: j.V, ID: j.ID, Join: j.Join, Domain: j.Domain, Port: j.Port, Path: j.Path, UUID: j.UUID, Panel: j.Panel}
		}
	}
	return j
}

func encodeJoin(j joinInfo) string {
	b, _ := json.Marshal(j)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *App) fwdFor(root *OMap, id string) []fwdPort {
	_, _, tmap := a.store.TunnelsCopy()
	var out []fwdPort
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil {
			continue
		}
		for _, u := range tmap[inboundID(ib, i)] {
			if u.Server != id {
				continue
			}
			if h, p := targetOf(ib); p > 0 {
				out = append(out, fwdPort{Listen: u.ListenPort(p), Host: h, Port: p})
			}
		}
	}
	return out
}

// relaysFor gives an inbound's link addresses: manual relays plus one per
// middle server it is tunneled through.
func (a *App) relaysFor(id string) (rl []Relay) {
	rl = a.store.RelaysOf(id)
	servers, _, tmap := a.store.TunnelsCopy()
	if len(tmap[id]) > 0 {
		rl = nil // it listens only for its tunnel; relays to this server's port can't reach it
	}
	dd := a.ddFor(id)
	defer func() {
		for i := range rl {
			rl[i].DD = dd
		}
	}()
	for _, u := range tmap[id] {
		for _, s := range servers {
			if s.ID != u.Server {
				continue
			}
			addr := s.PublicIP
			if addr == "" {
				addr = s.Host
			}
			name := orDefault(s.Name, "tunnel")
			if addr != "" {
				rl = append(rl, Relay{Address: addr, Port: u.Port, Name: name, Tunnel: s.ID})
			}
		}
	}
	return rl
}

// ---------- handlers ----------

type tunnelView struct {
	TunnelServer
	Online   bool                 `json:"online"`
	Command  string               `json:"command,omitempty"`
	Inbound  []string             `json:"inbounds"`
	Remove   string               `json:"remove"`
	Ports    map[string]int       `json:"ports"`              // inbound id -> chosen port on the middle server (0 = same)
	Speed    map[string]speedView `json:"speed"`              // last speed test per card (wss, xhttp, reality, wg, kcp)
	SpeedAll []string             `json:"speedAll,omitempty"` // methods "Test all" still has to run
	// methods it can run (agent and Xray new enough)
	Capable map[string]bool   `json:"capable"`
	CMain   map[string]string `json:"cmain"` // this server's end of each carrier: error, "" ok
}

func (a *App) handleTunnels(w http.ResponseWriter, r *http.Request) {
	servers, set, tmap := a.store.TunnelsCopy()
	now := time.Now()
	out := []tunnelView{}
	for _, s := range servers {
		if s.Pending {
			continue
		}
		v := tunnelView{TunnelServer: s, Online: s.LastSeen > 0 && now.Sub(time.Unix(s.LastSeen, 0)) < onlineWindow, Inbound: []string{}, Ports: map[string]int{}, Capable: map[string]bool{}}
		if s.Join != "" && s.JoinExp > now.Unix() {
			v.Command = a.installCmd(s)
		}
		for ibid, us := range tmap {
			for _, u := range us {
				if u.Server == s.ID {
					v.Inbound = append(v.Inbound, ibid)
					v.Ports[ibid] = u.Port
				}
			}
		}
		v.Remove = "xray-one uninstall -y"
		sort.Strings(v.Inbound)
		v.Token, v.Join, v.UUID, v.RevKey, v.RevUUID = "", "", "", "", ""
		for _, m := range allMethods {
			v.Capable[m] = methodCapable(s, m)
		}
		v.CMain = carrierStatusOf(s.ID)
		v.WGKey, v.WGPub, v.WGTKey, v.WGTPub, v.Ded, v.SSHKeyStart = "", "", "", "", nil, ""
		v.Speed = speeds.view(s.ID)
		v.SpeedAll = speeds.allLeft(s.ID)
		out = append(out, v)
	}
	writeJSONResp(w, 200, map[string]any{"servers": out, "port": set.Port, "domain": a.store.Cfg.Domain,
		"ready": a.store.Cfg.Domain != "" && a.store.Cfg.CertFile != "", "methods": tunnelMethods, "xport": set.XPort, "rport": set.RPort, "rtarget": set.RTarget, "methodVer": agentMethodVer, "revVer": agentRevVer,
		"wgport": set.WGPort, "wghost": set.WGHost, "kport": set.KPort, "wgOn": set.WGOn, "kOn": set.KOn, "dport": set.DPort, "dOn": set.DOn, "mux": set.Mux,
		"testVer": agentTestVer, "wgTestVer": agentWGTestVer, "kcpXray": minKCPXray, "wgVer": agentWGVer, "kcpVer": agentKCPVer,
		"frpport": set.FRPPort, "frpproto": set.FRPProto, "frpgre": set.FRPGre, "frag": set.Frag, "bhport": set.BHPort, "bhproto": set.BHProto, "bhgre": set.BHGre,
		"hport": set.HPort, "hOn": set.HOn, "hyXray": minHYXray, "cc": a.ccView(),
		"sshport": set.SSHPort, "carrierVer": agentCarrierVer, "greIP": mainGREIP(set), "sni": a.sniView(), "sniVer": agentSniVer})
}

func (a *App) handleAddTunnel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name    string `json:"name"`
		Host    string `json:"host"`
		SSHPort int    `json:"sshPort"`
		SSHUser string `json:"sshUser"`
		Method  string `json:"method"`
		IP      string `json:"ip"` // the middle server's public IP (GRE start)
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	b.IP = strings.TrimSpace(b.IP)
	b.Name, b.Host, b.SSHUser = strings.TrimSpace(b.Name), strings.TrimSpace(b.Host), strings.TrimSpace(b.SSHUser)
	if b.Name == "" {
		b.Name = orDefault(b.Host, "tunnel")
	}
	if b.Method == "" {
		b.Method = tunnelMethodWS
	}
	if !validMethod(b.Method) || !isStartMethod(b.Method) {
		fail(w, 400, errors.New("unsupported starting method"))
		return
	}
	pubIP := ""
	if b.Method == tunnelMethodGRE {
		// GRE links two public IPs, so this one is needed from the start
		for _, c := range []string{b.IP, strings.TrimSpace(b.Host)} {
			if ip := net.ParseIP(c); ip != nil && ip.To4() != nil {
				pubIP = ip.String()
				break
			}
		}
		if pubIP == "" {
			fail(w, 400, errors.New("starting on GRE needs the middle server's public IPv4 address"))
			return
		}
	}
	sshKey, sshPub := "", ""
	switch b.Method {
	case tunnelMethodFRP, tunnelMethodBH, tunnelMethodSSH:
		// this server dials the middle server first, so it needs its address
		if b.IP == "" && b.Host == "" {
			fail(w, 400, errors.New("starting on FRP, Backhaul or SSH needs the middle server's address (this server dials it)"))
			return
		}
		if b.Host == "" {
			b.Host = b.IP
		}
		if ip := net.ParseIP(b.IP); ip != nil && ip.To4() != nil {
			pubIP = ip.String()
		}
		if b.Method == tunnelMethodSSH {
			k, p, err := newSSHHostKey()
			if err != nil {
				fail(w, 500, err)
				return
			}
			sshKey, sshPub = k, p
		}
	}
	if b.SSHPort == 0 {
		b.SSHPort = 22
	}
	if b.SSHUser == "" {
		b.SSHUser = "root"
	}
	if a.store.Cfg.Domain == "" || a.store.Cfg.CertFile == "" {
		fail(w, 400, errors.New("the WSS tunnel needs this server's domain and SSL: set SSL in the SSH menu first"))
		return
	}
	s := &TunnelServer{ID: randHex(4), Name: b.Name, Method: b.Method, Host: b.Host, SSHPort: b.SSHPort, SSHUser: b.SSHUser,
		UUID: newUUID(), Join: randHex(16), JoinExp: time.Now().Add(joinTTL).Unix(), Pending: true, PublicIP: pubIP,
		SSHKeyStart: sshKey, SSHHost: sshPub}
	err := a.cfg.Mutate(func(root *OMap) error {
		if err := a.ensureTunnelSettings(root); err != nil {
			return err
		}
		if err := a.store.EditTunnels(func() error { a.store.Tunnels = append(a.store.Tunnels, s); return nil }); err != nil {
			return err
		}
		return a.applyTunnelConfig(root)
	})
	if err != nil {
		_ = a.store.EditTunnels(func() error { a.store.removeTunnel(s.ID); return nil })
		fail(w, 400, err)
		return
	}
	if s.Method != tunnelMethodWS {
		// a starting method this server cannot offer yet (no UDP address,
		// Xray too old for mKCP, ...) is refused instead of quietly using WS
		cur, _, _ := a.store.TunnelsCopy()
		for _, x := range cur {
			if x.ID == s.ID && orDefault(a.joinFor(x).Method, tunnelMethodWS) != s.Method {
				_ = a.store.EditTunnels(func() error { a.store.removeTunnel(s.ID); return nil })
				_ = a.cfg.Mutate(a.applyTunnelConfig)
				fail(w, 400, errors.New(startNotReady(s.Method)))
				return
			}
		}
	}
	_ = a.store.EditTunnels(func() error {
		if x := a.store.tunnelByID(s.ID); x != nil {
			x.Pending = false
		}
		return nil
	})
	pokeCarriers()
	writeJSONResp(w, 200, map[string]any{"ok": true, "id": s.ID})
}

func startNotReady(m string) string {
	switch m {
	case tunnelMethodKCP:
		return "mKCP is not ready on this server (it needs this server's public address and Xray 26.6.1 or newer); start on another method"
	case tunnelMethodHY:
		return "Hysteria 2 is not ready on this server (it needs this server's public address and Xray " + minHYXray + " or newer); start on another method"
	case tunnelMethodGRE:
		return "GRE is not ready on this server (it needs this server's public IPv4 address); start on another method"
	case tunnelMethodDR:
		return "the direct method is not ready on this server (it needs this server's public address and Xray 26.6.1 or newer); start on another method"
	case tunnelMethodFRP, tunnelMethodBH, tunnelMethodSSH:
		return "this method is not ready on this server (it needs this server's public address in the Tunnels tab); start on another method"
	}
	return "this method is not ready on this server (it needs this server's public address for UDP); start on another method"
}

func (s *Store) removeTunnel(id string) {
	var keep []*TunnelServer
	for _, t := range s.Tunnels {
		if t.ID != id {
			keep = append(keep, t)
		}
	}
	s.Tunnels = keep
	for k, v := range s.TunnelUse {
		var nv []TunnelUse
		for _, x := range v {
			if x.Server != id {
				nv = append(nv, x)
			}
		}
		if len(nv) == 0 {
			delete(s.TunnelUse, k)
		} else {
			s.TunnelUse[k] = nv
		}
	}
}

func (a *App) handleDelTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = a.store.EditTunnels(func() error { a.store.removeTunnel(id); return nil })
	speeds.forget(id)
	if err := a.cfg.Mutate(a.applyTunnelConfig); err != nil {
		fail(w, 400, err)
		return
	}
	pokeCarriers()
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// handleNewJoin makes a fresh one-time install command (24 h).
func (a *App) handleNewJoin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := a.store.EditTunnels(func() error {
		s := a.store.tunnelByID(id)
		if s == nil {
			return errors.New("unknown tunnel server")
		}
		s.Join, s.JoinExp = randHex(16), time.Now().Add(joinTTL).Unix()
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// handleTunnelAssign sets which middle servers an inbound uses and the port
// it listens on there.
func (a *App) handleTunnelAssign(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID   string      `json:"id"`
		Uses []TunnelUse `json:"uses"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	var prev []TunnelUse
	err := a.cfg.Mutate(func(root *OMap) error {
		ib, _ := findInbound(root, b.ID)
		if ib == nil {
			return errors.New("inbound not found")
		}
		_, ibPort := targetOf(ib)
		if ibPort == 0 && len(b.Uses) > 0 {
			return errors.New("inbounds with a port range cannot be tunneled")
		}
		ibPorts := map[string]int{}
		for i, v := range asArr(root.Get("inbounds")) {
			if x := asMap(v); x != nil {
				_, ibPorts[inboundID(x, i)] = targetOf(x)
			}
		}
		if err := a.store.EditTunnels(func() error {
			prev = a.store.TunnelUse[b.ID]
			ok, err := a.store.checkUsesLocked(b.ID, b.Uses, ibPort, ibPorts)
			if err != nil {
				return err
			}
			if len(ok) == 0 {
				delete(a.store.TunnelUse, b.ID)
			} else {
				a.store.TunnelUse[b.ID] = ok
			}
			return nil
		}); err != nil {
			return err
		}
		return a.applyTunnelConfig(root)
	})
	if err != nil {
		_ = a.store.EditTunnels(func() error {
			if prev == nil {
				delete(a.store.TunnelUse, b.ID)
			} else {
				a.store.TunnelUse[b.ID] = prev
			}
			return nil
		})
		fail(w, 400, err)
		return
	}
	for _, u := range b.Uses {
		hub.Poke(u.Server)
	}
	for _, u := range prev {
		hub.Poke(u.Server)
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// freeMiddlePortLocked: a port on srv that is neither busy there nor used
// by another tunneled inbound, from its suggested range when it has one.
func (s *Store) freeMiddlePortLocked(srv *TunnelServer, id string, ibPorts map[string]int) int {
	bad := map[int]bool{80: true, 443: true, 53: true}
	for _, p := range srv.Busy {
		bad[p] = true
	}
	ctl := srv.CtlPort
	if ctl == 0 {
		ctl = agentCtlPort
	}
	bad[ctl], bad[ctl+1] = true, true
	for k, us := range s.TunnelUse {
		for _, x := range us {
			if k != id && x.Server == srv.ID {
				bad[x.ListenPort(ibPorts[k])] = true
			}
		}
	}
	from, to := srv.PortHint[0], srv.PortHint[1]
	if from <= 0 || to < from || to > 65535 {
		from, to = 20000, 29999
	}
	for p := from; p <= to; p++ {
		if !bad[p] {
			return p
		}
	}
	return 0
}

// checkUsesLocked validates an inbound's middle servers and ports
// (store lock held).
func (s *Store) checkUsesLocked(id string, uses []TunnelUse, ibPort int, ibPorts map[string]int) ([]TunnelUse, error) {
	var ok []TunnelUse
	seen := map[string]bool{}
	for _, u := range uses {
		srv := s.tunnelByID(u.Server)
		if srv == nil || seen[u.Server] {
			continue
		}
		seen[u.Server] = true
		if u.Port < 0 || u.Port > 65535 {
			return nil, errors.New("invalid port")
		}
		if u.Port == ibPort {
			u.Port = 0
		}
		lp := u.ListenPort(ibPort)
		if lp == srv.CtlPort || (srv.CtlPort == 0 && lp == agentCtlPort) {
			return nil, fmt.Errorf("port %d is the agent's own port on %s", lp, srv.Name)
		}
		u.Via = ""
		mine := false
		for k, us := range s.TunnelUse {
			for _, x := range us {
				if k != id && x.Server == srv.ID && x.ListenPort(ibPorts[k]) == lp {
					return nil, fmt.Errorf("port %d on %s is already used by another tunneled inbound", lp, srv.Name)
				}
				if k == id && x.Server == srv.ID && x.ListenPort(ibPort) == lp {
					mine = true
				}
			}
		}
		if !mine && containsInt(srv.Busy, lp) {
			// left on the inbound's own port, which is taken there: take a
			// free one, from the range the middle server suggests when it
			// serves several main servers
			if u.Port != 0 {
				return nil, fmt.Errorf("port %d is busy on %s; pick another port", lp, srv.Name)
			}
			p := s.freeMiddlePortLocked(srv, id, ibPorts)
			if p == 0 {
				return nil, fmt.Errorf("port %d is busy on %s; pick another port", lp, srv.Name)
			}
			u.Port = p
		}
		ok = append(ok, u)
	}
	return ok, nil
}

// handleTunnelBulk adds (or removes) one middle server on many inbounds at
// once, each on its own port. Inbounds that cannot be tunneled are skipped
// and reported.
func (a *App) handleTunnelBulk(w http.ResponseWriter, r *http.Request) {
	var b struct {
		IDs    []string `json:"ids"`
		Server string   `json:"server"`
		Remove bool     `json:"remove"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || len(b.IDs) == 0 || b.Server == "" {
		fail(w, 400, errors.New("pick inbounds and a middle server"))
		return
	}
	type skip struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	var skipped []skip
	done := 0
	var backup map[string][]TunnelUse
	err := a.cfg.Mutate(func(root *OMap) error {
		ibPorts := map[string]int{}
		ibs := map[string]*OMap{}
		for i, v := range asArr(root.Get("inbounds")) {
			if x := asMap(v); x != nil {
				id := inboundID(x, i)
				_, ibPorts[id] = targetOf(x)
				ibs[id] = x
			}
		}
		if err := a.store.EditTunnels(func() error {
			if a.store.tunnelByID(b.Server) == nil {
				return errors.New("middle server not found")
			}
			backup = map[string][]TunnelUse{}
			for k, v := range a.store.TunnelUse {
				backup[k] = append([]TunnelUse{}, v...)
			}
			if a.store.TunnelUse == nil {
				a.store.TunnelUse = map[string][]TunnelUse{}
			}
			for _, id := range b.IDs {
				ib := ibs[id]
				if ib == nil {
					skipped = append(skipped, skip{id, "inbound not found"})
					continue
				}
				if t := asStr(ib.Get("tag")); isSystemTag(t) || (apiTag(root) != "" && t == apiTag(root)) {
					skipped = append(skipped, skip{id, "system inbound"})
					continue
				}
				cur := a.store.TunnelUse[id]
				var next []TunnelUse
				has := false
				for _, u := range cur {
					if u.Server == b.Server {
						has = true
						if b.Remove {
							continue
						}
					}
					next = append(next, u)
				}
				if b.Remove {
					if !has {
						continue
					}
				} else {
					if has {
						continue
					}
					if ibPorts[id] == 0 {
						skipped = append(skipped, skip{id, "port range cannot be tunneled"})
						continue
					}
					next = append(next, TunnelUse{Server: b.Server})
				}
				ok, err := a.store.checkUsesLocked(id, next, ibPorts[id], ibPorts)
				if err != nil {
					skipped = append(skipped, skip{id, err.Error()})
					continue
				}
				if len(ok) == 0 {
					delete(a.store.TunnelUse, id)
				} else {
					a.store.TunnelUse[id] = ok
				}
				done++
			}
			return nil
		}); err != nil {
			return err
		}
		return a.applyTunnelConfig(root)
	})
	if err != nil {
		if backup != nil {
			_ = a.store.EditTunnels(func() error { a.store.TunnelUse = backup; return nil })
		}
		fail(w, 400, err)
		return
	}
	hub.Poke(b.Server)
	if skipped == nil {
		skipped = []skip{}
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "done": done, "skipped": skipped})
}

// ---------- agent heartbeat (no login; agent token) ----------

type beatReq struct {
	Version   string               `json:"version"`
	PublicIP  string               `json:"publicIP"`
	XrayOK    bool                 `json:"xrayOk"`
	XrayErr   string               `json:"xrayErr"`
	Applied   string               `json:"applied"`
	CtlPort   int                  `json:"ctlPort"`
	Busy      []int                `json:"busy"`
	GREBusy   bool                 `json:"greBusy,omitempty"`   // 0.18.0+: GRE belongs to another main server here
	Wait      bool                 `json:"wait"`                // agent accepts a held (long-poll) reply
	Fails     int                  `json:"fails"`               // failed heartbeats since the last good one
	LastFail  string               `json:"lastFail"`            // why the last one failed
	PortState map[string]string    `json:"portState,omitempty"` // forwarded port -> ok / busy / down (0.5.1+)
	Rejected  string               `json:"rejected,omitempty"`  // config hash the agent tried and went back from (0.6.1+)
	Pending   bool                 `json:"pending,omitempty"`   // still trying the newest config
	Mode      string               `json:"mode,omitempty"`      // "rev" when it reached us over the reverse path (0.6.4+)
	Via       string               `json:"via,omitempty"`       // forward method it found by searching (0.6.5+)
	CertDom   string               `json:"certDomain,omitempty"`
	CertExp   int64                `json:"certExp,omitempty"`
	CertErr   string               `json:"certErr,omitempty"`
	CertBusy  bool                 `json:"certBusy,omitempty"`
	CertFor   string               `json:"certFor,omitempty"`   // domain the last certificate try was for (0.8.2+)
	SubURL    string               `json:"subURL,omitempty"`    // its subscription mirror (0.23.0+)
	CState    map[string]string    `json:"cstate,omitempty"`    // carrier method -> error, "" ok (0.9.0+)
	SSHHost   string               `json:"sshHost,omitempty"`   // the agent's SSH host key (0.9.0+)
	Ded       map[string]dedReport `json:"dedicated,omitempty"` // check through each dedicated tunnel (0.6.8+)
	XrayVer   string               `json:"xrayVer,omitempty"`   // Xray core on the middle server (0.7.0+)
	SniErr    string               `json:"sniErr,omitempty"`    // anti-sanction entry: why a port could not be used (0.12.0+)
	SniN      int                  `json:"sniN,omitempty"`      // addresses active on it
	SniList   []sniActive          `json:"sniList,omitempty"`   // addresses active on it (0.12.1+)
	SniSeen   []sniSeen            `json:"sniSeen,omitempty"`   // names they asked for lately (0.12.1+)
	SniUse    map[string][2]int64  `json:"sniUse,omitempty"`    // unblocker bytes per activation key since the last beat, [up, down] (0.14.1+)
	PortHint  [2]int               `json:"portHint,omitempty"`  // port range suggested for this main server when the middle server serves several (0.17.0+)
	CC        string               `json:"cc,omitempty"`        // TCP congestion control there (0.29.0+)
	Qdisc     string               `json:"qdisc,omitempty"`
	DD        map[string]ddResult  `json:"dd,omitempty"` // direct download checks (1.1.1+)
}

type beatResp struct {
	Token    string          `json:"token,omitempty"`
	Hash     string          `json:"hash"`
	Config   json.RawMessage `json:"config,omitempty"`
	Every    int             `json:"every"`
	Held     bool            `json:"held,omitempty"`     // reply was held; beat again at once
	Probe    bool            `json:"probe,omitempty"`    // beat again at once (test or new config)
	Domain   string          `json:"domain,omitempty"`   // get a certificate for this domain (0.6.4+)
	Test     *speedSpec      `json:"test,omitempty"`     // run this speed test (0.7.0+)
	RCheck   *rcheckSpec     `json:"rcheck,omitempty"`   // check a REALITY target from there (0.8.2+)
	Carriers *carrierSpec    `json:"carriers,omitempty"` // GRE, FRP, Backhaul, SSH to arm there (0.9.0+)
	Sni      *sniSpec        `json:"sni,omitempty"`      // anti-sanction entry to run there (0.12.0+)
	Snap     string          `json:"snap,omitempty"`     // hash of this panel's backup: keep a copy (0.24.0+)
	WantSnap bool            `json:"wantSnap,omitempty"` // empty panel: hand over the copy of the old one (0.24.0+)
	DD       []ddProbe       `json:"dd,omitempty"`       // direct download addresses to check from there (1.1.1+)
	Panel    string          `json:"panel,omitempty"`    // the panel's address as seen from there: follow it after a port change
}

func (a *App) handleBeat(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("X-Agent-Token")
	id := r.Header.Get("X-Agent-ID")
	var req beatReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		fail(w, 400, err)
		return
	}
	var resp beatResp
	var srv TunnelServer
	countSni := false
	err := a.store.EditTunnels(func() error {
		s := a.store.tunnelByID(id)
		if s == nil || tok == "" {
			return errors.New("unknown agent")
		}
		switch {
		case s.Token != "" && tok == s.Token:
		case s.Join != "" && tok == s.Join && s.JoinExp > time.Now().Unix():
			s.Token = randHex(24)
			s.Join, s.JoinExp = "", 0
			resp.Token = s.Token
		default:
			return errors.New("bad agent token")
		}
		s.LastSeen = time.Now().Unix()
		if ip := net.ParseIP(strings.TrimSpace(req.PublicIP)); ip != nil {
			// never trade a known IPv4 for an IPv6: links and GRE need IPv4
			if old := net.ParseIP(s.PublicIP); ip.To4() != nil || old == nil || old.To4() == nil {
				s.PublicIP = ip.String()
			}
		}
		s.AgentVer, s.XrayOK, s.XrayErr, s.Applied = req.Version, req.XrayOK, trimTo(req.XrayErr, 400), req.Applied
		if v := strings.TrimSpace(req.XrayVer); reClientVer.MatchString(v) {
			s.XrayVer = v
		}
		if req.CtlPort > 0 {
			s.CtlPort = req.CtlPort
		}
		if len(req.Busy) > 2000 {
			req.Busy = req.Busy[:2000]
		}
		s.Busy = req.Busy
		s.PortHint = req.PortHint
		s.PortState = req.PortState
		if req.Fails > 0 {
			s.Fails, s.LastFail, s.FailAt = req.Fails, trimTo(req.LastFail, 300), time.Now().Unix()
		}
		// the admin's method was left for a fallback: keep why (the last
		// failure the agent reported) until it runs on its own method again
		if req.Via != "" && req.Mode != "rev" {
			if s.Via != req.Via || s.ViaAt == 0 {
				s.ViaWhy, s.ViaAt = s.LastFail, time.Now().Unix()
			}
		} else {
			s.ViaWhy, s.ViaAt = "", 0
		}
		s.Mode, s.Via = req.Mode, req.Via
		if reCC.MatchString(req.CC) {
			s.CC = req.CC
		}
		if reCC.MatchString(req.Qdisc) {
			s.Qdisc = req.Qdisc
		}
		s.SniErr, s.SniN = trimTo(req.SniErr, 300), req.SniN
		if !versionLess(req.Version, agentDDVer) {
			for k, v := range req.DD {
				v.Err = trimTo(v.Err, 160)
				req.DD[k] = v
			}
			s.DDReach = req.DD
		}
		sniRemoteSet(s.ID, req.SniList, req.SniSeen)
		countSni = true // counted after the store lock is released (sniCountUse locks it)
		if req.CState != nil {
			for k, v := range req.CState {
				req.CState[k] = trimTo(v, 300)
			}
			s.CState = req.CState
		}
		if s.SubURL != req.SubURL {
			a.noteSubMirror(s, req.SubURL)
		}
		if s.GREBusy != req.GREBusy {
			s.GREBusy = req.GREBusy
			defer pokeCarriers()
		}
		if req.SSHHost != "" && s.SSHHost != req.SSHHost {
			s.SSHHost = req.SSHHost
			defer pokeCarriers()
		}
		if revCapable(*s) && s.Domain != "" {
			s.CertBusy, s.CertErr = req.CertBusy, trimTo(req.CertErr, 300)
			// an error from a try for another (older) domain, or while a new try runs, is not this domain's
			if req.CertBusy || (req.CertFor != "" && req.CertFor != s.Domain) {
				s.CertErr = ""
			}
			s.CertOK = req.CertDom == s.Domain && req.CertExp > time.Now().Unix()
			if s.CertOK {
				s.CertExp, s.CertErr = req.CertExp, ""
			}
		}
		srv = *s
		return nil
	})
	if err != nil {
		time.Sleep(300 * time.Millisecond)
		fail(w, 401, err)
		return
	}
	if countSni {
		sniCountUse(req.SniUse)
	}
	root, _, lerr := a.cfg.Load()
	var fwd []fwdPort
	if lerr == nil {
		fwd = a.fwdFor(root, srv.ID)
	}
	if revCapable(srv) {
		_ = a.store.EditTunnels(func() error {
			if s := a.store.tunnelByID(srv.ID); s != nil {
				// new listener settings: the relay config changes, and our
				// tunnel rules learn this server's reverse inbound tag
				if c := a.store.TunnelCfg; ensureRevLocked(s, fwd, [3]int{c.RPort, c.Port, c.XPort}) {
					defer a.reapplyTunnels(s.ID)
				}
				srv = *s
			}
			return nil
		})
	}
	// the first path that got through wins: stop searching, and keep the
	// bridge only while the agent uses it
	a.pathFound(srv, req.Mode == "rev")
	// the agent tried our newest config and could not reach us with it: go
	// back to the method it had
	if req.Rejected != "" && srv.SentHash == req.Rejected && srv.PrevMethod != "" && srv.SentMethod == srv.Method {
		_ = a.store.EditTunnels(func() error {
			if s := a.store.tunnelByID(srv.ID); s != nil && s.PrevMethod != "" {
				s.MethodErr = s.Method + " → " + s.PrevMethod
				s.Method, s.PrevMethod = s.PrevMethod, ""
				srv = *s
			}
			return nil
		})
		go a.refreshTunnelInbounds()
	}
	cfg := relayXrayConfig(a.joinFor(srv), fwd, srv.CtlPort, a.revFor(srv))
	resp.Panel = a.panelLocalURL()
	if revCapable(srv) {
		resp.Domain = srv.Domain
	}
	sum := sha256.Sum256(cfg)
	resp.Hash = fmt.Sprintf("%x", sum[:8])
	if req.Applied != resp.Hash {
		resp.Config = cfg
		if srv.SentHash != resp.Hash || srv.SentMethod != srv.Method {
			_ = a.store.EditTunnels(func() error {
				if s := a.store.tunnelByID(srv.ID); s != nil {
					s.SentHash, s.SentMethod = resp.Hash, s.Method
				}
				return nil
			})
		}
	} else if srv.PrevMethod != "" && !req.Pending && srv.SentMethod == srv.Method {
		// the new method works: the agent reached us through it
		_ = a.store.EditTunnels(func() error {
			if s := a.store.tunnelByID(srv.ID); s != nil {
				s.PrevMethod, s.MethodErr = "", ""
			}
			return nil
		})
		go a.refreshTunnelInbounds()
	}
	resp.Carriers = a.carrierSpecFor(srv)
	resp.Sni = a.sniSpecFor(srv)
	if lerr == nil {
		resp.DD = a.ddProbesFor(root, srv.ID)
	}
	resp.Every = int(beatEvery / time.Second)
	hub.Beat(srv.ID)
	resp.Test = speeds.take(srv)
	resp.RCheck = rchecks.take(srv)
	if req.Wait && resp.Config == nil && resp.Token == "" && resp.Test == nil && resp.RCheck == nil {
		resp.Held = true
		pc := hub.pokeChan(srv.ID)
		select {
		case <-pc:
			resp.Probe = true
			resp.Test = speeds.take(srv)
			resp.RCheck = rchecks.take(srv)
		case <-time.After(holdFor(srv.AgentVer)):
		case <-r.Context().Done():
			return
		}
	}
	a.beatSnap(&resp)
	writeJSONResp(w, 200, resp)
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// ---------- SSH deploy ----------

func (a *App) handleDeployTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var b struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b)
	var s TunnelServer
	err := a.store.EditTunnels(func() error {
		x := a.store.tunnelByID(id)
		if x == nil {
			return errors.New("unknown tunnel server")
		}
		if x.Host == "" {
			return errors.New("this server has no SSH address; use the quick install command instead")
		}
		if x.Join == "" || x.JoinExp <= time.Now().Unix() {
			x.Join, x.JoinExp = randHex(16), time.Now().Add(joinTTL).Unix()
		}
		s = *x
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	cmd := a.installCmd(s)
	out, hostKey, keyOK, err := sshDeploy(a.store.dir, s, b.Password, cmd)
	_ = a.store.EditTunnels(func() error {
		if x := a.store.tunnelByID(id); x != nil {
			if hostKey != "" {
				x.HostKey = hostKey
			}
			if keyOK {
				x.KeyOK = true
			}
		}
		return nil
	})
	if err != nil {
		writeJSONResp(w, 400, map[string]any{"error": err.Error(), "log": trimTo(out, 6000)})
		return
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "log": trimTo(out, 6000)})
}

func panelSSHKeyPath(dir string) string { return filepath.Join(dir, "ssh", "id_ed25519") }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// handleTestTunnel: manual connection test. Wakes the middle server's held
// heartbeat and waits for a fresh one through the tunnel.
func (a *App) handleTestTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	servers, _, _ := a.store.TunnelsCopy()
	var srv *TunnelServer
	for i := range servers {
		if servers[i].ID == id {
			srv = &servers[i]
		}
	}
	if srv == nil {
		fail(w, 404, errors.New("unknown tunnel server"))
		return
	}
	limit := 15 * time.Second
	if srv.AgentVer == "" || versionLess(srv.AgentVer, "0.4.2") {
		limit = 40 * time.Second // old agent: no long-poll, waits for its 30 s beat
	}
	start := time.Now()
	c := hub.Wait(id)
	hub.Poke(id)
	select {
	case <-c:
		servers, _, _ = a.store.TunnelsCopy()
		for _, s := range servers {
			if s.ID == id {
				writeJSONResp(w, 200, map[string]any{"ok": true, "ms": time.Since(start).Milliseconds(),
					"xrayOk": s.XrayOK, "xrayErr": s.XrayErr, "agentVer": s.AgentVer})
				return
			}
		}
	case <-time.After(limit):
	case <-r.Context().Done():
		return
	}
	writeJSONResp(w, 200, map[string]any{"ok": false, "lastSeen": srv.LastSeen, "lastFail": srv.LastFail})
}

// normVersion drops a leading "v", "v." or "." so a release built from a
// tag like "v.0.28.6" (version ".0.28.6") still compares as 0.28.6.
func normVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "vV")
	return strings.TrimLeft(v, ".")
}

func versionLess(a, b string) bool {
	pa, pb := strings.Split(normVersion(a), "."), strings.Split(normVersion(b), ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscan(pa[i], &x)
		}
		if i < len(pb) {
			fmt.Sscan(pb[i], &y)
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// TunnelLink: one middle server an inbound goes through, with the state the
// agent reported for that port.
type TunnelLink struct {
	Server  string `json:"server"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	State   string `json:"state"` // ok, busy, down, offline, unknown (old agent), pending
	Online  bool   `json:"online"`
}

func (a *App) tunnelStatus(id string, ib *OMap) []TunnelLink {
	servers, _, tmap := a.store.TunnelsCopy()
	_, ibPort := targetOf(ib)
	out := []TunnelLink{}
	now := time.Now()
	for _, u := range tmap[id] {
		for _, s := range servers {
			if s.ID != u.Server {
				continue
			}
			lp := u.ListenPort(ibPort)
			l := TunnelLink{Server: s.ID, Name: orDefault(s.Name, "tunnel"), Address: orDefault(s.PublicIP, s.Host), Port: lp,
				Online: s.LastSeen > 0 && now.Sub(time.Unix(s.LastSeen, 0)) < onlineWindow}
			switch {
			case !l.Online:
				l.State = "offline"
			case s.PortState == nil:
				l.State = "unknown"
			default:
				if st, ok := s.PortState[strconv.Itoa(lp)]; ok {
					l.State = st
				} else {
					l.State = "pending"
				}
			}
			out = append(out, l)
		}
	}
	return out
}

// refreshTunnelInbounds: nothing to do now that every method is pre-armed.
func (a *App) refreshTunnelInbounds() {}

// POST /api/tunnels/{id}/method {method}: switch one middle server. The agent
// tries it for a while and goes back by itself when it cannot reach us.
func (a *App) handleTunnelMethod(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var b struct {
		Method string `json:"method"`
		IP     string `json:"ip"` // starting over on GRE/FRP/Backhaul/SSH: the middle server's address
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	if !validMethod(b.Method) {
		fail(w, 400, errors.New("this method is not available yet"))
		return
	}
	if cur, _, _ := a.store.TunnelsCopy(); func() bool {
		for _, x := range cur {
			if x.ID == id {
				return x.LastSeen == 0
			}
		}
		return false
	}() {
		a.restartTunnel(w, id, b.Method, b.IP)
		return
	}
	var old TunnelServer
	err := a.store.EditTunnels(func() error {
		s := a.store.tunnelByID(id)
		if s == nil {
			return errors.New("middle server not found")
		}
		if s.Method == b.Method {
			return nil
		}
		if s.Mode == "rev" && versionLess(s.AgentVer, agentRevLeaveVer) {
			return errors.New("this middle server is connected over the reverse path right now; switch the method when it is back on the direct path, or update the middle server (agent " + agentRevLeaveVer + " switches from there)")
		}
		if s.LastSeen == 0 || versionLess(s.AgentVer, agentMethodVer) {
			return fmt.Errorf("update the middle server first (agent %s or newer): run the install command again there", agentMethodVer)
		}
		if b.Method == tunnelMethodGRE && s.GREBusy {
			return errors.New(greBusyMsg)
		}
		if !methodCapable(*s, b.Method) {
			if b.Method == tunnelMethodDR {
				return fmt.Errorf("the direct method needs agent %s and Xray %s or newer on %s: run the install command there again", agentDRVer, minKCPXray, s.Name)
			}
			if b.Method == tunnelMethodKCP {
				return fmt.Errorf("mKCP needs agent %s and Xray %s or newer on %s (it has Xray %s): run the install command there again", agentKCPVer, minKCPXray, s.Name, orDefault(s.XrayVer, "unknown"))
			}
			if b.Method == tunnelMethodHY {
				return fmt.Errorf("Hysteria 2 needs agent %s and Xray %s or newer on %s (it has Xray %s): run the install command there again", agentHYVer, minHYXray, s.Name, orDefault(s.XrayVer, "unknown"))
			}
			if b.Method == tunnelMethodGRE && !s.GREBusy && !versionLess(s.AgentVer, agentCarrierVer) {
				return fmt.Errorf("GRE now carries VLESS Encryption and needs Xray %s or newer on %s (it has Xray %s): run the install command there again", minKCPXray, s.Name, orDefault(s.XrayVer, "unknown"))
			}
			v := agentWGVer
			if isCarrier(b.Method) {
				v = agentCarrierVer
			}
			return fmt.Errorf("update the middle server first (agent %s or newer): run the install command again there", v)
		}
		if set := a.store.TunnelCfg; isCarrier(b.Method) {
			if !set.WGOn || set.WGVPort == 0 {
				return errors.New("this method lands on the WireGuard method's local inbound: set the UDP address in the Tunnels tab first")
			}
			if b.Method == tunnelMethodGRE && (s.PublicIP == "" || greNum(*s) == 0 || mainGREIP(set) == "") {
				return errors.New("GRE needs both servers' public IPs (this server's UDP address must be an IP)")
			}
			if b.Method == tunnelMethodSSH && s.SSHHost == "" {
				return errors.New("the middle server has not sent its SSH key yet: wait a few seconds")
			}
		}
		if b.Method == tunnelMethodHY && !a.store.TunnelCfg.HOn {
			return fmt.Errorf("Hysteria 2 is not ready on this server: it needs Xray %s or newer here (update Xray in Settings) and the UDP address in the Tunnels tab", minHYXray)
		}
		if b.Method == tunnelMethodDR && !a.store.TunnelCfg.DOn {
			return fmt.Errorf("the direct method is not ready on this server: it needs Xray %s or newer here (update Xray in Settings) and the UDP address in the Tunnels tab", minKCPXray)
		}
		if set := a.store.TunnelCfg; (b.Method == tunnelMethodWG && !set.WGOn) || (b.Method == tunnelMethodKCP && !set.KOn) {
			if b.Method == tunnelMethodKCP {
				return fmt.Errorf("mKCP is not ready on this server: it needs Xray %s or newer here (update Xray in Settings) and the UDP address in the Tunnels tab", minKCPXray)
			}
			return errors.New("WireGuard is not ready on this server: set the UDP address in the Tunnels tab")
		}
		old = *s
		var off []string
		for _, x := range s.Off {
			if x != b.Method {
				off = append(off, x)
			}
		}
		s.Off = off
		if s.PrevMethod == "" {
			s.PrevMethod = s.Method
		} else if s.PrevMethod == b.Method {
			s.PrevMethod = ""
		}
		s.Method, s.MethodErr = b.Method, ""
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	if old.ID != "" {
		if err := a.cfg.Mutate(func(root *OMap) error {
			if err := a.ensureTunnelSettings(root); err != nil {
				return err
			}
			return a.applyTunnelConfig(root)
		}); err != nil {
			_ = a.store.EditTunnels(func() error {
				if s := a.store.tunnelByID(id); s != nil {
					s.Method, s.PrevMethod = old.Method, old.PrevMethod
				}
				return nil
			})
			fail(w, 400, err)
			return
		}
		hub.Poke(id)
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// POST /api/tunnels/settings {port, xport}: choose each method's port on this
// server. Every new port is checked against the config and the system (TCP).
func (a *App) handleTunnelSettings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Port    int    `json:"port"`
		XPort   int    `json:"xport"`
		RPort   int    `json:"rport"`
		RTarget string `json:"rtarget"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		fail(w, 500, err)
		return
	}
	_, cur, _ := a.store.TunnelsCopy()
	panel, _ := strconv.Atoi(strings.TrimPrefix(portOf(a.store.Cfg.Listen), ":"))
	others := map[string]bool{}
	for _, v := range asArr(root.Get("inbounds")) {
		if x := asMap(v); x != nil && !isTunnelTag(asStr(x.Get("tag"))) {
			others[asStr(x.Get("port"))] = true
		}
	}
	grace := map[int]bool{}
	for _, g := range cur.Grace {
		if g.Until > time.Now().Unix() {
			grace[g.Port] = true
		}
	}
	pick := func(p, old int) int {
		if p == 0 {
			return old
		}
		return p
	}
	np, nx, nr := pick(b.Port, cur.Port), pick(b.XPort, cur.XPort), pick(b.RPort, cur.RPort)
	if err := tunnelPortsErr(cur, np, nx, nr, panel, others, grace); err != nil {
		fail(w, 400, err)
		return
	}
	nt := cur.RTarget
	if t := strings.TrimSpace(b.RTarget); t != "" {
		if !strings.Contains(t, ":") {
			t += ":443"
		}
		h, p, err := net.SplitHostPort(t)
		if err != nil || h == "" || p == "" || strings.ContainsAny(h, "/ ") {
			fail(w, 400, errors.New("REALITY target must look like www.example.com:443"))
			return
		}
		nt = t
	}
	if np == cur.Port && nx == cur.XPort && nr == cur.RPort && nt == cur.RTarget {
		writeJSONResp(w, 200, map[string]bool{"ok": true})
		return
	}
	set := func(c TunnelSettings) {
		_ = a.store.EditTunnels(func() error {
			t := &a.store.TunnelCfg
			t.Port, t.XPort, t.RPort, t.RTarget, t.Grace = c.Port, c.XPort, c.RPort, c.RTarget, c.Grace
			return nil
		})
	}
	servers, _, _ := a.store.TunnelsCopy()
	// a moved port keeps listening for a while so connected middle servers
	// can fetch their new config over it (no drop)
	ng := []tunnelGrace{}
	nowU := time.Now().Unix()
	moved := []string{}
	for _, c := range []struct {
		tag, m   string
		old, new int
	}{{tunnelTag, tunnelMethodWS, cur.Port, np}, {tunnelTagXH, tunnelMethodXHTTP, cur.XPort, nx}, {tunnelTagRT, tunnelMethodRT, cur.RPort, nr}} {
		if c.old != 0 && c.old != c.new && len(servers) > 0 {
			// a port another method takes over (a swap) cannot stay as grace
			if c.old != np && c.old != nx && c.old != nr {
				ng = append(ng, tunnelGrace{Tag: c.tag, Port: c.old, Until: time.Now().Add(graceFor).Unix()})
			}
			if usesMethod(servers, c.m) {
				moved = append(moved, c.m)
			}
		}
	}
	for _, g := range cur.Grace {
		if g.Until > nowU && g.Port != np && g.Port != nx && g.Port != nr {
			ng = append(ng, g)
		}
	}
	set(TunnelSettings{Port: np, XPort: nx, RPort: nr, RTarget: nt, Grace: ng})
	if len(servers) > 0 {
		if err := a.cfg.Mutate(func(root *OMap) error {
			if err := a.ensureTunnelSettings(root); err != nil {
				return err
			}
			return a.applyTunnelConfig(root)
		}); err != nil {
			set(cur)
			fail(w, 400, err)
			return
		}
		ids := []string{}
		for _, s := range servers {
			ids = append(ids, s.ID)
		}
		hub.PokeAll(ids)
		if len(ng) > 0 {
			a.graceLater()
		}
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "moved": moved})
}

// tunnelPortsErr checks the new WS, XHTTP and REALITY ports (np, nx, nr) of
// one save against the panel, the other inbounds, the UDP and direct methods
// and the system (TCP). The tunnel methods are compared by their NEW ports
// only, so two of them may swap ports in one save.
func tunnelPortsErr(cur TunnelSettings, np, nx, nr, panel int, others map[string]bool, grace map[int]bool) error {
	if (np != 0 && (np == nx || np == nr)) || (nx != 0 && nx == nr) {
		return errors.New("each tunnel method needs its own port")
	}
	check := func(name string, p, old int) error {
		if p == 0 || p == old {
			return nil
		}
		if p < 1 || p > 65535 {
			return fmt.Errorf("%s port %d is not valid", name, p)
		}
		if p == dedReserved {
			return fmt.Errorf("%s port %d is reserved for another service", name, p)
		}
		if p == panel {
			return fmt.Errorf("%s port %d is the panel's port", name, p)
		}
		if others[strconv.Itoa(p)] {
			return fmt.Errorf("%s port %d is used by another inbound", name, p)
		}
		if cur.WGPort != 0 && p == cur.WGPort {
			return fmt.Errorf("%s port %d is used by the dedicated WireGuard tunnel", name, p)
		}
		if cur.KPort != 0 && p == cur.KPort {
			return fmt.Errorf("%s port %d is used by the dedicated mKCP tunnel", name, p)
		}
		if cur.DPort != 0 && p == cur.DPort {
			return fmt.Errorf("%s port %d is used by the direct method", name, p)
		}
		// a port another tunnel method holds now is ours (a swap), not busy
		ours := p == cur.Port || p == cur.XPort || p == cur.RPort
		if !grace[p] && !ours && !portFreeTCP(p) {
			_, who := portHolder(p)
			return fmt.Errorf("%s port %d is busy on this server (held by %s)", name, p, who)
		}
		return nil
	}
	for _, c := range []struct {
		n      string
		p, old int
	}{{"WS", np, cur.Port}, {"XHTTP", nx, cur.XPort}, {"REALITY", nr, cur.RPort}} {
		if err := check(c.n, c.p, c.old); err != nil {
			return err
		}
	}
	return nil
}

// holdFor: how long a quiet heartbeat is held open. Agents from 0.6.3 wait up
// to 75 s, older ones only 45 s.
func holdFor(agentVer string) time.Duration {
	if versionLess(agentVer, "0.6.3") {
		return 25 * time.Second
	}
	return 55 * time.Second
}

// restartTunnel: a middle server that never reached this server starts over
// on another method, in place. Same card, same ID and inbounds; a fresh
// install command carries the new method (running it on the middle server
// reinstalls there in place). No need to delete and add the server again.
func (a *App) restartTunnel(w http.ResponseWriter, id, method, ip string) {
	if !isStartMethod(method) {
		fail(w, 400, errors.New("unsupported starting method"))
		return
	}
	ip = strings.TrimSpace(ip)
	var old TunnelServer
	err := a.store.EditTunnels(func() error {
		s := a.store.tunnelByID(id)
		if s == nil {
			return errors.New("middle server not found")
		}
		if s.LastSeen != 0 {
			return errors.New("this middle server has connected: switch its method from its cards")
		}
		old = *s
		addr := ""
		for _, c := range []string{ip, s.PublicIP, s.Host} {
			if x := net.ParseIP(c); x != nil && x.To4() != nil {
				addr = x.String()
				break
			}
		}
		host := s.Host
		if host == "" {
			host = orDefault(ip, addr)
		}
		switch method {
		case tunnelMethodGRE:
			if addr == "" {
				return errors.New("starting on GRE needs the middle server's public IPv4 address")
			}
		case tunnelMethodFRP, tunnelMethodBH, tunnelMethodSSH:
			if host == "" {
				return errors.New("starting on FRP, Backhaul or SSH needs the middle server's address (this server dials it)")
			}
		}
		if addr != "" {
			s.PublicIP = addr
		}
		s.Host = host
		if method == tunnelMethodSSH && s.SSHKeyStart == "" {
			k, p, err := newSSHHostKey()
			if err != nil {
				return err
			}
			s.SSHKeyStart, s.SSHHost = k, p
		}
		var off []string
		for _, x := range s.Off {
			if x != method {
				off = append(off, x)
			}
		}
		s.Off = off
		s.Method, s.PrevMethod, s.MethodErr = method, "", ""
		s.Join, s.JoinExp = randHex(16), time.Now().Add(joinTTL).Unix()
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	back := func() {
		_ = a.store.EditTunnels(func() error {
			if s := a.store.tunnelByID(id); s != nil {
				*s = old
			}
			return nil
		})
		_ = a.cfg.Mutate(a.applyTunnelConfig)
	}
	if err := a.cfg.Mutate(func(root *OMap) error {
		if err := a.ensureTunnelSettings(root); err != nil {
			return err
		}
		return a.applyTunnelConfig(root)
	}); err != nil {
		back()
		fail(w, 400, err)
		return
	}
	if method != tunnelMethodWS {
		cur, _, _ := a.store.TunnelsCopy()
		for _, x := range cur {
			if x.ID == id && orDefault(a.joinFor(x).Method, tunnelMethodWS) != method {
				back()
				fail(w, 400, errors.New(startNotReady(method)))
				return
			}
		}
	}
	speeds.forget(id)
	pokeCarriers()
	writeJSONResp(w, 200, map[string]any{"ok": true, "restart": true})
}
