package main

import (
	"errors"
	"fmt"
	"strings"
)

// Hysteria 2 tunnel method: the middle server dials this server's IP over
// QUIC (UDP) with Xray's own Hysteria 2 (no extra program).
//
//   - Every user connection is its own QUIC stream and UDP rides as QUIC
//     datagrams, so a lost packet only holds back its own stream (no
//     head-of-line blocking, no retransmission inside a TCP tunnel): the
//     UDP method for UDP configs (mKCP, WireGuard, Hysteria) of users.
//   - Congestion control BBR, run inside Xray (the kernel's BBR setting is
//     for TCP only and plays no part here).
//   - Salamander mask over every packet (key = HObfs): no QUIC header or
//     handshake on the wire to match, and packets without the key are
//     dropped before QUIC sees them.
//   - TLS 1.3 with this server's certificate (the middle server checks it by
//     the domain name) and a password per middle server (its UUID).

const (
	tunnelMethodHY = "hy2"
	tunnelTagHY    = "xo-tunnel-hy" // Hysteria 2 inbound (UDP)
	// inbound since Xray 26.3.27; finalmask quicParams the same release
	minHYXray = "26.3.27"
	// the agent only applies the config this server builds; 0.18.0 runs any
	// outbound (same as direct)
	agentHYVer = "0.18.0"
	// how long a quiet UDP flow inside the tunnel stays open (Xray: 2..600)
	hyUDPIdle = 60
)

// hyStream: the same on both ends, with the TLS part added per side.
func hyStream(obfs string, tls *OMap, auth string) *OMap {
	hs := om("version", 2, "udpIdleTimeout", hyUDPIdle)
	if auth != "" {
		hs.Set("auth", auth)
	}
	return om("network", "hysteria", "security", "tls", "tlsSettings", tls,
		"hysteriaSettings", hs,
		"finalmask", om("udp", []any{om("type", "salamander", "settings", om("password", obfs))},
			"quicParams", om("congestion", "bbr")))
}

// applyHysteria arms the Hysteria 2 inbound (pre-armed, like the other
// methods) when this server's Xray has it and middle servers have an
// address to dial. It returns the inbound tags to allow.
func (a *App) applyHysteria(root *OMap, servers []TunnelServer, dom, certFile, keyFile string) ([]any, error) {
	off := func() []any {
		removeInboundTag(root, tunnelTagHY)
		_ = a.store.EditTunnels(func() error { a.store.TunnelCfg.HOn = false; return nil })
		return nil
	}
	_, set, _ := a.store.TunnelsCopy()
	v := DetectCore().Version
	if len(servers) == 0 || set.WGHost == "" || v == "" || versionLess(v, minHYXray) {
		return off(), nil
	}
	if set.HObfs == "" {
		_ = a.store.EditTunnels(func() error {
			if a.store.TunnelCfg.HObfs == "" {
				a.store.TunnelCfg.HObfs = randHex(16)
			}
			return nil
		})
		_, set, _ = a.store.TunnelsCopy()
	}
	port, err := a.dedPort(root, set, tunnelTagHY, "Hysteria 2", tunnelMethodHY, servers, set.HPort, 0, func(p int) { a.store.TunnelCfg.HPort = p })
	if err != nil {
		return nil, err
	}
	var clients []any
	for _, s := range servers {
		clients = append(clients, om("auth", s.UUID, "email", "tunnel-"+s.ID, "level", 0))
	}
	ib := armInbound(root, tunnelTagHY, port)
	ib.Set("listen", "0.0.0.0")
	ib.Set("protocol", "hysteria")
	ib.Set("settings", om("version", 2, "clients", clients))
	ib.Set("streamSettings", hyStream(set.HObfs,
		om("serverName", dom, "alpn", []any{"h3"}, "certificates", []any{om("certificateFile", certFile, "keyFile", keyFile)}), ""))
	_ = a.store.EditTunnels(func() error { a.store.TunnelCfg.HOn = true; return nil })
	return []any{tunnelTagHY}, nil
}

// hyJoin fills j for the Hysteria 2 method; false when it is not ready here.
func hyJoin(j *joinInfo, set TunnelSettings, dom string) bool {
	if !set.HOn || set.HPort == 0 || set.HObfs == "" || set.WGHost == "" || dom == "" {
		return false
	}
	j.UHost, j.HPort, j.HObfs = set.WGHost, set.HPort, set.HObfs
	return true
}

// hyOutbound: how a middle server dials this server with Hysteria 2. It
// dials the IP (UDP never goes through a CDN) and checks the certificate by
// the domain name.
func hyOutbound(j joinInfo, tag string) []any {
	return []any{om("tag", tag, "protocol", "hysteria",
		"settings", om("version", 2, "address", j.UHost, "port", j.HPort),
		"streamSettings", hyStream(j.HObfs, om("serverName", j.Domain, "alpn", []any{"h3"}), j.UUID))}
}

func hyCapable(s TunnelServer) bool {
	return s.AgentVer != "" && !versionLess(s.AgentVer, agentHYVer) && s.XrayVer != "" && !versionLess(s.XrayVer, minHYXray)
}

// ---- Salamander obfs on a user's own Hysteria 2 inbound (0.29.2) ----
//
// Optional: the inbound form has an "obfs password" field; empty = off. Set,
// it adds finalmask udp {"type":"salamander","settings":{"password":X}} (the
// shape hyStream uses for the tunnel) and the share link gets
// obfs=salamander&obfs-password=X. Every client must use the same password.
// Other finalmask parts (quicParams, other udp masks) are kept as they are.

// minHYObfsXray: Salamander came to finalmask in Xray 26.1.31, the Hysteria 2
// inbound itself in 26.3.27, so an obfs inbound needs the later one.
const minHYObfsXray = minHYXray

// hyObfsOf returns the Salamander password of an inbound's stream ("" = off).
func hyObfsOf(ib *OMap) string {
	for _, v := range asArr(path(ib, "streamSettings", "finalmask", "udp")) {
		m := asMap(v)
		if m != nil && strings.EqualFold(asStr(m.Get("type")), "salamander") {
			return pathStr(m, "settings", "password")
		}
	}
	return ""
}

// setSalamander puts (pw != "") or removes (pw == "") the Salamander mask in
// stream.finalmask.udp, keeping every other mask and key and the mask's place.
func setSalamander(stream *OMap, pw string) {
	fm := asMap(stream.Get("finalmask"))
	if fm == nil {
		if pw == "" {
			return
		}
		fm = NewOMap()
		stream.Set("finalmask", fm)
	}
	item := om("type", "salamander", "settings", om("password", pw))
	udp := asArr(fm.Get("udp"))
	out := make([]any, 0, len(udp)+1)
	done := false
	for _, v := range udp {
		if m := asMap(v); m != nil && strings.EqualFold(asStr(m.Get("type")), "salamander") {
			if pw != "" && !done {
				s := asMap(m.Get("settings"))
				if s == nil {
					s = NewOMap()
					m.Set("settings", s)
				}
				s.Set("password", pw) // keeps packetSize etc.
				out = append(out, m)
				done = true
			}
			continue
		}
		out = append(out, v)
	}
	if pw != "" && !done {
		out = append([]any{item}, out...)
	}
	if len(out) > 0 {
		fm.Set("udp", out)
	} else {
		fm.Delete("udp")
	}
	if len(fm.keys) == 0 {
		stream.Delete("finalmask")
	}
}

// checkHyObfs validates a Salamander password and the Xray version.
func checkHyObfs(pw string) error {
	if pw == "" {
		return nil
	}
	if len(pw) < 4 || len(pw) > 128 {
		return errors.New("obfs password: use 4 to 128 characters")
	}
	for _, r := range pw {
		if r <= ' ' || r > '~' {
			return errors.New("obfs password: use letters, digits and symbols only (no spaces)")
		}
	}
	if v := DetectCore().Version; v != "" && versionLess(v, minHYObfsXray) {
		return fmt.Errorf("Hysteria2 obfs (Salamander) needs Xray %s or newer; this server has %s (update Xray in Settings) or leave the obfs password empty", minHYObfsXray, v)
	}
	return nil
}
