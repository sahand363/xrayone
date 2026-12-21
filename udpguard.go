package main

// Dead UDP guard. A user's UDP config (mKCP, WireGuard, Hysteria …) reached
// through a tunnel arrives here as a UDP socket of Xray's direct outbound on
// lo: 127.0.0.1:E → 127.0.0.1:P, P being the user inbound's port. When the
// user goes away without closing (phone sleeps, network changes), the
// inbound may keep sending to E (keepalives, retransmissions) and every
// packet goes back through the tunnel to the middle server, for nothing.
//
// Every guardEvery this server listens on lo for guardSample, with a kernel
// filter that passes only UDP, and counts each flow's packets both ways. A
// live flow always has packets from E (data or acks). A flow seen guardDead
// times in a row with packets only from P to E is dead: its socket on E is
// closed (ss -K), which ends the tunnel connection that carried it. Nothing
// else is touched, and a flow is only judged on what it does, so about five
// minutes pass before one is closed.

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	guardEvery  = 2 * time.Minute
	guardSample = 5 * time.Second
	guardDead   = 3 // one-way samples in a row
)

type flowKey struct{ P, E int } // inbound port, the direct outbound's port

type guardKill struct {
	Port int    `json:"port"`
	Peer int    `json:"peer"`
	At   int64  `json:"at"`
	Err  string `json:"err,omitempty"`
}

type udpGuard struct {
	mu     sync.Mutex
	streak map[flowKey]int
	// flows already closed: the inbound may keep sending to the closed port
	// (mKCP retransmits until Xray restarts), which costs no tunnel traffic
	// any more; they are not counted or closed again
	gone   map[flowKey]bool
	Ports  []int       `json:"ports"` // watched inbound ports
	Flows  int         `json:"flows"` // flows seen in the last sample
	OneWay int         `json:"oneWay"`
	Closed int         `json:"closed"` // since the panel started
	Last   []guardKill `json:"last"`
	RunAt  int64       `json:"runAt"`
	Err    string      `json:"err,omitempty"`
}

var guard = &udpGuard{streak: map[flowKey]int{}, gone: map[flowKey]bool{}}

func (a *App) udpGuardLoop() {
	time.Sleep(30 * time.Second)
	_, _ = run(5*time.Second, "modprobe", "udp_diag") // ss -K on UDP sockets
	for {
		a.udpGuardRound()
		time.Sleep(guardEvery)
	}
}

// guardPorts: the local ports of the inbounds that middle servers reach.
func (a *App) guardPorts() map[int]bool {
	servers, _, tmap := a.store.TunnelsCopy()
	ports := map[int]bool{}
	if len(servers) == 0 {
		return ports
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		return ports
	}
	for i, v := range asArr(root.Get("inbounds")) {
		x := asMap(v)
		if x == nil || isTunnelTag(asStr(x.Get("tag"))) || len(tmap[inboundID(x, i)]) == 0 {
			continue
		}
		if h, p := targetOf(x); p > 0 && strings.HasPrefix(h, "127.") {
			ports[p] = true
		}
	}
	return ports
}

func (a *App) udpGuardRound() {
	ports := a.guardPorts()
	g := guard
	if len(ports) == 0 {
		g.mu.Lock()
		g.streak, g.Ports, g.Flows, g.OneWay, g.RunAt, g.Err = map[flowKey]int{}, nil, 0, 0, time.Now().Unix(), ""
		g.mu.Unlock()
		return
	}
	up, down, err := sampleLo(ports, guardSample)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.RunAt, g.Ports = time.Now().Unix(), intKeysSorted(ports)
	if err != nil {
		g.Err = err.Error()
		return
	}
	g.Err = ""
	next := map[flowKey]int{}
	oneWay := 0
	var dead []flowKey
	for k, n := range down {
		if n == 0 || up[k] > 0 || g.gone[k] {
			continue
		}
		oneWay++
		next[k] = g.streak[k] + 1
		if next[k] >= guardDead {
			dead = append(dead, k)
		}
	}
	flows := map[flowKey]bool{}
	for k := range up {
		flows[k] = true
	}
	for k := range down {
		flows[k] = true
	}
	for k := range g.gone {
		if down[k] == 0 {
			delete(g.gone, k) // the inbound gave up on it
		}
	}
	g.Flows, g.OneWay, g.streak = len(flows), oneWay, next
	for _, k := range dead {
		delete(g.streak, k)
		if g.gone[k] {
			continue
		}
		kill := guardKill{Port: k.P, Peer: k.E, At: time.Now().Unix()}
		existed, err := closeUDP(k)
		if err != nil {
			kill.Err = err.Error()
		} else {
			g.gone[k] = true
			if !existed {
				continue // nobody holds that port: nothing goes into the tunnel
			}
			g.Closed++
		}
		log.Printf("udp guard: flow 127.0.0.1:%d → inbound port %d sent nothing for %d checks: closed %s", k.E, k.P, guardDead, orDefault(kill.Err, "ok"))
		g.Last = append([]guardKill{kill}, g.Last...)
		if len(g.Last) > 10 {
			g.Last = g.Last[:10]
		}
	}
}

// closeUDP closes the direct outbound's socket of a flow. Xray opens it
// unconnected on [::]:E, so it is found by its port, and only when that port
// belongs to Xray alone.
func closeUDP(k flowKey) (existed bool, err error) {
	f := "sport = :" + strconv.Itoa(k.E)
	out, err := run(10*time.Second, "ss", "-u", "-a", "-n", "-H", "-p", f)
	if err != nil {
		return false, fmt.Errorf("ss: %s", trimTo(strings.TrimSpace(out), 200))
	}
	if strings.TrimSpace(out) == "" {
		return false, nil // already gone
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.Contains(l, `(("xray",`) {
			return true, fmt.Errorf("port %d is not Xray's alone; left open", k.E)
		}
	}
	if out, err := run(10*time.Second, "ss", "-K", "-u", "-a", "-n", "-H", f); err != nil {
		return true, fmt.Errorf("ss -K: %s", trimTo(strings.TrimSpace(out), 200))
	}
	return true, nil
}

// sampleLo counts UDP packets on lo for d. up: from E to an inbound port P
// (the user's side still talks), down: from P to E.
func sampleLo(ports map[int]bool, d time.Duration) (up, down map[flowKey]int, err error) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return nil, nil, err
	}
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, nil, fmt.Errorf("packet socket: %v", err)
	}
	defer unix.Close(fd)
	// kernel filter: incoming copies only (lo shows each packet twice),
	// IPv4, UDP; keep the first 64 bytes
	prog := []unix.SockFilter{
		{Code: 0x20, K: 0xfffff004},          // ld  pkttype
		{Code: 0x15, Jt: 5, Jf: 0, K: 4},     // jeq PACKET_OUTGOING → drop
		{Code: 0x28, K: 12},                  // ldh ethertype
		{Code: 0x15, Jt: 0, Jf: 3, K: 0x800}, // jne IPv4 → drop
		{Code: 0x30, K: 23},                  // ldb ip proto
		{Code: 0x15, Jt: 0, Jf: 1, K: 17},    // jne UDP → drop
		{Code: 0x06, K: 64},                  // ret 64
		{Code: 0x06, K: 0},                   // ret 0
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err != nil {
		return nil, nil, fmt.Errorf("filter: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: lo.Index}); err != nil {
		return nil, nil, fmt.Errorf("bind lo: %v", err)
	}
	tv := unix.Timeval{Usec: 200000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	up, down = map[flowKey]int{}, map[flowKey]int{}
	buf := make([]byte, 128)
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil || n < 14+20+8 {
			continue
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue // packets that came before the filter was on
		}
		b := buf[:n]
		if binary.BigEndian.Uint16(b[12:14]) != 0x0800 || b[23] != 17 {
			continue
		}
		ihl := int(b[14]&0x0f) * 4
		if ihl < 20 || n < 14+ihl+4 || b[26] != 127 || b[30] != 127 { // 127.x.x.x on both ends
			continue
		}
		sp := int(binary.BigEndian.Uint16(b[14+ihl:]))
		dp := int(binary.BigEndian.Uint16(b[14+ihl+2:]))
		switch {
		case ports[dp] && !ports[sp]:
			up[flowKey{dp, sp}]++
		case ports[sp] && !ports[dp]:
			down[flowKey{sp, dp}]++
		}
	}
	return up, down, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func intKeysSorted(m map[int]bool) []int {
	l := make([]int, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Ints(l)
	return l
}

// GET /api/udpguard: what the guard saw last and what it closed.
func (a *App) handleUDPGuard(w http.ResponseWriter, r *http.Request) {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	writeJSONResp(w, 200, map[string]any{"ports": guard.Ports, "flows": guard.Flows, "oneWay": guard.OneWay, "closed": guard.Closed,
		"last": guard.Last, "runAt": guard.RunAt, "err": guard.Err, "every": int(guardEvery.Seconds()), "dead": guardDead})
}
