package main

import (
	"fmt"
	"net"
	"strconv"
	"testing"
)

func testApp(t *testing.T) *App {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &App{store: st}
}

func busyPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

// A pre-armed method whose saved port is taken moves to a free port when no
// middle server is on it, instead of failing every tunnel change.
func TestArmPortMovesWhenUnused(t *testing.T) {
	a := testApp(t)
	root := NewOMap()
	root.Set("inbounds", []any{})
	p := busyPort(t)
	saved := 0
	got, err := a.armPort(root, "XHTTP", tunnelMethodXHTTP, []TunnelServer{{Method: tunnelMethodKCP}}, p,
		func(n int) { saved = n }, tunnelTagXH, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == p || got == 0 || saved != got {
		t.Fatalf("port not moved: got %d saved %d busy %d", got, saved, p)
	}
}

// The same busy port is a hard error while a middle server uses the method.
func TestArmPortErrorsWhenActive(t *testing.T) {
	a := testApp(t)
	root := NewOMap()
	root.Set("inbounds", []any{})
	p := busyPort(t)
	_, err := a.armPort(root, "XHTTP", tunnelMethodXHTTP, []TunnelServer{{Method: tunnelMethodXHTTP}}, p,
		func(int) {}, tunnelTagXH, nil)
	if err == nil {
		t.Fatal("expected an error for a busy port of a method in use")
	}
}

// A port held by our own tunnel inbound is kept.
func TestArmPortKeepsOwn(t *testing.T) {
	a := testApp(t)
	root := NewOMap()
	p := busyPort(t)
	root.Set("inbounds", []any{om("tag", tunnelTagXH, "port", strconv.Itoa(p))})
	got, err := a.armPort(root, "XHTTP", tunnelMethodXHTTP, nil, p, func(int) {}, tunnelTagXH, nil)
	if err != nil || got != p {
		t.Fatalf("own port not kept: got %d err %v", got, err)
	}
}

// WS and XHTTP swap ports in one save: both ports are busy (held by our own
// inbounds), yet the swap is allowed; two methods on one port are not.
func TestTunnelPortsSwap(t *testing.T) {
	p1, p2 := busyPort(t), busyPort(t)
	cur := TunnelSettings{Port: p1, XPort: p2}
	if err := tunnelPortsErr(cur, p2, p1, 0, 0, map[string]bool{}, nil); err != nil {
		t.Fatalf("swap refused: %v", err)
	}
	if err := tunnelPortsErr(cur, p2, p2, 0, 0, map[string]bool{}, nil); err == nil {
		t.Fatal("two methods on one port accepted")
	}
	// WS onto XHTTP's port while XHTTP keeps it
	if err := tunnelPortsErr(cur, p2, 0, 0, 0, map[string]bool{}, nil); err != nil {
		t.Fatalf("unexpected error with nx=0: %v", err)
	}
	if err := tunnelPortsErr(cur, p2, p2, 0, 0, map[string]bool{}, nil); err == nil {
		t.Fatal("WS on XHTTP's unchanged port accepted")
	}
	other := busyPort(t)
	if err := tunnelPortsErr(cur, other, 0, 0, 0, map[string]bool{}, nil); err == nil {
		t.Fatal("a port held by another program accepted")
	}
	if err := tunnelPortsErr(cur, 0, 0, 0, 0, map[string]bool{"443": true}, nil); err != nil {
		t.Fatalf("no change: %v", err)
	}
	if err := tunnelPortsErr(TunnelSettings{}, 443, 0, 0, 0, map[string]bool{"443": true}, nil); err == nil {
		t.Fatal("a port of another inbound accepted")
	}
}

// In a swap the WS inbound already moved onto XHTTP's old port; XHTTP's new
// port (WS's old one, still busy) is kept, not moved away.
func TestArmPortSwap(t *testing.T) {
	a := testApp(t)
	p1, p2 := busyPort(t), busyPort(t)
	root := NewOMap()
	root.Set("inbounds", []any{om("tag", tunnelTag, "port", p1), om("tag", tunnelTagXH, "port", p2)})
	held := swapPorts(root)
	findIb := func(tag string) *OMap { ib, _ := findInbound(root, tag); return ib }
	findIb(tunnelTag).Set("port", p2) // WS takes XHTTP's port
	got, err := a.armPort(root, "XHTTP", tunnelMethodXHTTP, []TunnelServer{{Method: tunnelMethodXHTTP}}, p1,
		func(int) {}, tunnelTagXH, held, p2)
	if err != nil || got != p1 {
		t.Fatalf("swapped port not kept: got %d err %v", got, err)
	}
	// a held port that is a skip (another method's new port) is not taken
	findIb(tunnelTagXH).Set("port", p1)
	_, err = a.armPort(root, "XHTTP", tunnelMethodXHTTP, []TunnelServer{{Method: tunnelMethodXHTTP}}, p2,
		func(int) {}, tunnelTagXH, held, p2)
	if err == nil {
		t.Fatal("held port of another method taken")
	}
}

func TestPortFreeTCPUDP(t *testing.T) {
	tp := busyPort(t)
	if portFreeTCP(tp) || portFree(tp) {
		t.Fatalf("TCP port %d reported free", tp)
	}
	u, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	up := u.LocalAddr().(*net.UDPAddr).Port
	if portFreeUDP(up) || portFree(up) {
		t.Fatalf("UDP port %d reported free", up)
	}
	// each check sees only its own protocol (the other side may happen to be
	// taken by chance, so only check when it is really free)
	if l, err := net.ListenPacket("udp", fmt.Sprintf(":%d", tp)); err == nil {
		l.Close()
		if !portFreeUDP(tp) {
			t.Fatalf("UDP check saw the TCP listener on %d", tp)
		}
	}
	if l, err := net.Listen("tcp", fmt.Sprintf(":%d", up)); err == nil {
		l.Close()
		if !portFreeTCP(up) {
			t.Fatalf("TCP check saw the UDP socket on %d", up)
		}
	}
}
