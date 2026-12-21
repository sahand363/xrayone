package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// A middle server that has connected cannot start over; one that never did
// is refused GRE without an address, and nothing about it changes.
func TestRestartTunnelGuards(t *testing.T) {
	a := testApp(t)
	_ = a.store.EditTunnels(func() error {
		a.store.Tunnels = append(a.store.Tunnels,
			&TunnelServer{ID: "on", Method: tunnelMethodWS, LastSeen: 1, Join: "j1"},
			&TunnelServer{ID: "new", Method: tunnelMethodWS, Join: "j2"})
		return nil
	})
	w := httptest.NewRecorder()
	a.restartTunnel(w, "on", tunnelMethodKCP, "")
	if w.Code != 400 || !strings.Contains(w.Body.String(), "has connected") {
		t.Fatalf("connected server: got %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.restartTunnel(w, "new", tunnelMethodGRE, "")
	if w.Code != 400 || !strings.Contains(w.Body.String(), "IPv4") {
		t.Fatalf("GRE without IP: got %d %s", w.Code, w.Body.String())
	}
	cur, _, _ := a.store.TunnelsCopy()
	for _, s := range cur {
		if s.ID == "new" && (s.Method != tunnelMethodWS || s.Join != "j2") {
			t.Fatalf("refused restart changed the server: %+v", s)
		}
	}
}
