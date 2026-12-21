package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBeatSniUseNoDeadlock(t *testing.T) {
	a, err := NewApp(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sniApp = a
	_ = a.store.EditTunnels(func() error {
		a.store.Tunnels = append(a.store.Tunnels, &TunnelServer{ID: "m1", Name: "m", Token: "tok"})
		return nil
	})
	done := make(chan struct{})
	go func() {
		r := httptest.NewRequest("POST", "/beat", strings.NewReader(`{"version":"0.24.1","sniUse":{"k":[10,20]}}`))
		r.Header.Set("X-Agent-Token", "tok")
		r.Header.Set("X-Agent-ID", "m1")
		a.handleBeat(httptest.NewRecorder(), r)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("handleBeat deadlocked")
	}
	a.store.All()
}
