package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// After the panel's port changes, middle servers still beat on the old
// address (Join.Panel in their agent.json) and would stay offline until they
// are installed again. So the panel keeps answering /api/agent/ on the old
// port, on 127.0.0.1 only, for prevListenFor; every heartbeat reply carries
// the current address (beatResp.Panel) and the agent follows it.

const prevListenFor = 7 * 24 * time.Hour

// prevPanelPort: the old panel port while it still answers middle servers, else 0.
func (a *App) prevPanelPort() int {
	c := a.store.Cfg
	if c.PrevListen == "" || time.Now().Unix() > c.PrevListenUntil {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimPrefix(portOf(c.PrevListen), ":"))
	if err != nil || p < 1 || p > 65535 || portOf(c.PrevListen) == portOf(c.Listen) {
		return 0
	}
	return p
}

// prevListenServe serves the agent API on 127.0.0.1:<old port> until the
// grace time ends. A port taken by something else since is left alone.
func (a *App) prevListenServe(h http.Handler, tc *tls.Config) {
	p := a.prevPanelPort()
	if p == 0 || !portFree(p) {
		return
	}
	base := strings.TrimSuffix(a.store.Cfg.BasePath, "/")
	only := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the agent API, and /sub/ for subscription mirrors on middle servers
		if !strings.HasPrefix(r.URL.Path, base+"/api/agent/") && !strings.HasPrefix(r.URL.Path, base+"/sub/") {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
	s := &http.Server{Addr: "127.0.0.1:" + strconv.Itoa(p), Handler: only,
		ReadHeaderTimeout: 10 * time.Second, TLSConfig: tc}
	go func() {
		var err error
		if tc != nil {
			err = s.ListenAndServeTLS("", "")
		} else {
			err = s.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Printf("old panel address 127.0.0.1:%d for middle servers: %v", p, err)
		}
	}()
	log.Printf("middle servers on the old panel port %d are told the new address", p)
	until := time.Unix(a.store.Cfg.PrevListenUntil, 0)
	time.AfterFunc(time.Until(until), func() { _ = s.Close() })
}

// localPanelURL: an address the agent may follow (the panel as seen through
// the tunnel, always on the main server's loopback).
func localPanelURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	return u.Hostname() == "127.0.0.1" && u.Port() != ""
}
