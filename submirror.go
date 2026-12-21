package main

// Subscription mirror (0.23.0).
//
// A middle server inside the country can serve the subscription links of the
// main panel under its own domain: `https://sub.example.ir:2096/sub/<token>`.
// The agent opens a small HTTPS listener that answers only /sub/<token>, and
// fetches each answer from the panel through the tunnel, so the panel's own
// domain or IP being filtered does not matter. The last good answer of each
// link is kept, and served while the tunnel is down.
//
// Set it up from the middle server's SSH menu (`xray-one`, option 6): it asks
// for the domain and port, gets a Let's Encrypt certificate, and the panel
// learns the mirror address from the next heartbeat.
//
// The panel side can also open a listener that answers only /sub/ (for a
// Cloudflare proxied subdomain): Settings → subListen, subCFOnly.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const subMirrorDefPort = 2096

// headers carried from the panel's answer to the app or browser
var subPassHeaders = []string{"Content-Type", "Cache-Control", "Content-Security-Policy", "Profile-Title",
	"Profile-Update-Interval", "Subscription-Userinfo", "XO-Unblock", "XO-Unblock-Hours", "XO-Subs"}

var subTokRe = regexp.MustCompile(`^[A-Za-z0-9_-]{6,128}$`)

// one certificate request at a time on this server (port 80)
var certMu sync.Mutex

// subMirrorURL: the mirror's own base address ("" when off).
func subMirrorURL(st agentState) string {
	if st.SubDomain == "" {
		return ""
	}
	p := st.SubPort
	if p == 0 {
		p = subMirrorDefPort
	}
	if p == 443 {
		return "https://" + st.SubDomain
	}
	return "https://" + st.SubDomain + ":" + strconv.Itoa(p)
}

func subCertFiles(d string) (string, string) {
	dir := filepath.Join(agentDir, "certs", d)
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
}

// certExpiry reads the end date of a PEM certificate file (0 when unreadable).
func certEnd(f string) int64 {
	b, err := os.ReadFile(f)
	if err != nil {
		return 0
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return 0
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return 0
	}
	return c.NotAfter.Unix()
}

// ---------- the agent's mirror ----------

type subCached struct {
	hdr  http.Header
	body []byte
	at   time.Time
}

type subMirror struct {
	st      agentState
	clients []*http.Client // forward path, then reverse path
	mu      sync.Mutex
	cache   map[string]subCached
	hits    map[string][]time.Time // remote IP -> recent requests
	bad     map[string]int         // remote IP -> unknown tokens this hour
	badAt   time.Time
}

const (
	subCacheKeep = 14 * 24 * time.Hour
	subPerMin    = 30
	subBadMax    = 20
)

// startSubMirror runs the mirror for the life of the agent; it returns at
// once when no domain is set.
func startSubMirror(st agentState, clients ...*http.Client) {
	if st.SubDomain == "" {
		return
	}
	m := &subMirror{st: st, clients: clients, cache: map[string]subCached{}, hits: map[string][]time.Time{}, bad: map[string]int{}}
	go m.renewLoop()
	go func() {
		for {
			err := m.serve()
			fmt.Println("subscription mirror:", err)
			time.Sleep(30 * time.Second)
		}
	}()
}

func (m *subMirror) serve() error {
	cf, kf := subCertFiles(m.st.SubDomain)
	if _, err := os.Stat(cf); err != nil {
		return fmt.Errorf("no certificate for %s yet (run `xray-one`, option 6)", m.st.SubDomain)
	}
	port := m.st.SubPort
	if port == 0 {
		port = subMirrorDefPort
	}
	r := &certReloader{certFile: cf, keyFile: kf}
	srv := &http.Server{Addr: ":" + strconv.Itoa(port), Handler: m, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{GetCertificate: r.Get, MinVersion: tls.VersionTLS12},
		ErrorLog:  log.New(io.Discard, "", 0)}
	fmt.Println("subscription mirror on", subMirrorURL(m.st))
	return srv.ListenAndServeTLS("", "")
}

// renewLoop renews the mirror's certificate 30 days before it runs out.
func (m *subMirror) renewLoop() {
	for {
		cf, _ := subCertFiles(m.st.SubDomain)
		if exp := certEnd(cf); exp > 0 && time.Until(time.Unix(exp, 0)) < 30*24*time.Hour {
			if _, err := obtainCertAgent(m.st.SubDomain); err != nil {
				fmt.Println("subscription mirror certificate:", err)
			}
		}
		time.Sleep(12 * time.Hour)
	}
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// allow: at most subPerMin requests a minute per address, and an address
// that asked for many unknown links is turned away for the hour.
func (m *subMirror) allow(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if now.Sub(m.badAt) > time.Hour {
		m.bad, m.badAt = map[string]int{}, now
	}
	if m.bad[ip] >= subBadMax {
		return false
	}
	l := m.hits[ip]
	k := 0
	for _, t := range l {
		if now.Sub(t) < time.Minute {
			l[k] = t
			k++
		}
	}
	l = l[:k]
	if len(l) >= subPerMin {
		m.hits[ip] = l
		return false
	}
	m.hits[ip] = append(l, now)
	if len(m.hits) > 5000 { // forget idle addresses
		for a, v := range m.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > time.Minute {
				delete(m.hits, a)
			}
		}
	}
	return true
}

func (m *subMirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	tok, ok := strings.CutPrefix(r.URL.Path, "/sub/")
	if r.Method != http.MethodGet || !ok || !subTokRe.MatchString(tok) {
		http.NotFound(w, r)
		return
	}
	ip := remoteIP(r)
	if !m.allow(ip) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	page := wantsSubPage(r)
	key := tok
	if page {
		key += "#page"
	}
	v6 := r.URL.Query().Get("v6") == "1"
	if v6 {
		key += "#v6"
	}
	q := url.Values{}
	if v6 {
		q.Set("v6", "1")
	}
	if page {
		q.Set("page", "1")
	} else {
		q.Set("raw", "1")
	}
	target := strings.TrimSuffix(m.st.Join.Panel, "/") + "/sub/" + tok + "?" + q.Encode()
	var lastErr error
	for _, c := range m.clients {
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		req.Header.Set("User-Agent", r.UserAgent())
		req.Header.Set("Accept", r.Header.Get("Accept"))
		req.Header.Set("Accept-Language", r.Header.Get("Accept-Language"))
		req.Header.Set("X-Agent-ID", m.st.Join.ID)
		req.Header.Set("X-Agent-Token", orDefault(m.st.Token, m.st.Join.Join))
		req.Header.Set("X-XO-Mirror", subMirrorURL(m.st))
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		switch {
		case resp.StatusCode == http.StatusNotFound:
			m.mu.Lock()
			m.bad[ip]++
			delete(m.cache, tok)
			delete(m.cache, tok+"#page")
			m.mu.Unlock()
			http.NotFound(w, r)
			return
		case resp.StatusCode != http.StatusOK:
			lastErr = fmt.Errorf("panel answered %d", resp.StatusCode)
			continue
		}
		h := http.Header{}
		for _, k := range subPassHeaders {
			if v := resp.Header.Get(k); v != "" {
				h.Set(k, v)
			}
		}
		m.mu.Lock()
		m.cache[key] = subCached{hdr: h, body: body, at: time.Now()}
		m.mu.Unlock()
		m.write(w, h, body)
		return
	}
	m.mu.Lock()
	c, ok := m.cache[key]
	m.mu.Unlock()
	if ok && time.Since(c.at) < subCacheKeep {
		m.write(w, c.hdr, c.body)
		return
	}
	fmt.Println("subscription mirror: panel unreachable:", lastErr)
	http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
}

func (m *subMirror) write(w http.ResponseWriter, h http.Header, body []byte) {
	for k, v := range h {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = io.Copy(w, bytes.NewReader(body))
}

// ---------- SSH menu (middle server) ----------

// agentSubMenu: menu option 6, turn the mirror on (domain + certificate) or off.
func agentSubMenu() {
	insts := agentInsts()
	if len(insts) == 0 {
		fmt.Println("Connect to a main server first (option 1).")
		return
	}
	setAgentInst(insts[0])
	st, err := loadAgent()
	if err != nil {
		fmt.Println("Error:", err)
		return
	}
	if st.SubDomain != "" {
		fmt.Println("Subscription mirror now:", subMirrorURL(st)+"/sub/…")
		cf, _ := subCertFiles(st.SubDomain)
		if exp := certEnd(cf); exp > 0 {
			fmt.Println("Certificate valid until", time.Unix(exp, 0).Format("2006-01-02"))
		}
	} else {
		fmt.Println("Subscription mirror: off.")
		fmt.Println("Clients load their subscription from this server's domain; it is fetched from")
		fmt.Println("the main panel through the tunnel. Point an A record (DNS only, not proxied)")
		fmt.Println("for a subdomain to this server's IP first. Port 80 must be open for Let's Encrypt.")
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ask("Domain (example sub.example.ir; \"off\" turns it off; Enter keeps it): "))), ".")
	switch {
	case d == "":
		return
	case d == "off":
		st.SubDomain, st.SubPort = "", 0
		if err := saveAgent(st); err != nil {
			fmt.Println("Error:", err)
			return
		}
		_, _ = run(30*time.Second, "systemctl", "restart", agentUnit)
		fmt.Println("Subscription mirror turned off.")
		return
	case !hostRe.MatchString(d):
		fmt.Println("This does not look like a domain.")
		return
	}
	port := st.SubPort
	if port == 0 {
		port = subMirrorDefPort
	}
	if s := strings.TrimSpace(ask(fmt.Sprintf("HTTPS port [%d]: ", port))); s != "" {
		p, err := strconv.Atoi(s)
		if err != nil || p < 1 || p > 65535 || p == 80 {
			fmt.Println("Not a usable port.")
			return
		}
		port = p
	}
	if (d != st.SubDomain || port != st.SubPort) && !portFree(port) {
		u, n := portHolder(port)
		fmt.Printf("Port %d is in use here (%s). Pick another one.\n", port, orDefault(u, orDefault(n, "another program")))
		return
	}
	if err := subCheckDNS(d); err != nil {
		fmt.Println(err)
		return
	}
	cf, _ := subCertFiles(d)
	if time.Until(time.Unix(certEnd(cf), 0)) < 30*24*time.Hour {
		fmt.Println("Requesting a Let's Encrypt certificate for", d, "...")
		// the agent's own unblocker entry may hold port 80: pause the agent
		// for the minute it takes (it is restarted below either way)
		if !portFree(80) {
			if u, _ := portHolder(80); u == agentUnit || strings.HasPrefix(u, agentUnit) {
				_, _ = run(30*time.Second, "systemctl", "stop", agentUnit)
				defer run(30*time.Second, "systemctl", "start", agentUnit)
				for i := 0; i < 30 && !portFree(80); i++ {
					time.Sleep(200 * time.Millisecond)
				}
			}
		}
		if _, err := obtainCertAgent(d); err != nil {
			fmt.Println("Certificate failed:", err)
			return
		}
	}
	st.SubDomain, st.SubPort = d, port
	if err := saveAgent(st); err != nil {
		fmt.Println("Error:", err)
		return
	}
	_, _ = run(30*time.Second, "systemctl", "restart", agentUnit)
	fmt.Println("Done. Subscription links on this server:")
	fmt.Println("  " + subMirrorURL(st) + "/sub/<token>")
	fmt.Println("The panel shows this address after the next heartbeat. Open the port in the firewall if one runs.")
}

// subCheckDNS: the domain resolves to one of this server's addresses.
func subCheckDNS(d string) error {
	ips, err := net.LookupHost(d)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("%s is not in DNS yet: add an A record to this server's IP and try again in a few minutes", d)
	}
	mine := map[string]bool{}
	if v := publicIP(); v != "" {
		mine[v] = true
	}
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				mine[n.IP.String()] = true
			}
		}
	}
	for _, ip := range ips {
		if mine[ip] {
			return nil
		}
	}
	return fmt.Errorf("%s points to %s, not to this server: fix the A record (and turn the Cloudflare proxy off for it)", d, strings.Join(ips, ", "))
}

// ---------- panel side ----------

// subMirrorBase: the base address for a request a middle server's mirror
// forwarded (the agent is checked); "" for every other request.
func (a *App) subMirrorBase(r *http.Request) string {
	m := r.Header.Get("X-XO-Mirror")
	if m == "" || !a.agentOK(r) {
		return ""
	}
	u, err := url.Parse(m)
	if err != nil || u.Scheme != "https" || !hostRe.MatchString(u.Hostname()) {
		return ""
	}
	return strings.TrimRight(m, "/")
}

// subMirrors: every subscription address besides the main one: the middle
// servers' mirrors and the Cloudflare listener.
func (a *App) subMirrors() []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimRight(strings.TrimSpace(s), "/")
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(a.store.Cfg.SubBase)
	servers, _, _ := a.store.TunnelsCopy()
	for _, s := range servers {
		if !s.Pending {
			add(s.SubURL)
		}
	}
	for _, s := range strings.Split(a.store.Cfg.SubExtra, ",") {
		add(s)
	}
	if len(out) > 0 && out[0] == strings.TrimRight(a.store.Cfg.SubBase, "/") {
		out = out[1:]
	}
	return out
}

// subAuto: the mirrors the middle servers reported.
func (a *App) subAuto() []string {
	var out []string
	servers, _, _ := a.store.TunnelsCopy()
	for _, s := range servers {
		if !s.Pending && s.SubURL != "" {
			out = append(out, s.SubURL)
		}
	}
	return out
}

// noteSubMirror records the mirror address a heartbeat reported; the first
// one becomes the main subscription address when none is set.
func (a *App) noteSubMirror(s *TunnelServer, u string) {
	if u != "" {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" || !hostRe.MatchString(p.Hostname()) {
			u = ""
		}
	}
	s.SubURL = u
	if u != "" && a.store.Cfg.SubBase == "" {
		// called with the store locked: save once it is free
		go func() {
			a.store.mu.Lock()
			set := a.store.Cfg.SubBase == ""
			if set {
				a.store.Cfg.SubBase = u
			}
			a.store.mu.Unlock()
			if set {
				_ = a.store.SaveCfg()
			}
		}()
	}
}

// ---------- Cloudflare listener on the panel ----------

// Cloudflare's published ranges (https://www.cloudflare.com/ips/).
var cfRanges = func() []*net.IPNet {
	var out []*net.IPNet
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
		"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
		"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
		"2a06:98c0::/29", "2c0f:f248::/32"} {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func fromCloudflare(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range cfRanges {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// subOnlyHandler answers /sub/{token} and nothing else.
func (a *App) subOnlyHandler(cfOnly bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sub/{token}", func(w http.ResponseWriter, r *http.Request) {
		if cfOnly && !fromCloudflare(remoteIP(r)) {
			http.NotFound(w, r)
			return
		}
		r.Header.Del("X-XO-Mirror")
		a.handleSub(w, r.WithContext(withSubOnly(r.Context())))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		http.NotFound(w, r)
	})
	return mux
}

type subOnlyKey struct{}

func withSubOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, subOnlyKey{}, true)
}

func isSubOnly(r *http.Request) bool { v, _ := r.Context().Value(subOnlyKey{}).(bool); return v }

// subLinkHost: the server address written into a subscription's configs.
// Behind the Cloudflare listener the request's Host is the proxied name,
// never a server address.
func (a *App) subLinkHost(r *http.Request) string {
	// a mirror's request reaches us on 127.0.0.1 through the tunnel
	if isSubOnly(r) || a.subMirrorBase(r) != "" {
		if h := a.store.Cfg.PublicHost; h != "" {
			return h
		}
		return a.store.Cfg.Domain
	}
	return a.host(r)
}

// subBaseFor: the subscription address the person asked through.
func (a *App) subBaseFor(r *http.Request) string {
	if m := a.subMirrorBase(r); m != "" {
		return m
	}
	if isSubOnly(r) && hostRe.MatchString(strings.ToLower(hostOnly(r.Host))) {
		return "https://" + r.Host
	}
	return ""
}

func hostOnly(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		return x
	}
	return h
}

// the panel's subscription-only listener; subListenApply (re)starts it
// with the current settings.
var subLn struct {
	mu  sync.Mutex
	srv *http.Server
}

func (a *App) subListenApply() {
	subLn.mu.Lock()
	defer subLn.mu.Unlock()
	if subLn.srv != nil {
		_ = subLn.srv.Close()
		subLn.srv = nil
	}
	c := a.store.Cfg
	if c.SubListen == "" {
		return
	}
	if c.CertFile == "" || c.KeyFile == "" {
		log.Printf("subscription listener %s: the panel has no certificate", c.SubListen)
		return
	}
	r := &certReloader{certFile: c.CertFile, keyFile: c.KeyFile}
	srv := &http.Server{Addr: c.SubListen, Handler: a.subOnlyHandler(c.SubCFOnly), ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{GetCertificate: r.Get, MinVersion: tls.VersionTLS12}, ErrorLog: log.New(io.Discard, "", 0)}
	subLn.srv = srv
	log.Printf("subscription-only listener on %s (Cloudflare only: %v)", c.SubListen, c.SubCFOnly)
	go func() {
		for {
			err := srv.ListenAndServeTLS("", "")
			if errors.Is(err, http.ErrServerClosed) {
				return
			}
			log.Printf("subscription listener: %v", err)
			time.Sleep(30 * time.Second)
			subLn.mu.Lock()
			cur := subLn.srv == srv
			subLn.mu.Unlock()
			if !cur {
				return
			}
		}
	}()
}

// subAllURLs: every address a subscription loads from, the main one first.
func (a *App) subAllURLs(tok string) []string {
	out := []string{a.subPublicURL(tok)}
	for _, b := range a.subMirrors() {
		out = append(out, b+"/sub/"+tok)
	}
	return out
}
