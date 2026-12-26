package main

import (
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

//go:embed web
var webFS embed.FS

type App struct {
	store   *Store
	cfg     *ConfigStore
	job     *Job
	sessMu  sync.Mutex
	sess    map[string]time.Time
	fails   map[string][]time.Time
	tls     bool
	traffic *trafficLog
	usage   *usageLog
}

func NewApp(dir string) (*App, error) {
	st, err := OpenStore(dir)
	if err != nil {
		return nil, err
	}
	a := &App{store: st, traffic: openTrafficLog(dir), usage: openUsageLog(dir), cfg: &ConfigStore{backupDir: filepath.Join(dir, "backups")}, job: &Job{},
		sess: map[string]time.Time{}, fails: map[string][]time.Time{}}
	ipsHook = a.ipsWrite // ipsiphon parts follow the state on every config write
	return a, nil
}

// ---------- helpers ----------

func writeJSONResp(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSONResp(w, code, map[string]string{"error": err.Error()})
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// ---------- auth ----------

const cookieName = "xo_session"

func (a *App) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	exp, ok := a.sess[c.Value]
	if !ok || time.Now().After(exp) {
		delete(a.sess, c.Value)
		return false
	}
	a.sess[c.Value] = time.Now().Add(12 * time.Hour)
	return true
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	a.sessMu.Lock()
	recent := []time.Time{}
	for _, t := range a.fails[ip] {
		if time.Since(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	a.fails[ip] = recent
	a.sessMu.Unlock()
	if len(recent) >= 5 {
		fail(w, 429, errors.New("too many attempts, try again in 10 minutes"))
		return
	}
	var body struct{ User, Pass string }
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	cfg := a.store.Cfg
	okUser := subtle.ConstantTimeCompare([]byte(body.User), []byte(cfg.User)) == 1
	okPass := bcrypt.CompareHashAndPassword([]byte(cfg.PassHash), []byte(body.Pass)) == nil
	if cfg.User == "" || cfg.PassHash == "" || !okUser || !okPass {
		a.sessMu.Lock()
		a.fails[ip] = append(a.fails[ip], time.Now())
		a.sessMu.Unlock()
		time.Sleep(600 * time.Millisecond)
		fail(w, 401, errors.New("wrong username or password"))
		return
	}
	tok := randHex(32)
	a.sessMu.Lock()
	a.sess[tok] = time.Now().Add(12 * time.Hour)
	a.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: a.store.Cfg.BasePath, HttpOnly: true,
		Secure: a.tls, SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600})
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.sessMu.Lock()
		delete(a.sess, c.Value)
		a.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: a.store.Cfg.BasePath, MaxAge: -1})
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// api wraps a handler with auth and a CSRF header check on writes.
func (a *App) api(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.authed(r) {
			fail(w, 401, errors.New("login required"))
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-XO") != "1" {
			fail(w, 403, errors.New("bad request origin"))
			return
		}
		h(w, r)
	}
}

// ---------- routes ----------

func (a *App) Routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the files are built into the binary with no date: never let a
		// browser keep an old app.js after an update
		if strings.HasPrefix(r.URL.Path, "/fonts/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable") // font files never change in place
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	}))
	mux.HandleFunc("POST /api/login", a.handleLogin)
	mux.HandleFunc("POST /api/logout", a.handleLogout)
	mux.HandleFunc("GET /api/status", a.api(a.handleStatus))
	mux.HandleFunc("GET /api/inbounds", a.api(a.handleInbounds))
	mux.HandleFunc("POST /api/inbounds", a.api(a.handleAddInbound))
	mux.HandleFunc("DELETE /api/inbounds", a.api(a.handleDelInbound))
	mux.HandleFunc("POST /api/inbounds/delete", a.api(a.handleDelInbounds))
	mux.HandleFunc("GET /api/inbounds/detail", a.api(a.handleInboundDetail))
	mux.HandleFunc("POST /api/inbounds/edit", a.api(a.handleEditInbound))
	mux.HandleFunc("GET /api/users", a.api(a.handleUsers))
	mux.HandleFunc("POST /api/users", a.api(a.handleAddUser))
	mux.HandleFunc("POST /api/users/edit", a.api(a.handleEditUser))
	mux.HandleFunc("POST /api/users/rename", a.api(a.handleRenameUser))
	mux.HandleFunc("GET /api/users/daily", a.api(a.handleUserDaily))
	mux.HandleFunc("GET /api/debug", a.api(a.handleDebug))
	mux.HandleFunc("DELETE /api/users", a.api(a.handleDelUser))
	mux.HandleFunc("POST /api/folders", a.api(a.handleFolderAdd))
	mux.HandleFunc("POST /api/folders/rename", a.api(a.handleFolderRename))
	mux.HandleFunc("POST /api/folders/delete", a.api(a.handleFolderDel))
	mux.HandleFunc("POST /api/folders/move", a.api(a.handleFolderMove))
	mux.HandleFunc("POST /api/clients", a.api(a.handleAddClient))
	mux.HandleFunc("DELETE /api/clients", a.api(a.handleDelClient))
	mux.HandleFunc("POST /api/clients/update", a.api(a.handleUpdateClient))
	mux.HandleFunc("GET /api/qr", a.api(a.handleQR))
	mux.HandleFunc("GET /api/wg", a.api(a.handleWG))
	mux.HandleFunc("POST /api/core/install", a.api(a.handleInstall))
	mux.HandleFunc("GET /api/core/job", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSONResp(w, 200, a.job.Snapshot()) }))
	mux.HandleFunc("POST /api/core/restart", a.api(a.handleRestart))
	mux.HandleFunc("POST /api/core/enable-api", a.api(a.handleEnableAPI))
	mux.HandleFunc("GET /api/config", a.api(a.handleRawConfig))
	mux.HandleFunc("GET /api/xray/latest", a.api(a.handleXrayLatest))
	mux.HandleFunc("POST /api/xray/update", a.api(a.handleXrayUpdate))
	mux.HandleFunc("GET /api/backups", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSONResp(w, 200, a.cfg.Backups()) }))
	mux.HandleFunc("POST /api/backups/restore", a.api(a.handleRestore))
	mux.HandleFunc("POST /api/settings", a.api(a.handleSettings))
	mux.HandleFunc("POST /api/settings/live", a.api(a.handleLiveSetting))
	mux.HandleFunc("GET /api/net/bbr", a.api(a.handleBBR))
	mux.HandleFunc("POST /api/net/bbr", a.api(a.handleBBR))
	mux.HandleFunc("GET /api/udpguard", a.api(a.handleUDPGuard))
	mux.HandleFunc("GET /api/freeport", a.api(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResp(w, 200, map[string]int{"port": suggestPort()})
	}))
	mux.HandleFunc("GET /api/certs", a.api(func(w http.ResponseWriter, r *http.Request) { writeJSONResp(w, 200, FindCerts(a.store.dir)) }))
	mux.HandleFunc("GET /api/presets", a.api(a.handlePresets))
	mux.HandleFunc("POST /api/presets", a.api(a.handleCreatePresets))
	mux.HandleFunc("POST /api/relays", a.api(a.handleAddRelay))
	mux.HandleFunc("DELETE /api/relays", a.api(a.handleDelRelay))
	mux.HandleFunc("GET /api/tunnels", a.api(a.handleTunnels))
	mux.HandleFunc("POST /api/tunnels", a.api(a.handleAddTunnel))
	mux.HandleFunc("DELETE /api/tunnels/{id}", a.api(a.handleDelTunnel))
	mux.HandleFunc("POST /api/tunnels/{id}/deploy", a.api(a.handleDeployTunnel))
	mux.HandleFunc("POST /api/tunnels/{id}/join", a.api(a.handleNewJoin))
	mux.HandleFunc("POST /api/tunnels/{id}/test", a.api(a.handleTestTunnel))
	mux.HandleFunc("POST /api/tunnels/{id}/method", a.api(a.handleTunnelMethod))
	mux.HandleFunc("POST /api/tunnels/{id}/domain", a.api(a.handleTunnelDomain))
	mux.HandleFunc("POST /api/tunnels/settings", a.api(a.handleTunnelSettings))
	mux.HandleFunc("POST /api/tunnels/rcheck", a.api(a.handleRCheck))
	mux.HandleFunc("POST /api/tunnels/csettings", a.api(a.handleCarrierSettings))
	mux.HandleFunc("GET /api/tunnels/rcheck", a.api(a.handleRCheckView))
	mux.HandleFunc("POST /api/tunnels/assign", a.api(a.handleTunnelAssign))
	mux.HandleFunc("POST /api/tunnels/bulk", a.api(a.handleTunnelBulk))
	mux.HandleFunc("POST /api/tunnels/{id}/pool", a.api(a.handleTunnelPool))
	mux.HandleFunc("POST /api/tunnels/{id}/sni", a.api(a.handleTunnelSni))
	mux.HandleFunc("POST /api/sni", a.api(a.handleSniSettings))
	mux.HandleFunc("GET /api/sni", a.api(a.handleSniGet))
	mux.HandleFunc("GET /api/warp", a.api(a.handleWarpGet))
	mux.HandleFunc("POST /api/warp", a.api(a.handleWarpSet))
	mux.HandleFunc("GET /api/ipsiphon", a.api(a.handleIpsGet))
	mux.HandleFunc("POST /api/ipsiphon/domains", a.api(a.handleIpsDomains))
	mux.HandleFunc("POST /api/ipsiphon/model", a.api(a.handleIpsModel))
	mux.HandleFunc("POST /api/ipsiphon/calls", a.api(a.handleIpsCalls))
	mux.HandleFunc("POST /api/ipsiphon/switch", a.api(a.handleIpsSwitch))
	mux.HandleFunc("POST /api/ipsiphon/test", a.api(a.handleIpsTest))
	mux.HandleFunc("POST /api/ipsiphon/psiphon/remove", a.api(a.handlePsxRemove))
	mux.HandleFunc("POST /api/ipsiphon/proton/login", a.api(a.handlePVLogin))
	mux.HandleFunc("POST /api/ipsiphon/proton/save", a.api(a.handlePVSave))
	mux.HandleFunc("POST /api/ipsiphon/proton/remove", a.api(a.handlePVRemove))
	mux.HandleFunc("POST /api/ipsiphon/wg/install", a.api(a.handleWGInstall))
	mux.HandleFunc("POST /api/ipsiphon/wg/account", a.api(a.handleWGAccount))
	mux.HandleFunc("POST /api/ipsiphon/wg/expiry", a.api(a.handleWGExpiry))
	mux.HandleFunc("POST /api/ipsiphon/wg/remove", a.api(a.handleWGRemove))
	mux.HandleFunc("POST /api/exit", a.api(a.handleExitSet))
	mux.HandleFunc("POST /api/sni/revoke", a.api(a.handleSniRevoke))
	mux.HandleFunc("POST /api/sni/domains", a.api(a.handleSniAdd))
	mux.HandleFunc("POST /api/tunnels/{id}/revports", a.api(a.handleRevPorts))
	mux.HandleFunc("POST /api/tunnels/dtsettings", a.api(a.handleDedSettings))
	mux.HandleFunc("POST /api/reality/scan", a.api(a.handleRealityScan))
	mux.HandleFunc("GET /api/reality/keys", a.api(a.handleRealityKeys))
	mux.HandleFunc("GET /api/vless/enc", a.api(a.handleVlessEnc))
	mux.HandleFunc("GET /api/live", a.api(a.handleLive))
	mux.HandleFunc("GET /api/traffic/daily", a.api(a.handleTrafficDaily))
	mux.HandleFunc("POST /api/agent/beat", a.handleBeat)
	mux.HandleFunc("GET /api/agent/snapshot", a.handleAgentSnap)
	mux.HandleFunc("POST /api/agent/snapshot-offer", a.handleAgentSnapOffer)
	mux.HandleFunc("GET /api/snapshot", a.api(a.handleSnapDownload))
	mux.HandleFunc("POST /api/snapshot/restore", a.api(a.handleSnapRestore))
	mux.HandleFunc("GET /api/snapshot/offer", a.api(a.handleSnapOffer))
	mux.HandleFunc("DELETE /api/snapshot/offer", a.api(a.handleSnapOffer))
	mux.HandleFunc("POST /api/tunnels/{id}/speed", a.api(a.handleSpeedTest))
	mux.HandleFunc("POST /api/tunnels/{id}/speedall", a.api(a.handleSpeedAll))
	mux.HandleFunc("GET /api/agent/t/ping", a.handleTestPing)
	mux.HandleFunc("GET /api/agent/t/dl", a.handleTestDown)
	mux.HandleFunc("POST /api/agent/t/ul", a.handleTestUp)
	mux.HandleFunc("POST /api/agent/t/res", a.handleTestResult)
	mux.HandleFunc("POST /api/agent/rc/res", a.handleRCheckResult)
	mux.HandleFunc("GET /api/agent/bin/{name}", a.handleAgentBin)
	mux.HandleFunc("GET /api/agent/probe", a.handleAgentProbe)
	mux.HandleFunc("GET /sub/{token}", a.handleSub)
	mux.HandleFunc("GET /dl/{token}/{file}", a.handleMirror)

	var h http.Handler = mux
	h = securityHeaders(h)
	if a.store.Cfg.BasePath != "/" {
		base := strings.TrimSuffix(a.store.Cfg.BasePath, "/")
		inner := http.StripPrefix(base, h)
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == base {
				http.Redirect(w, r, base+"/", http.StatusFound)
				return
			}
			if !strings.HasPrefix(r.URL.Path, base+"/") {
				http.NotFound(w, r)
				return
			}
			inner.ServeHTTP(w, r)
		})
	}
	return h
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'")
		h.ServeHTTP(w, r)
	})
}

// ---------- handlers ----------

func (a *App) host(r *http.Request) string {
	if h := a.store.Cfg.PublicHost; h != "" {
		return h
	}
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = r.Host
	}
	if h == "127.0.0.1" || h == "localhost" {
		return ""
	}
	return h
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := a.store.Cfg
	writeJSONResp(w, 200, map[string]any{
		"core": DetectCore(), "version": version, "job": a.job.Snapshot(),
		"settings": map[string]string{"publicHost": cfg.PublicHost, "subBase": cfg.SubBase, "subExtra": cfg.SubExtra, "subListen": cfg.SubListen, "subCFOnly": strconv.FormatBool(cfg.SubCFOnly), "subTheme": cfg.SubTheme, "subV6": strconv.FormatBool(cfg.SubV6), "subMirrors": strings.Join(a.subMirrors(), ","), "subAuto": strings.Join(a.subAuto(), ","), "liveDetail": strconv.FormatBool(!cfg.LiveOff), "domain": cfg.Domain, "listen": cfg.Listen, "panelURL": a.PanelURL()},
	})
}

func (a *App) handleInbounds(w http.ResponseWriter, r *http.Request) {
	root, core, err := a.cfg.Load()
	if err != nil {
		fail(w, 409, err)
		return
	}
	host := a.host(r)
	atag := apiTag(root)
	out := []InboundView{}
	seen := map[string]bool{}
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil {
			continue
		}
		network, security := streamInfo(ib)
		iv := InboundView{ID: inboundID(ib, i), Tag: asStr(ib.Get("tag")), Protocol: asStr(ib.Get("protocol")),
			Port: asStr(ib.Get("port")), Listen: asStr(ib.Get("listen")), Network: network, Security: security,
			Managed: supportsClients(ib), System: (atag != "" && asStr(ib.Get("tag")) == atag) || isSystemTag(asStr(ib.Get("tag"))), Clients: []ClientView{}}
		relays := a.relaysFor(iv.ID)
		iv.Relays = relays
		iv.Tunnels = a.tunnelStatus(iv.ID, ib)
		iv.Single = singleUserSS(ib, host, Relay{})
		if len(relays) > 0 {
			iv.Single = singleUserSS(ib, host, relays[0])
		}
		cls := clientsOf(ib)
		if isSystemTag(iv.Tag) {
			iv.Managed, cls = false, nil
		}
		for _, cv := range cls {
			c := asMap(cv)
			if c == nil {
				continue
			}
			email := asStr(c.Get("email"))
			if isExtraEmail(email) {
				continue // per-country configs show on the client (ipsiphon_users.go)
			}
			var meta *ClientMeta
			if email != "" {
				meta = a.store.Meta(email)
				meta.Saved = nil
				seen[email] = true
			}
			link, rl := ClientLinks(ib, c, host, relays)
			if len(rl) > 0 {
				link, rl = rl[0], rl[1:] // no direct link once the inbound has a tunnel or relay
			}
			iv.Clients = append(iv.Clients, ClientView{Email: email, Secret: clientSecret(iv.Protocol, c),
				Flow: asStr(c.Get("flow")), Link: link, Relays: rl, Meta: meta})
		}
		// clients XRay One paused (expired / over limit) are kept in state
		for _, m := range a.store.All() {
			if raw, ok := m.Saved[iv.ID]; ok && m.Disabled {
				if v, err := ParseOrdered(raw); err == nil {
					c := asMap(v)
					mm := m
					mm.Saved = nil
					iv.Clients = append(iv.Clients, ClientView{Email: m.Email, Secret: clientSecret(iv.Protocol, c),
						Link: ClientLink(ib, c, host), Meta: &mm, Disabled: true})
				}
			}
		}
		out = append(out, iv)
	}
	inF, _, of := a.store.FolderView()
	ws, ps := a.store.warpCopy(), a.store.ipsCopy()
	for i := range out {
		out[i].Folder = of[out[i].ID]
		if !out[i].System && out[i].Tag != "" {
			out[i].Exit = ipsExitOf(out[i].Tag, ps, ws)
			out[i].Warp = onWarpList(out[i].Tag, ws)
		}
	}
	writeJSONResp(w, 200, map[string]any{"inbounds": out, "core": core, "host": host, "folders": inF, "exits": a.exitOptions()})
}

// recent add-inbound nonces, so a request the browser resends after a
// dropped connection does not create a second inbound or fail as "busy"
type addRec struct {
	id   string
	at   time.Time
	done chan struct{}
}

var (
	addMu    sync.Mutex
	addNonce = map[string]*addRec{}
)

// addBegin: first=true means go ahead (call addEnd after); otherwise id is
// what the first request created ("" if it failed).
func addBegin(n string) (first bool, id string) {
	if n == "" {
		return true, ""
	}
	addMu.Lock()
	for k, v := range addNonce {
		if time.Since(v.at) > 10*time.Minute {
			delete(addNonce, k)
		}
	}
	rec := addNonce[n]
	if rec == nil {
		addNonce[n] = &addRec{at: time.Now(), done: make(chan struct{})}
		addMu.Unlock()
		return true, ""
	}
	addMu.Unlock()
	select {
	case <-rec.done:
	case <-time.After(45 * time.Second):
	}
	addMu.Lock()
	defer addMu.Unlock()
	return false, rec.id
}

func addEnd(n, id string) {
	if n == "" {
		return
	}
	addMu.Lock()
	defer addMu.Unlock()
	if rec := addNonce[n]; rec != nil {
		rec.id = id
		select {
		case <-rec.done:
		default:
			close(rec.done)
		}
		if id == "" {
			delete(addNonce, n) // failed: a new try may go ahead
		}
	}
}

// inboundOnPort names the inbound in the config that listens on port, if any.
func (a *App) inboundOnPort(port int) string {
	root, _, err := a.cfg.Load()
	if err != nil {
		return ""
	}
	for _, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if fmt.Sprint(ib.Get("port")) == strconv.Itoa(port) {
			return asStr(ib.Get("tag"))
		}
	}
	return ""
}

func (a *App) handleAddInbound(w http.ResponseWriter, r *http.Request) {
	var n NewInbound
	if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
		fail(w, 400, err)
		return
	}
	first, prev := addBegin(n.Nonce)
	if !first {
		if prev == "" {
			fail(w, 409, errors.New("the same request is still running or failed; try again"))
			return
		}
		writeJSONResp(w, 200, map[string]any{"ok": true, "id": prev}) // the browser sent the same add again
		return
	}
	newID := ""
	defer func() { addEnd(n.Nonce, newID) }()
	if n.Port < 1 || n.Port > 65535 {
		fail(w, 400, errors.New("port must be 1-65535"))
		return
	}
	if !portFree(n.Port) {
		if tag := a.inboundOnPort(n.Port); tag != "" {
			fail(w, 400, fmt.Errorf("port %d is already used by inbound %s", n.Port, tag))
		} else {
			fail(w, 400, fmt.Errorf("port %d is already in use on this server", n.Port))
		}
		return
	}
	err := a.cfg.Mutate(func(root *OMap) error {
		ib, err := BuildInbound(root, n)
		if err != nil {
			return err
		}
		ensureOutbounds(root)
		root.Set("inbounds", append(asArr(root.Get("inbounds")), ib))
		newID = asStr(ib.Get("tag"))
		return nil
	})
	if err != nil {
		newID = ""
		fail(w, 400, err)
		return
	}
	if n.Folder != "" && newID != "" {
		if err := a.moveToFolder("in", n.Folder, []string{newID}); err != nil {
			writeJSONResp(w, 200, map[string]any{"ok": true, "id": newID, "warn": err.Error()})
			return
		}
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "id": newID})
}

func (a *App) handleDelInbound(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	err := a.cfg.Mutate(func(root *OMap) error {
		ib, idx := findInbound(root, id)
		if ib == nil {
			return errors.New("inbound not found")
		}
		if t := apiTag(root); t != "" && asStr(ib.Get("tag")) == t {
			return errors.New("the API inbound is protected")
		}
		arr := asArr(root.Get("inbounds"))
		root.Set("inbounds", append(append([]any{}, arr[:idx]...), arr[idx+1:]...))
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	_ = a.store.EditRelays(func(m map[string][]Relay) { delete(m, id) })
	_ = a.moveToFolder("in", "", []string{id})
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

type clientReq struct {
	Inbound    string  `json:"inbound"`
	Email      string  `json:"email"`
	ExpiryDays float64 `json:"expiryDays"`
	LimitGB    float64 `json:"limitGB"`
	Note       string  `json:"note"`
	Reset      bool    `json:"resetTraffic"`
	Enable     bool    `json:"enable"`
	SetExpiry  bool    `json:"setExpiry"`
	SetLimit   bool    `json:"setLimit"`
	FirstUse   bool    `json:"fromFirstUse"` // validity counts from the first connection
	Monthly    *bool   `json:"monthly"`      // nil = unchanged
	// CountryExits: one extra config per enabled country exit (nil = unchanged)
	CountryExits *bool `json:"countryExits"`
}

func applyLimits(m *ClientMeta, req clientReq, isNew bool) {
	if isNew || req.SetExpiry {
		m.ExpiryUnix, m.StartDays = 0, 0
		if req.ExpiryDays > 0 && req.FirstUse && m.Up+m.Down == 0 {
			m.StartDays = req.ExpiryDays
		} else if req.ExpiryDays > 0 {
			m.ExpiryUnix = time.Now().Add(time.Duration(req.ExpiryDays * 24 * float64(time.Hour))).Unix()
		}
	}
	if req.Monthly != nil {
		setMonthly(m, *req.Monthly, time.Now())
	}
	if req.CountryExits != nil {
		m.CountryExits = *req.CountryExits
	}
	if isNew || req.SetLimit {
		m.LimitBytes = int64(req.LimitGB * 1024 * 1024 * 1024)
	}
	if req.Reset {
		m.Up, m.Down = 0, 0
	}
	if req.Note != "" {
		m.Note = req.Note
	}
}

func (a *App) handleAddClient(w http.ResponseWriter, r *http.Request) {
	var req clientReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, 400, err)
		return
	}
	if !reEmail.MatchString(req.Email) {
		fail(w, 400, errors.New("name may use letters, digits and . _ @ + - only"))
		return
	}
	err := a.cfg.Mutate(func(root *OMap) error {
		ib, _ := findInbound(root, req.Inbound)
		if ib == nil {
			return errors.New("inbound not found")
		}
		for _, v := range clientsOf(ib) {
			if asStr(asMap(v).Get("email")) == req.Email {
				return errors.New("this name already exists on the inbound")
			}
		}
		c, err := NewClient(ib, req.Email)
		if err != nil {
			return err
		}
		setClients(ib, append(clientsOf(ib), c))
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.store.Update(req.Email, func(m *ClientMeta) { applyLimits(m, req, true) })
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleDelClient(w http.ResponseWriter, r *http.Request) {
	inb, email := r.URL.Query().Get("inbound"), r.URL.Query().Get("email")
	found := false
	err := a.cfg.Mutate(func(root *OMap) error {
		ib, _ := findInbound(root, inb)
		if ib == nil {
			return errors.New("inbound not found")
		}
		_, found = removeClient(ib, email)
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.store.Update(email, func(m *ClientMeta) {
		if m.Saved != nil {
			if _, ok := m.Saved[inb]; ok {
				delete(m.Saved, inb)
				found = true
			}
		}
	})
	// forget panel data once the name is gone from every inbound
	if root, _, err := a.cfg.Load(); err == nil && !emailInUse(root, email) {
		m := a.store.Meta(email)
		if len(m.Saved) == 0 {
			a.store.Forget(email)
			a.usage.forget(email)
		}
	}
	if !found {
		fail(w, 404, errors.New("client not found"))
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func emailInUse(root *OMap, email string) bool {
	for _, v := range asArr(root.Get("inbounds")) {
		for _, c := range clientsOf(asMap(v)) {
			if asStr(asMap(c).Get("email")) == email {
				return true
			}
		}
	}
	return false
}

func (a *App) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	var req clientReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, 400, err)
		return
	}
	a.store.Update(req.Email, func(m *ClientMeta) { applyLimits(m, req, false) })
	if req.Enable {
		if err := a.enableClient(req.Email); err != nil {
			fail(w, 400, err)
			return
		}
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleQR(w http.ResponseWriter, r *http.Request) {
	png, err := qrcode.Encode(r.URL.Query().Get("text"), qrcode.Medium, 320)
	if err != nil {
		fail(w, 400, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func (a *App) handleInstall(w http.ResponseWriter, r *http.Request) {
	var body struct{ Action, Version string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	body.Version = asciiDigits(strings.TrimSpace(body.Version))
	if body.Version != "" && !strings.HasPrefix(body.Version, "v") {
		body.Version = "v" + body.Version
	}
	for _, ch := range body.Version {
		if !strings.ContainsRune("v0123456789.", ch) {
			fail(w, 400, errors.New("invalid version"))
			return
		}
	}
	if !a.job.StartCoreJob(orDefault(body.Action, "install"), body.Version) {
		fail(w, 409, errors.New("a job is already running"))
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleRestart(w http.ResponseWriter, r *http.Request) {
	if err := restartCore(DetectCore()); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleEnableAPI(w http.ResponseWriter, r *http.Request) {
	if err := a.cfg.Mutate(EnableAPI); err != nil {
		fail(w, 400, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleRawConfig(w http.ResponseWriter, r *http.Request) {
	core := DetectCore()
	data, err := os.ReadFile(core.ConfigPath)
	if err != nil {
		fail(w, 404, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}

func (a *App) handleRestore(w http.ResponseWriter, r *http.Request) {
	var body struct{ Name string }
	_ = json.NewDecoder(r.Body).Decode(&body)
	name := filepath.Base(body.Name)
	if !strings.HasPrefix(name, "config-") {
		fail(w, 400, errors.New("invalid backup"))
		return
	}
	data, err := os.ReadFile(filepath.Join(a.cfg.backupDir, name))
	if err != nil {
		fail(w, 404, err)
		return
	}
	if err := a.cfg.RestoreRaw(data); err != nil {
		fail(w, 400, err)
		return
	}
	// an older backup has older tunnel inbounds (ports, clients, keys): put
	// the current tunnels back on top. A failure here keeps the restored
	// config (Mutate rolls back to it) and is only reported.
	if err := a.cfg.Mutate(func(r *OMap) error {
		if err := a.ensureTunnelSettings(r); err != nil {
			return err
		}
		return a.applyTunnelConfig(r)
	}); err != nil {
		writeJSONResp(w, 200, map[string]any{"ok": true, "warn": "backup restored, but the tunnels could not be applied to it: " + err.Error()})
		return
	}
	if servers, _, _ := a.store.TunnelsCopy(); len(servers) > 0 {
		ids := []string{}
		for _, s := range servers {
			ids = append(ids, s.ID)
		}
		hub.PokeAll(ids) // a port armPort moved reaches them at once
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PublicHost, SubBase string
		SubExtra, SubListen *string
		SubCFOnly           *bool
		SubTheme            *string
		SubV6               *bool
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.SubExtra != nil {
		var keep []string
		for _, s := range strings.FieldsFunc(*body.SubExtra, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
			s = strings.TrimRight(s, "/")
			if u, err := url.Parse(s); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				fail(w, 400, fmt.Errorf("not an address: %s (example https://sub.example.com:2096)", s))
				return
			}
			keep = append(keep, s)
		}
		a.store.Cfg.SubExtra = strings.Join(keep, ",")
	}
	restart := false
	if body.SubListen != nil {
		l := strings.TrimSpace(*body.SubListen)
		if l != "" && !strings.Contains(l, ":") {
			l = ":" + l
		}
		if l != "" {
			p, err := strconv.Atoi(portOf(l)[1:])
			if err != nil || p < 1 || p > 65535 || l == a.store.Cfg.Listen || portOf(l) == portOf(a.store.Cfg.Listen) {
				fail(w, 400, errors.New("pick a free port that is not the panel's own (Cloudflare proxies 443, 2053, 2083, 2087, 2096, 8443)"))
				return
			}
			if l != a.store.Cfg.SubListen && !portFree(p) {
				fail(w, 400, fmt.Errorf("port %d is in use", p))
				return
			}
			if a.store.Cfg.CertFile == "" {
				fail(w, 400, errors.New("the panel needs a certificate (domain + SSL) first"))
				return
			}
		}
		restart = l != a.store.Cfg.SubListen
		a.store.Cfg.SubListen = l
	}
	if body.SubCFOnly != nil {
		restart = restart || *body.SubCFOnly != a.store.Cfg.SubCFOnly
		a.store.Cfg.SubCFOnly = *body.SubCFOnly
	}
	if body.SubTheme != nil {
		th := strings.TrimSpace(*body.SubTheme)
		if th != "" && !subThemes[th] {
			fail(w, 400, fmt.Errorf("unknown theme %q", th))
			return
		}
		a.store.Cfg.SubTheme = th
	}
	if body.SubV6 != nil && *body.SubV6 != a.store.Cfg.SubV6 {
		a.store.Cfg.SubV6 = *body.SubV6
		defer func() { // forwarders on the middle servers listen on IPv6 too, or stop
			servers, _, _ := a.store.TunnelsCopy()
			var ids []string
			for _, s := range servers {
				ids = append(ids, s.ID)
			}
			hub.PokeAll(ids)
		}()
	}
	if restart {
		defer a.subListenApply()
	}
	a.store.Cfg.PublicHost = strings.TrimSpace(body.PublicHost)
	a.store.Cfg.SubBase = strings.TrimRight(strings.TrimSpace(body.SubBase), "/")
	if err := a.store.SaveCfg(); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// POST /api/settings/live {on}: live speed per inbound and client on/off.
// Off means the panel never reads those counters for the live view.
func (a *App) handleLiveSetting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On bool `json:"on"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	a.store.Cfg.LiveOff = !body.On
	if err := a.store.SaveCfg(); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// handleSub serves a client's subscription: every inbound the name is on.
func (a *App) handleSub(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	m := a.store.ByToken(tok)
	if m == nil {
		http.NotFound(w, r)
		return
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	var links []string
	v6 := a.store.Cfg.SubV6 && r.URL.Query().Get("v6") == "1"
	if !m.Disabled {
		links = a.userLinksV(root, m.Email, a.subLinkHost(r), v6)
	}
	if wantsSubPage(r) {
		a.serveSubPage(w, r, m, links)
		return
	}
	// for the XRay One app: every address this subscription loads from
	if all := a.subAllURLs(m.SubToken); len(all) > 1 {
		w.Header().Set("XO-Subs", strings.Join(all, ","))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("XRay One · "+m.Email+map[bool]string{true: " · IPv6"}[v6])))
	w.Header().Set("Profile-Update-Interval", "12")
	w.Header().Set("Subscription-Userinfo", "upload="+itoa(m.Up)+"; download="+itoa(m.Down)+"; total="+itoa(m.LimitBytes)+"; expire="+itoa(m.ExpiryUnix))
	if !m.Disabled {
		// for the XRay One app: where this user can turn on the unblocker DNS
		var ips []string
		for _, e := range a.sniEntries() {
			ips = append(ips, e.IP)
		}
		if len(ips) > 0 {
			w.Header().Set("XO-Unblock", strings.Join(ips, ","))
			h := a.store.sniCopy().Hours
			if h <= 0 {
				h = sniDefaultHours
			}
			w.Header().Set("XO-Unblock-Hours", strconv.Itoa(h))
			// the entries also take signed activation (sniact.go)
			w.Header().Set("XO-Act", "2")
		}
	}
	_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))))
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---------- enforcement loop (expiry & traffic) ----------

func (a *App) enableClient(email string) error {
	m := a.store.Meta(email)
	if !m.Disabled {
		return nil
	}
	a.store.mu.Lock()
	saved := a.store.Clients[email].Saved
	a.store.mu.Unlock()
	err := a.cfg.Mutate(func(root *OMap) error {
		for id, raw := range saved {
			ib, _ := findInbound(root, id)
			if ib == nil {
				continue
			}
			v, err := ParseOrdered(raw)
			if err != nil {
				continue
			}
			setClients(ib, append(clientsOf(ib), v))
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.store.Update(email, func(m *ClientMeta) { m.Disabled, m.Reason, m.Saved = false, "", nil })
	return nil
}

func (a *App) disableClient(email, reason string) {
	saved := map[string]json.RawMessage{}
	err := a.cfg.Mutate(func(root *OMap) error {
		for i, v := range asArr(root.Get("inbounds")) {
			ib := asMap(v)
			if c, ok := removeClient(ib, email); ok {
				saved[inboundID(ib, i)] = json.RawMessage(EncodeIndent(c))
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("disable %s: %v", email, err)
		return
	}
	a.store.Update(email, func(m *ClientMeta) {
		m.Disabled, m.Reason = true, reason
		if m.Saved == nil {
			m.Saved = map[string]json.RawMessage{}
		}
		for k, v := range saved {
			m.Saved[k] = v
		}
	})
	log.Printf("paused %s (%s)", email, reason)
}

func (a *App) Enforce() {
	var apiTried, inTried time.Time
	for {
		func() {
			core := DetectCore()
			if !core.Installed || !core.ConfigOK {
				return
			}
			if core.APIAddr == "" && time.Since(apiTried) > 30*time.Minute {
				// per-user traffic is counted by default; this only adds the
				// missing stats/api parts and never rewrites other sections
				apiTried = time.Now()
				if err := a.cfg.Mutate(EnableAPI); err != nil {
					log.Printf("could not turn on traffic stats: %v", err)
				} else {
					log.Printf("traffic stats turned on")
					core = DetectCore()
				}
			}
			if core.APIAddr != "" && !a.store.Cfg.LiveOff && time.Since(inTried) > 30*time.Minute {
				// live speed per inbound needs per-inbound counters (one core restart, once)
				inTried = time.Now()
				if root, _, err := a.cfg.Load(); err == nil && !hasInboundStats(root) {
					if err := a.cfg.Mutate(EnableInboundStats); err != nil {
						log.Printf("could not turn on inbound stats: %v", err)
					}
				}
			}
			if core.APIAddr != "" {
				if st, err := statsQuery(core, core.APIAddr); err == nil {
					a.countTraffic(st)
				}
			}
			sniCountUse(sniSvc.TakeUsage()) // the unblocker on this server
			a.monthlyResets(time.Now())
			now := time.Now().Unix()
			for _, m := range a.store.All() {
				if m.Disabled {
					continue
				}
				if m.ExpiryUnix > 0 && now > m.ExpiryUnix {
					a.disableClient(m.Email, "expired")
				} else if m.LimitBytes > 0 && m.Up+m.Down >= m.LimitBytes {
					a.disableClient(m.Email, "traffic")
				}
			}
		}()
		time.Sleep(60 * time.Second)
	}
}

// subLinks: an inbound with a tunnel or a relay address (a middle server the
// admin set up by hand) is served only through those; the direct link to this
// server is left out of subscriptions.
func subLinks(direct string, relayLinks []string, relays []Relay) []string {
	if len(relays) > 0 && len(relayLinks) > 0 {
		return relayLinks
	}
	return append([]string{direct}, relayLinks...)
}

// userLinks is what a client's subscription holds (tunneled inbounds give
// only their tunnel links).
func (a *App) userLinks(root *OMap, email, host string) []string {
	return a.userLinksV(root, email, host, false)
}

// userLinksV with v6: the IPv6 subscription, only tunneled inbounds, each
// through its middle servers' IPv6.
func (a *App) userLinksV(root *OMap, email, host string, v6 bool) []string {
	var links []string
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		for _, cv := range clientsOf(ib) {
			c := asMap(cv)
			ce := asStr(c.Get("email"))
			if b, id := extraBase(ce); isExtraEmail(ce) && b == email && !v6 {
				// a per-country config (ipsiphon_users.go)
				lc := NewOMap()
				for _, k := range c.keys {
					lc.Set(k, c.Get(k))
				}
				lc.Set("_label", ipsExtraLabel(email, id))
				relays := a.relaysForV(inboundID(ib, i), false)
				l, rl := ClientLinks(ib, lc, host, relays)
				links = append(links, subLinks(l, rl, relays)...)
				continue
			}
			if ce == email {
				relays := a.relaysForV(inboundID(ib, i), v6)
				if v6 {
					if len(relays) > 0 {
						_, rl := ClientLinks(ib, c, host, relays)
						links = append(links, rl...)
					}
					continue
				}
				l, rl := ClientLinks(ib, c, host, relays)
				links = append(links, subLinks(l, rl, relays)...)
			}
		}
	}
	return links
}

// handleWG lists a client's WireGuard links; the page turns each into a
// .conf file and QR for the official WireGuard app.
func (a *App) handleWG(w http.ResponseWriter, r *http.Request) {
	m := a.store.ByToken(r.URL.Query().Get("token"))
	if m == nil {
		writeJSONResp(w, 404, map[string]string{"error": "not found"})
		return
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		writeJSONResp(w, 503, map[string]string{"error": err.Error()})
		return
	}
	out := []string{}
	for _, l := range a.userLinks(root, m.Email, a.host(r)) {
		if strings.HasPrefix(l, "wireguard://") {
			out = append(out, l)
		}
	}
	writeJSONResp(w, 200, out)
}
