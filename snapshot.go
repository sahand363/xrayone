package main

// Moving to a new main server (0.24.0).
//
// A snapshot is everything that makes the users' links: the Xray inbounds
// (without this server's tunnel parts), the clients with their subscription
// tokens, quotas and folders, which inbounds go through the middle server and
// on which port, and the unblocker settings. It can be
//   - downloaded from Settings → Backups and restored on the new panel, and
//   - kept on every middle server: each one fetches it now and then, and when
//     it is switched to a new, empty panel (SSH menu option 1) it hands the
//     copy over; the new panel then offers to restore it.
// The panel login, domain, certificate and middle server list are not in it:
// those belong to the new server.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const snapKind = "xray-one-backup"

type panelSnapshot struct {
	Kind       string                 `json:"kind"`
	V          int                    `json:"v"`
	Made       int64                  `json:"made"`
	From       string                 `json:"from"` // the old panel's domain or address
	Version    string                 `json:"version"`
	Xray       json.RawMessage        `json:"xray"`
	Clients    map[string]*ClientMeta `json:"clients"`
	Relays     map[string][]Relay     `json:"relays,omitempty"`
	TunnelUse  map[string][]TunnelUse `json:"tunnelUse,omitempty"`
	Sni        SniSettings            `json:"sni"`
	InFolders  []Folder               `json:"inFolders,omitempty"`
	ClFolders  []Folder               `json:"clFolders,omitempty"`
	InFolderOf map[string]string      `json:"inFolderOf,omitempty"`
	SubExtra   string                 `json:"subExtra,omitempty"`
	LiveOff    bool                   `json:"liveOff,omitempty"`
}

// snapOffer is a snapshot waiting on the new panel for the admin's yes.
type snapOffer struct {
	Via  string        `json:"via"` // middle server id, or "file"
	At   int64         `json:"at"`
	Snap panelSnapshot `json:"snap"`
}

// stripTunnelParts drops what only this server's tunnels need (the same
// clean-up as removing the last middle server).
func stripTunnelParts(root *OMap) {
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
	setWarpParts(root, nil)
	setIpsParts(root, nil)
	dropBridges(root)
	dropDedOutbounds(root)
}

func (a *App) buildSnapshot() (*panelSnapshot, error) {
	root, _, err := a.cfg.Load()
	if err != nil {
		return nil, err
	}
	stripTunnelParts(root)
	s := a.store
	s.mu.Lock()
	b, _ := json.Marshal(struct {
		Clients    map[string]*ClientMeta `json:"clients"`
		Relays     map[string][]Relay     `json:"relays"`
		TunnelUse  map[string][]TunnelUse `json:"tunnelUse"`
		Sni        SniSettings            `json:"sni"`
		InFolders  []Folder               `json:"inFolders"`
		ClFolders  []Folder               `json:"clFolders"`
		InFolderOf map[string]string      `json:"inFolderOf"`
	}{s.Clients, s.Relays, s.TunnelUse, s.Sni, s.InFolders, s.ClFolders, s.InFolderOf})
	s.mu.Unlock()
	snap := &panelSnapshot{}
	if err := json.Unmarshal(b, snap); err != nil {
		return nil, err
	}
	snap.Kind, snap.V, snap.Made, snap.Version = snapKind, 1, time.Now().Unix(), version
	snap.From = orDefault(s.Cfg.Domain, s.Cfg.PublicHost)
	snap.Xray = json.RawMessage(EncodeIndent(root))
	snap.SubExtra, snap.LiveOff = s.Cfg.SubExtra, s.Cfg.LiveOff
	// relays a tunnel made are rebuilt from TunnelUse
	for k, l := range snap.Relays {
		var keep []Relay
		for _, r := range l {
			if r.Tunnel == "" {
				keep = append(keep, r)
			}
		}
		if len(keep) == 0 {
			delete(snap.Relays, k)
		} else {
			snap.Relays[k] = keep
		}
	}
	return snap, nil
}

// snapHash changes when anything but the time it was made changes.
func snapHash(s *panelSnapshot) string {
	c := *s
	c.Made = 0
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum[:8])
}

func parseSnapshot(b []byte) (*panelSnapshot, error) {
	var s panelSnapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("not an XRay One backup: %v", err)
	}
	if s.Kind != snapKind || len(s.Xray) == 0 {
		return nil, errors.New("not an XRay One backup file (Settings → Backups → Download)")
	}
	if s.Clients == nil {
		s.Clients = map[string]*ClientMeta{}
	}
	return &s, nil
}

// fixSnapCerts: TLS inbounds of the old server name certificate files that are
// not here. They take this panel's certificate (and its domain as the name
// clients ask for, when they used the old panel's domain).
func (a *App) fixSnapCerts(root *OMap, oldDom string) []string {
	var warn []string
	cf, kf := a.store.Cfg.CertFile, a.store.Cfg.KeyFile
	dom := a.store.Cfg.Domain
	var rcf, rkf string
	if cf != "" && kf != "" {
		rcf, rkf, _ = xrayReadableCert(cf, kf)
	}
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		ts := asMap(asMap(ib.Get("streamSettings")).Get("tlsSettings"))
		if ts == nil {
			continue
		}
		for _, c := range asArr(ts.Get("certificates")) {
			cm := asMap(c)
			f := asStr(cm.Get("certificateFile"))
			if f == "" {
				continue
			}
			if _, err := os.Stat(f); err == nil {
				continue
			}
			if rcf == "" {
				warn = append(warn, fmt.Sprintf("%s: certificate %s is not on this server (set the panel's SSL in the SSH menu, then restore again)", inboundID(ib, i), f))
				continue
			}
			cm.Set("certificateFile", rcf)
			cm.Set("keyFile", rkf)
			if sn := asStr(ts.Get("serverName")); dom != "" && (sn == "" || strings.EqualFold(sn, oldDom)) {
				ts.Set("serverName", dom)
			}
		}
	}
	return warn
}

// restoreSnapshot puts a snapshot in place. via names the middle server that
// carried it: the old middle server ids in TunnelUse become this one (or the
// only middle server here), so every inbound keeps its port there and the
// users' links stay as they were.
func (a *App) restoreSnapshot(snap *panelSnapshot, via string) (string, error) {
	v, err := ParseOrdered(snap.Xray)
	if err != nil {
		return "", fmt.Errorf("backup's Xray config: %v", err)
	}
	root := asMap(v)
	if root == nil {
		return "", errors.New("backup's Xray config is not an object")
	}
	stripTunnelParts(root)
	warns := a.fixSnapCerts(root, snap.From)
	if err := a.cfg.RestoreRaw(EncodeIndent(root)); err != nil {
		return "", err
	}
	servers, _, _ := a.store.TunnelsCopy()
	target := ""
	for _, s := range servers {
		if s.ID == via {
			target = via
		}
	}
	if target == "" && len(servers) == 1 {
		target = servers[0].ID
	}
	use := remapTunnelUse(snap.TunnelUse, target)
	if target == "" && len(snap.TunnelUse) > 0 {
		warns = append(warns, "no middle server here yet: tick the inbounds for it on its card")
	}
	s := a.store
	s.mu.Lock()
	s.Clients = snap.Clients
	if snap.Relays != nil {
		s.Relays = snap.Relays
	} else {
		s.Relays = map[string][]Relay{}
	}
	s.TunnelUse = use
	s.Sni = snap.Sni
	s.InFolders, s.ClFolders, s.InFolderOf = snap.InFolders, snap.ClFolders, snap.InFolderOf
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	s.Cfg.SubExtra, s.Cfg.LiveOff = snap.SubExtra, snap.LiveOff
	_ = s.SaveCfg()
	ws := a.store.warpCopy()
	ps := a.store.ipsCopy()
	if err := a.cfg.Mutate(func(r *OMap) error {
		setWarpParts(r, &ws)
		setIpsParts(r, &ps)
		if len(servers) == 0 {
			return nil
		}
		if err := a.ensureTunnelSettings(r); err != nil {
			return err
		}
		return a.applyTunnelConfig(r)
	}); err != nil {
		warns = append(warns, "the middle server could not be applied yet: "+err.Error())
	}
	_ = os.Remove(filepath.Join(s.dir, "restore-offer.json"))
	go a.sniApplyMain()
	pokeCarriers()
	return strings.Join(warns, "; "), nil
}

// remapTunnelUse points every inbound the old main server sent through its
// middle servers at this one, keeping each port there (no target: none).
func remapTunnelUse(old map[string][]TunnelUse, target string) map[string][]TunnelUse {
	use := map[string][]TunnelUse{}
	if target == "" {
		return use
	}
	for ib, l := range old {
		for _, u := range l {
			u.Server = target
			dup := false
			for _, x := range use[ib] {
				dup = dup || x.Port == u.Port
			}
			if !dup {
				use[ib] = append(use[ib], u)
			}
		}
	}
	return use
}

func (a *App) loadOffer() *snapOffer {
	b, err := os.ReadFile(filepath.Join(a.store.dir, "restore-offer.json"))
	if err != nil {
		return nil
	}
	var o snapOffer
	if json.Unmarshal(b, &o) != nil || o.Snap.Kind != snapKind {
		return nil
	}
	return &o
}

func saveOffer(dir string, o snapOffer) error {
	b, _ := json.Marshal(o)
	return writeAtomic(filepath.Join(dir, "restore-offer.json"), b)
}

func (a *App) panelEmpty() bool {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	return len(a.store.Clients) == 0
}

// ---------- admin API ----------

// GET /api/snapshot: download.
func (a *App) handleSnapDownload(w http.ResponseWriter, r *http.Request) {
	snap, err := a.buildSnapshot()
	if err != nil {
		fail(w, 500, err)
		return
	}
	b, _ := json.MarshalIndent(snap, "", " ")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="xray-one-backup-%s.json"`, time.Now().Format("2006-01-02")))
	_, _ = w.Write(b)
}

// POST /api/snapshot/restore: a backup file as the body, or ?offer=1 for the
// copy a middle server brought.
func (a *App) handleSnapRestore(w http.ResponseWriter, r *http.Request) {
	var snap *panelSnapshot
	via := ""
	if r.URL.Query().Get("offer") == "1" {
		o := a.loadOffer()
		if o == nil {
			fail(w, 404, errors.New("no backup is waiting"))
			return
		}
		snap, via = &o.Snap, o.Via
	} else {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
		if err != nil {
			fail(w, 400, err)
			return
		}
		if snap, err = parseSnapshot(b); err != nil {
			fail(w, 400, err)
			return
		}
	}
	warn, err := a.restoreSnapshot(snap, via)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "warn": warn, "clients": len(snap.Clients)})
}

// GET /api/snapshot/offer: the waiting copy, if any. DELETE: drop it.
func (a *App) handleSnapOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		_ = os.Remove(filepath.Join(a.store.dir, "restore-offer.json"))
		writeJSONResp(w, 200, map[string]bool{"ok": true})
		return
	}
	o := a.loadOffer()
	if o == nil {
		writeJSONResp(w, 200, nil)
		return
	}
	writeJSONResp(w, 200, map[string]any{"from": o.Snap.From, "made": o.Snap.Made, "clients": len(o.Snap.Clients), "via": o.Via})
}

// ---------- middle server API (agent token) ----------

func (a *App) agentID(r *http.Request) string {
	if !a.agentOK(r) {
		return ""
	}
	return r.Header.Get("X-Agent-ID")
}

// GET /api/agent/snapshot: a middle server keeping its copy.
func (a *App) handleAgentSnap(w http.ResponseWriter, r *http.Request) {
	if a.agentID(r) == "" {
		fail(w, 403, errors.New("unknown middle server"))
		return
	}
	snap, err := a.buildSnapshot()
	if err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("X-Snap-Hash", snapHash(snap))
	writeJSONResp(w, 200, snap)
}

// POST /api/agent/snapshot-offer: a middle server that served another main
// server hands its copy to this (empty) panel.
func (a *App) handleAgentSnapOffer(w http.ResponseWriter, r *http.Request) {
	id := a.agentID(r)
	if id == "" {
		fail(w, 403, errors.New("unknown middle server"))
		return
	}
	if !a.panelEmpty() {
		fail(w, 409, errors.New("this panel already has users"))
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
	if err != nil {
		fail(w, 400, err)
		return
	}
	snap, err := parseSnapshot(b)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if err := saveOffer(a.store.dir, snapOffer{Via: id, At: time.Now().Unix(), Snap: *snap}); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

// beatSnap fills the heartbeat answer: the copy's hash when this panel has
// users, or a request for a copy when it has none (and none is waiting).
func (a *App) beatSnap(resp *beatResp) {
	if a.panelEmpty() {
		resp.WantSnap = a.loadOffer() == nil
		return
	}
	snapHashMu.Lock()
	defer snapHashMu.Unlock()
	if time.Since(snapHashAt) > 10*time.Minute {
		if s, err := a.buildSnapshot(); err == nil {
			snapHashVal, snapHashAt = snapHash(s), time.Now()
		}
	}
	resp.Snap = snapHashVal
}

var (
	snapHashMu  sync.Mutex
	snapHashVal string
	snapHashAt  time.Time
)

// ---------- CLI: xray-one backup [FILE] / restore FILE ----------

func cliBackup(dir, file string) error {
	a, err := NewApp(dir)
	if err != nil {
		return err
	}
	snap, err := a.buildSnapshot()
	if err != nil {
		return err
	}
	if file == "" {
		file = filepath.Join("/root", "xray-one-backup-"+time.Now().Format("2006-01-02")+".json")
	}
	b, _ := json.MarshalIndent(snap, "", " ")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("Saved %d users to %s\nCopy it to the new server and run: xray-one restore %s\n", len(snap.Clients), file, file)
	return nil
}

// backupMenu: SSH menu option 11.
func backupMenu(dir string) {
	fmt.Println("   1) Save a backup file (users, inbounds, subscription links)")
	fmt.Println("   2) Restore a backup file on this server")
	fmt.Println("   0) Back")
	switch prompt("  › Choose", "") {
	case "1":
		if err := cliBackup(dir, prompt("File", filepath.Join("/root", "xray-one-backup-"+time.Now().Format("2006-01-02")+".json"))); err != nil {
			fmt.Println("Backup failed:", err)
		}
	case "2":
		if err := cliRestore(dir, prompt("File", "")); err != nil {
			fmt.Println("Restore failed:", err)
		}
	}
}

// ---------- CLI: restore ----------

func cliRestore(dir, file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	snap, err := parseSnapshot(b)
	if err != nil {
		return err
	}
	if err := saveOffer(dir, snapOffer{Via: "file", At: time.Now().Unix(), Snap: *snap}); err != nil {
		return err
	}
	fmt.Printf("Backup of %s (%d users) is ready. Open the panel: a bar at the top asks to restore it.\n", orDefault(snap.From, "the old panel"), len(snap.Clients))
	return nil
}

// ---------- middle server side ----------

// agentSnap is the copy a middle server keeps, beside (not inside) the main
// server's folder, so switching main servers keeps it.
type agentSnap struct {
	Hash    string          `json:"hash"`
	From    string          `json:"from"`   // tunnel id on the panel it came from
	Domain  string          `json:"domain"` // that panel's domain
	At      int64           `json:"at"`
	Offered []string        `json:"offered,omitempty"` // tunnel ids it was offered to
	Body    json.RawMessage `json:"body"`
}

// beside the main servers' folders, so removing one (option 2) keeps it
var agentSnapFile = "/etc/xray-one-mid-backup.json"

func agentSnapPath() string { return agentSnapFile }

func loadAgentSnap() *agentSnap {
	b, err := os.ReadFile(agentSnapPath())
	if err != nil {
		return nil
	}
	var s agentSnap
	if json.Unmarshal(b, &s) != nil || len(s.Body) == 0 {
		return nil
	}
	return &s
}

var agentSnapBusy atomic.Bool

// agentSnapSync runs after a good heartbeat: keep the copy fresh (at most
// hourly), or hand it to a new, empty panel once.
func agentSnapSync(c *http.Client, st agentState, br *beatResp) {
	if br == nil || (br.Snap == "" && !br.WantSnap) || !agentSnapBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer agentSnapBusy.Store(false)
		cur := loadAgentSnap()
		base := strings.TrimSuffix(st.Join.Panel, "/")
		auth := func(req *http.Request) {
			req.Header.Set("X-Agent-ID", st.Join.ID)
			req.Header.Set("X-Agent-Token", orDefault(st.Token, st.Join.Join))
		}
		switch {
		case br.Snap != "":
			if cur != nil && (cur.Hash == br.Snap || (cur.From == st.Join.ID && time.Since(time.Unix(cur.At, 0)) < time.Hour)) {
				return
			}
			req, _ := http.NewRequest("GET", base+"/api/agent/snapshot", nil)
			auth(req)
			resp, err := c.Do(req)
			if err != nil {
				return
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 {
				return
			}
			if _, err := parseSnapshot(b); err != nil {
				return
			}
			n := agentSnap{Hash: orDefault(resp.Header.Get("X-Snap-Hash"), br.Snap), From: st.Join.ID, Domain: st.Join.Domain, At: time.Now().Unix(), Body: b}
			out, _ := json.Marshal(n)
			_ = writeAtomic(agentSnapPath(), out)
		case br.WantSnap:
			if cur == nil || cur.From == st.Join.ID || contains(cur.Offered, st.Join.ID) {
				return
			}
			req, _ := http.NewRequest("POST", base+"/api/agent/snapshot-offer", bytes.NewReader(cur.Body))
			req.Header.Set("Content-Type", "application/json")
			auth(req)
			resp, err := c.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			if resp.StatusCode == 200 || resp.StatusCode == 409 {
				fmt.Printf("handed the backup of %s to the new main server\n", cur.Domain)
				cur.Offered = append(cur.Offered, st.Join.ID)
				out, _ := json.Marshal(cur)
				_ = writeAtomic(agentSnapPath(), out)
			}
		}
	}()
}
