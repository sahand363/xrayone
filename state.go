package main

// Panel-only data. Xray never reads this file; removing XRay One leaves the
// core exactly as it is.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type ClientMeta struct {
	Email      string                     `json:"email"`
	SubToken   string                     `json:"subToken"`
	ExpiryUnix int64                      `json:"expiry"`     // 0 = never
	LimitBytes int64                      `json:"limitBytes"` // 0 = unlimited
	Up         int64                      `json:"up"`
	Down       int64                      `json:"down"`
	Note       string                     `json:"note,omitempty"`
	Disabled   bool                       `json:"disabled"`
	Reason     string                     `json:"reason,omitempty"`
	Saved      map[string]json.RawMessage `json:"saved,omitempty"`  // inbound id -> client json while disabled
	Folder     string                     `json:"folder,omitempty"` // client folder (folders.go)
	Follow     []string                   `json:"follow,omitempty"` // inbound folders the client takes whole
	Skip       []string                   `json:"skip,omitempty"`   // inbounds of followed folders the admin unticked
	// limits.go: validity that starts at the first connection, and a
	// traffic counter that goes back to zero every month
	StartDays float64 `json:"startDays,omitempty"` // >0: waiting for first use; expiry = first use + this many days
	Monthly   bool    `json:"monthly,omitempty"`   // traffic resets every month
	ResetAt   int64   `json:"resetAt,omitempty"`   // next monthly reset (0 = starts at first use)
	// ipsiphon_users.go: one extra config per country exit that is on
	CountryExits bool `json:"countryExits,omitempty"`
	// iplimit.go: most distinct IPs online at once (0 = unlimited)
	MaxIPs int `json:"maxIPs,omitempty"`
	// subtemplates.go: this client's subscription page ("" = the global
	// setting, "classic", a built-in palette, or a custom template id)
	SubTemplate string `json:"subTemplate,omitempty"`
	// when the client was made, and when its validity last started (first use)
	Created int64 `json:"created,omitempty"`
	Started int64 `json:"started,omitempty"`
}

type PanelConfig struct {
	Listen string `json:"listen"`
	// the panel's previous address after a port change: middle servers still
	// beat there until they learn the new one, so it keeps answering their
	// /api/agent/ calls on 127.0.0.1 until PrevListenUntil
	PrevListen      string `json:"prevListen,omitempty"`
	PrevListenUntil int64  `json:"prevListenUntil,omitempty"`
	BasePath        string `json:"basePath"`
	User            string `json:"user"`
	PassHash        string `json:"passHash"`
	PublicHost      string `json:"publicHost"`
	SubBase         string `json:"subBase"`
	Domain          string `json:"domain"`
	CertFile        string `json:"certFile"`
	KeyFile         string `json:"keyFile"`
	Managed         bool   `json:"managed"` // certificate issued and renewed by XRay One
	AcmeEmail       string `json:"acmeEmail"`
	LiveOff         bool   `json:"liveOff,omitempty"` // no live per-inbound/client speed reads
	// subscription mirrors (submirror.go): more addresses shown with each
	// subscription, and a subscription-only listener (for Cloudflare)
	SubExtra   string `json:"subExtra,omitempty"`   // comma-separated base addresses
	SubListen  string `json:"subListen,omitempty"`  // ":2053"
	SubCFOnly  bool   `json:"subCFOnly,omitempty"`  // that listener answers Cloudflare's addresses only
	SubTheme   string `json:"subTheme,omitempty"`   // subscription page: "" = default, a palette, or a custom template id (subtemplates.go)
	SubSupport string `json:"subSupport,omitempty"` // support link given to custom subscription page templates
}

// subThemes are the palettes the subscription page knows (subpage.html).
var subThemes = map[string]bool{"x1": true, "x1v": true, "x1m": true}

type Store struct {
	mu      sync.Mutex
	dir     string
	Cfg     PanelConfig            `json:"-"`
	Clients map[string]*ClientMeta `json:"clients"`
	// Relays: extra addresses (relay / CDN IPs) per inbound tag.
	Relays map[string][]Relay `json:"relays"`
	// Tunnels: middle servers; TunnelUse: inbound id -> servers (+ port there).
	Tunnels   []*TunnelServer        `json:"tunnels,omitempty"`
	TunnelCfg TunnelSettings         `json:"tunnelCfg"`
	TunnelUse map[string][]TunnelUse `json:"tunnelUse,omitempty"`
	TunnelMap map[string][]string    `json:"tunnelMap,omitempty"` // v0.4.0, migrated
	// TunnelListen: the listen address a tunneled inbound had before it was
	// closed to the outside (127.0.0.1); put back when its tunnel goes.
	TunnelListen map[string]string `json:"tunnelListen,omitempty"`
	// DirectDL: direct download per inbound id (directdl.go)
	DirectDL  map[string]*DDConf `json:"directDL,omitempty"`
	DDAdopted bool               `json:"ddAdopted,omitempty"`
	// anti-sanction entry (sni.go)
	Sni SniSettings `json:"sni,omitempty"`
	// WARP exit for chosen sites (warp.go)
	Warp WarpSettings `json:"warp,omitempty"`
	// ipsiphon country exits per inbound / site (ipsiphon.go)
	Ips IpsSettings `json:"ipsiphon,omitempty"`
	// SubMaster node link (smnode.go)
	SMNode SMNodeSettings `json:"smNode,omitempty"`
	// folders (folders.go)
	InFolders  []Folder          `json:"inFolders,omitempty"`
	ClFolders  []Folder          `json:"clFolders,omitempty"`
	InFolderOf map[string]string `json:"inFolderOf,omitempty"` // inbound id -> folder id
	renamed    map[string]string // old client name -> new (rename.go)
	// custom subscription page templates (subtemplates.go)
	SubTemplates []SubTemplate `json:"subTemplates,omitempty"`
	// client-side link options per inbound tag (linkopts.go)
	LinkOpts map[string]LinkOpt `json:"linkOpts,omitempty"`
}

type Relay struct {
	Address string    `json:"address"`
	Port    int       `json:"port,omitempty"` // 0 = same as inbound
	Name    string    `json:"name,omitempty"`
	Tunnel  string    `json:"tunnel,omitempty"` // set when the address comes from a tunnel server
	DD      *ddTarget `json:"-"`                // direct download: a -DirectDL link is added beside this one (directdl.go)
}

func (s *Store) RelaysOf(tag string) []Relay {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Relay{}, s.Relays[tag]...)
}

func (s *Store) EditRelays(fn func(m map[string][]Relay)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.Relays)
	return s.saveLocked()
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, Clients: map[string]*ClientMeta{}}
	if b, err := os.ReadFile(filepath.Join(dir, "panel.json")); err == nil {
		_ = json.Unmarshal(b, &s.Cfg)
	}
	if s.Cfg.Listen == "" {
		s.Cfg.Listen = "127.0.0.1:2096"
	}
	s.Cfg.BasePath = normBase(s.Cfg.BasePath)
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		_ = json.Unmarshal(b, s)
		if s.Clients == nil {
			s.Clients = map[string]*ClientMeta{}
		}
	}
	if s.Relays == nil {
		s.Relays = map[string][]Relay{}
	}
	if s.TunnelUse == nil {
		s.TunnelUse = map[string][]TunnelUse{}
	}
	if len(s.TunnelMap) > 0 {
		for ib, ids := range s.TunnelMap {
			for _, id := range ids {
				s.TunnelUse[ib] = append(s.TunnelUse[ib], TunnelUse{Server: id})
			}
		}
		s.TunnelMap = nil
		_ = s.saveLocked()
	}
	// a create cut short (panel restarted mid-way): show the server; its
	// config is applied on the next change or heartbeat
	for _, t := range s.Tunnels {
		t.Pending = false
	}
	if s.migrateDedicated() {
		_ = s.saveLocked()
	}
	return s, nil
}

func normBase(p string) string {
	p = "/" + strings.Trim(p, "/") + "/"
	if p == "//" {
		return "/"
	}
	return p
}

func (s *Store) SaveCfg() error {
	b, _ := json.MarshalIndent(s.Cfg, "", "  ")
	return writeAtomic(filepath.Join(s.dir, "panel.json"), b)
}

// saveLocked must be called with s.mu held.
func (s *Store) saveLocked() error {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := filepath.Join(s.dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "state.json"))
}

func (s *Store) Meta(email string) *ClientMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.Clients[email]
	if m == nil {
		m = &ClientMeta{Email: email, SubToken: randHex(16), Created: time.Now().Unix()}
		s.Clients[email] = m
		_ = s.saveLocked()
	}
	cp := *m
	return &cp
}

func (s *Store) Update(email string, fn func(m *ClientMeta)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.Clients[email]
	if m == nil {
		m = &ClientMeta{Email: email, SubToken: randHex(16), Created: time.Now().Unix()}
		s.Clients[email] = m
	}
	fn(m)
	_ = s.saveLocked()
}

func (s *Store) Forget(email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Clients, email)
	_ = s.saveLocked()
}

func (s *Store) ByToken(tok string) *ClientMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.Clients {
		if m.SubToken == tok && tok != "" {
			cp := *m
			return &cp
		}
	}
	return nil
}

func (s *Store) All() []ClientMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []ClientMeta{}
	for _, m := range s.Clients {
		out = append(out, *m)
	}
	return out
}

// ---------- background install / update job ----------

type Job struct {
	mu      sync.Mutex
	Running bool      `json:"running"`
	Action  string    `json:"action"`
	Log     string    `json:"log"`
	OK      bool      `json:"ok"`
	Done    time.Time `json:"done"`
}

type lockedWriter struct{ j *Job }

func (w lockedWriter) Write(p []byte) (int, error) {
	w.j.mu.Lock()
	defer w.j.mu.Unlock()
	w.j.Log += string(bytes.ReplaceAll(p, []byte("\r"), []byte("\n")))
	if len(w.j.Log) > 200000 {
		w.j.Log = w.j.Log[len(w.j.Log)-200000:]
	}
	return len(p), nil
}

const installScript = "https://github.com/XTLS/Xray-install/raw/main/install-release.sh"

// installFlags: the XTLS script stops "xray.service" whenever some unit name
// holds the word xray (xray-one.service does) and a process named xray runs
// (another panel's core). With no xray.service loaded that stop fails and the
// install aborts, so skip the script's own stop/restart then; enableRestartCore
// starts the new unit afterwards anyway.
func installFlags() string {
	if st, _ := run(5*time.Second, "systemctl", "show", "xray.service", "-p", "LoadState", "--value"); st != "loaded" {
		return " --manually-restart-later"
	}
	return ""
}

// StartCoreJob installs or updates Xray with the official XTLS script.
// The script keeps the existing config.json, so updating never touches it.
func (j *Job) StartCoreJob(action, version string) bool {
	j.mu.Lock()
	if j.Running {
		j.mu.Unlock()
		return false
	}
	j.Running, j.Action, j.Log, j.OK = true, action, "", false
	j.mu.Unlock()
	go func() {
		if version == "" {
			version = latestXrayTag()
		}
		cmdline := "set -e; curl -fsSL " + installScript + " -o /tmp/xray-install.sh; bash /tmp/xray-install.sh install" + installFlags()
		if version != "" {
			cmdline += " --version " + version
		}
		cmd := exec.Command("bash", "-c", cmdline)
		w := lockedWriter{j}
		cmd.Stdout, cmd.Stderr = w, w
		err := cmd.Run()
		if err == nil {
			if _, rerr := enableRestartCore(); rerr != nil {
				fmt.Fprintln(w, rerr)
			}
		}
		j.mu.Lock()
		j.Running, j.OK, j.Done = false, err == nil, time.Now()
		if err != nil {
			j.Log += "\n" + err.Error()
		}
		j.mu.Unlock()
	}()
	return true
}

func (j *Job) Snapshot() Job {
	j.mu.Lock()
	defer j.mu.Unlock()
	return Job{Running: j.Running, Action: j.Action, Log: j.Log, OK: j.OK, Done: j.Done}
}
