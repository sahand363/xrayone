package main

// ipsiphon, WireGuard model 2: Proton VPN Free. The admin types the Proton
// username and password (and a 2FA code when the account has one) once. The
// panel logs in through Proton's API (SRP, github.com/ProtonMail/go-srp, the
// same flow as Proton's own Linux client), lists the free countries, and for
// every country the admin ticks it makes a persistent WireGuard certificate
// on the least loaded free server there. Each country runs as its own small
// Xray (unit xo-proton-<cc>) with one userspace WireGuard outbound
// (noKernelTun: no TUN device, no host route), a SOCKS inbound on
// 127.0.0.1:<port>, DNS asked of Proton's resolver inside the tunnel, and no
// direct/freedom outbound at all: when the tunnel is down nothing leaves.
//
// Stored (in /etc/xray-one/proton, 0700, files 0600): per account the
// username, the session UID + refresh token (to change countries later) and
// per country the WireGuard private key and peer. The password is never
// stored or logged. Free plans allow few connections (the API said
// MaxConnect=2 on a test account; starting 10 at once got 6 keys cut), so the
// panel allows 4 countries per account at most and warns above MaxConnect,
// and a country can be active on one account only.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	srp "github.com/ProtonMail/go-srp"
	"golang.org/x/crypto/curve25519"
)

var (
	pvDir     = "/etc/xray-one/proton" // vars so tests can point them elsewhere
	pvAPI     = "https://vpn-api.proton.me"
	pvUnitDir = "/etc/systemd/system"
)

const (
	pvUnit    = "xo-proton-"
	pvMaxPer  = 4 // countries per account (hard limit)
	pvVersion = "7.0.0"
)

// pvCountries: Proton Free's countries (Tier 0 logicals, Dec 2026) and the
// local SOCKS port each one gets.
var pvCountries = []struct {
	CC   string `json:"cc"`
	Name string `json:"name"`
	Port int    `json:"port"`
}{
	{"ca", "Canada", 42101}, {"ch", "Switzerland", 42102}, {"jp", "Japan", 42103}, {"mx", "Mexico", 42104},
	{"nl", "Netherlands", 42105}, {"no", "Norway", 42106}, {"pl", "Poland", 42107}, {"ro", "Romania", 42108},
	{"sg", "Singapore", 42109}, {"us", "United States", 42110},
}

func pvPortOf(cc string) int {
	for _, c := range pvCountries {
		if c.CC == cc {
			return c.Port
		}
	}
	return 0
}

type pvCountry struct {
	CC      string `json:"cc"`
	Server  string `json:"server"` // logical name, PL-FREE#13
	City    string `json:"city,omitempty"`
	EntryIP string `json:"entryIP"`
	PeerPub string `json:"peerPub"`
	Key     string `json:"key"` // WireGuard (x25519) private key, base64
	Serial  string `json:"serial,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Created int64  `json:"created"`
}

type pvAccount struct {
	ID         string                `json:"id"`
	Username   string                `json:"username"`
	Plan       string                `json:"plan,omitempty"`
	MaxConnect int                   `json:"maxConnect,omitempty"`
	UID        string                `json:"uid,omitempty"`
	Refresh    string                `json:"refresh,omitempty"`
	Countries  map[string]*pvCountry `json:"countries"`
	Added      int64                 `json:"added"`
}

var pvMu sync.Mutex

func pvLoad() []*pvAccount {
	b, err := os.ReadFile(filepath.Join(pvDir, "accounts.json"))
	if err != nil {
		return nil
	}
	var l []*pvAccount
	if json.Unmarshal(b, &l) != nil {
		return nil
	}
	for _, a := range l {
		if a.Countries == nil {
			a.Countries = map[string]*pvCountry{}
		}
	}
	return l
}

func pvSave(l []*pvAccount) error {
	if err := os.MkdirAll(pvDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(pvDir, 0o700)
	b, _ := json.MarshalIndent(l, "", " ")
	tmp := filepath.Join(pvDir, ".accounts.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(pvDir, "accounts.json"))
}

// pvExits: every Proton country the panel has a certificate for.
func pvExits() []ipsExit {
	var out []ipsExit
	for _, a := range pvLoad() {
		for cc := range a.Countries {
			if p := pvPortOf(cc); p > 0 {
				out = append(out, ipsExit{ID: ipsModelPV + "-" + cc, Model: ipsModelPV, CC: cc, Port: p, Unit: pvUnit + cc})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// ---------- Proton API ----------

type pvSession struct {
	UID, Access, Refresh string
	HV                   map[string]string // human verification headers for a retry
}

type pvAPIErr struct {
	HTTP    int
	Code    int
	Message string
	Details json.RawMessage
}

func (e *pvAPIErr) Error() string {
	return fmt.Sprintf("Proton: %s (code %d)", orDefault(e.Message, "error"), e.Code)
}

var pvHTTP = &http.Client{Timeout: 25 * time.Second}

func pvCall(s *pvSession, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, pvAPI+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("x-pm-appversion", "linux-vpn-gui@"+pvVersion+"+x86_64")
	req.Header.Set("User-Agent", "ProtonVPN/"+pvVersion+" (Linux; ubuntu/22.04)")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s != nil {
		if s.UID != "" {
			req.Header.Set("x-pm-uid", s.UID)
		}
		if s.Access != "" {
			req.Header.Set("Authorization", "Bearer "+s.Access)
		}
		for k, v := range s.HV {
			req.Header.Set(k, v)
		}
	}
	resp, err := pvHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("Proton API not reachable: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	var head struct {
		Code    int             `json:"Code"`
		Error   string          `json:"Error"`
		Details json.RawMessage `json:"Details"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return fmt.Errorf("Proton API answered HTTP %d without JSON", resp.StatusCode)
	}
	if head.Code != 1000 && head.Code != 1001 {
		return &pvAPIErr{HTTP: resp.StatusCode, Code: head.Code, Message: head.Error, Details: head.Details}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// pvLoginResult tells the page what happened.
type pvLoginResult struct {
	Session  *pvSession
	Need2FA  bool
	HVURL    string
	HVToken  string
	HVMethod []string
}

// pvLogin runs Proton's SRP login. password is zeroed by the caller.
func pvLogin(username string, password []byte, code string, hvToken, hvType string) (*pvLoginResult, error) {
	pre := &pvSession{}
	if hvToken != "" {
		pre.HV = map[string]string{"x-pm-human-verification-token": hvToken, "x-pm-human-verification-token-type": orDefault(hvType, "captcha")}
	}
	var info struct {
		Modulus, ServerEphemeral, Salt, SRPSession string
		Version                                    int
	}
	if err := pvCall(pre, "POST", "/auth/info", map[string]string{"Username": username}, &info); err != nil {
		return pvHVResult(err)
	}
	auth, err := srp.NewAuth(info.Version, username, password, info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return nil, fmt.Errorf("Proton login: %v", err)
	}
	pr, err := auth.GenerateProofs(2048)
	if err != nil {
		return nil, fmt.Errorf("Proton login: %v", err)
	}
	var ar struct {
		UID, AccessToken, RefreshToken, ServerProof string
		TwoFA                                       struct {
			Enabled int `json:"Enabled"`
		} `json:"2FA"`
	}
	err = pvCall(pre, "POST", "/auth", map[string]any{
		"Username": username, "ClientEphemeral": base64.StdEncoding.EncodeToString(pr.ClientEphemeral),
		"ClientProof": base64.StdEncoding.EncodeToString(pr.ClientProof), "SRPSession": info.SRPSession}, &ar)
	if err != nil {
		var ae *pvAPIErr
		if errors.As(err, &ae) && (ae.Code == 8002 || ae.Code == 2028 && strings.Contains(strings.ToLower(ae.Message), "password")) {
			return nil, errors.New("Proton: wrong username or password")
		}
		return pvHVResult(err)
	}
	sp, _ := base64.StdEncoding.DecodeString(ar.ServerProof)
	if len(sp) == 0 || !bytes.Equal(sp, pr.ExpectedServerProof) {
		return nil, errors.New("Proton login: the server proof did not match (not Proton's server?)")
	}
	s := &pvSession{UID: ar.UID, Access: ar.AccessToken, Refresh: ar.RefreshToken}
	if ar.TwoFA.Enabled&1 != 0 {
		code = strings.TrimSpace(code)
		if code == "" {
			return &pvLoginResult{Need2FA: true}, nil
		}
		if err := pvCall(s, "POST", "/auth/2fa", map[string]string{"TwoFactorCode": code}, nil); err != nil {
			var ae *pvAPIErr
			if errors.As(err, &ae) {
				return &pvLoginResult{Need2FA: true}, fmt.Errorf("Proton: the 2FA code was not accepted (%s)", ae.Message)
			}
			return nil, err
		}
	} else if ar.TwoFA.Enabled != 0 {
		return nil, errors.New("Proton: this account uses a security key (FIDO2) for 2FA; add a TOTP code method or use another account")
	}
	return &pvLoginResult{Session: s}, nil
}

// pvHVResult turns code 9001 into a human-verification answer.
func pvHVResult(err error) (*pvLoginResult, error) {
	var ae *pvAPIErr
	if errors.As(err, &ae) && ae.Code == 9001 {
		var d struct {
			HumanVerificationToken   string
			HumanVerificationMethods []string
			WebUrl                   string
		}
		_ = json.Unmarshal(ae.Details, &d)
		u := d.WebUrl
		if u == "" && d.HumanVerificationToken != "" {
			u = "https://verify.proton.me/?methods=" + strings.Join(d.HumanVerificationMethods, ",") + "&token=" + d.HumanVerificationToken
		}
		return &pvLoginResult{HVURL: u, HVToken: d.HumanVerificationToken, HVMethod: d.HumanVerificationMethods}, nil
	}
	return nil, err
}

// pvRefresh gets a fresh access token from a stored refresh token.
func pvRefresh(a *pvAccount) (*pvSession, error) {
	if a.UID == "" || a.Refresh == "" {
		return nil, errors.New("no saved session: log in again")
	}
	var r struct{ UID, AccessToken, RefreshToken string }
	err := pvCall(&pvSession{UID: a.UID}, "POST", "/auth/refresh", map[string]string{
		"ResponseType": "token", "GrantType": "refresh_token", "RefreshToken": a.Refresh, "RedirectURI": "http://protonmail.ch"}, &r)
	if err != nil {
		return nil, fmt.Errorf("the saved Proton session expired, log in again (%v)", err)
	}
	a.UID, a.Refresh = orDefault(r.UID, a.UID), r.RefreshToken
	return &pvSession{UID: a.UID, Access: r.AccessToken, Refresh: r.RefreshToken}, nil
}

type pvLogical struct {
	Name        string
	ExitCountry string
	City        string
	Tier        int
	Features    int
	Status      int
	Load        int
	Servers     []struct {
		EntryIP         string
		X25519PublicKey string
		Label           string
		Status          int
	}
}

func pvFree(s *pvSession) ([]pvLogical, error) {
	var r struct{ LogicalServers []pvLogical }
	if err := pvCall(s, "GET", "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true", nil, &r); err != nil {
		return nil, err
	}
	var out []pvLogical
	for _, l := range r.LogicalServers {
		if l.Tier == 0 && l.Features&3 == 0 {
			out = append(out, l)
		}
	}
	return out, nil
}

// pvPick: the least loaded online free server of a country.
func pvPick(free []pvLogical, cc string) (pvLogical, int, bool) {
	var c []pvLogical
	for _, l := range free {
		if strings.EqualFold(l.ExitCountry, cc) && l.Status == 1 {
			c = append(c, l)
		}
	}
	sort.SliceStable(c, func(i, j int) bool { return c[i].Load < c[j].Load })
	for _, l := range c {
		for i, s := range l.Servers {
			if s.Status == 1 && s.X25519PublicKey != "" && s.EntryIP != "" {
				return l, i, true
			}
		}
	}
	return pvLogical{}, 0, false
}

// pvKeys: an Ed25519 key for the certificate and the X25519 key WireGuard
// uses, derived the same way Proton's client does (key_mgr.py).
func pvKeys() (pubPEM string, wgPriv, wgPub []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", nil, nil, err
	}
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	h := sha512.Sum512(priv.Seed())
	x := h[:32]
	x[0] &= 248
	x[31] &= 127
	x[31] |= 64
	xp, err := curve25519.X25519(x, curve25519.Basepoint)
	if err != nil {
		return "", nil, nil, err
	}
	return pubPEM, append([]byte{}, x...), xp, nil
}

func pvCert(s *pvSession, l pvLogical, si int, device string) (*pvCountry, error) {
	pubPEM, wsk, wpk, err := pvKeys()
	if err != nil {
		return nil, err
	}
	srv := l.Servers[si]
	feats := map[string]any{"NetShieldLevel": 0, "RandomNAT": true, "PortForwarding": false, "SplitTCP": true,
		"peerName": l.Name, "peerIp": srv.EntryIP, "peerPublicKey": srv.X25519PublicKey, "platform": "Linux"}
	if srv.Label != "" {
		feats["Bouncing"] = srv.Label
	}
	body := map[string]any{"ClientPublicKey": pubPEM, "Mode": "persistent", "DeviceName": device, "Features": feats}
	var r struct {
		SerialNumber         any
		ExpirationTime       int64
		ClientKeyFingerprint string
	}
	if err := pvCall(s, "POST", "/vpn/v1/certificate", body, &r); err != nil {
		body["Features"] = map[string]any{"peerName": l.Name, "peerIp": srv.EntryIP, "peerPublicKey": srv.X25519PublicKey, "platform": "Linux"}
		if err2 := pvCall(s, "POST", "/vpn/v1/certificate", body, &r); err2 != nil {
			return nil, err2
		}
	}
	fp := sha512.Sum512(wpk)
	if r.ClientKeyFingerprint != "" && r.ClientKeyFingerprint != base64.StdEncoding.EncodeToString(fp[:]) {
		return nil, errors.New("Proton returned a certificate for another key")
	}
	return &pvCountry{CC: strings.ToLower(l.ExitCountry), Server: l.Name, City: l.City, EntryIP: srv.EntryIP, PeerPub: srv.X25519PublicKey,
		Key: base64.StdEncoding.EncodeToString(wsk), Serial: fmt.Sprint(r.SerialNumber), Expires: r.ExpirationTime, Created: time.Now().Unix()}, nil
}

// ---------- helper Xray per country ----------

func pvXrayBin() string {
	if c := DetectCore(); c.Bin != "" {
		return c.Bin
	}
	return "/usr/local/bin/xray"
}

// pvHelperConfig: SOCKS in, WireGuard out, DNS through the tunnel, and no
// way out other than the tunnel.
func pvHelperConfig(c *pvCountry, port int) []byte {
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"dns": map[string]any{"servers": []any{map[string]any{"address": "10.2.0.1", "port": 53}}, "queryStrategy": "UseIPv4",
			"disableFallback": true, "tag": "pv-dns"},
		"inbounds": []any{map[string]any{"tag": "pv-in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"}}},
		"outbounds": []any{
			map[string]any{"tag": "pv-wg", "protocol": "wireguard", "settings": map[string]any{
				"secretKey": c.Key, "address": []string{"10.2.0.2/32"}, "mtu": 1420, "noKernelTun": true, "domainStrategy": "ForceIPv4",
				"peers": []any{map[string]any{"publicKey": c.PeerPub, "endpoint": c.EntryIP + ":51820", "allowedIPs": []string{"0.0.0.0/0"}, "keepAlive": 25}}}},
			map[string]any{"tag": "pv-block", "protocol": "blackhole"}},
		"routing": map[string]any{"domainStrategy": "AsIs", "rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{"pv-dns"}, "outboundTag": "pv-wg"},
			map[string]any{"type": "field", "inboundTag": []string{"pv-in"}, "outboundTag": "pv-wg"},
			map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "pv-block"}}},
	}
	b, _ := json.MarshalIndent(cfg, "", " ")
	return b
}

func pvWriteHelper(c *pvCountry) error {
	port := pvPortOf(c.CC)
	if port == 0 {
		return fmt.Errorf("unknown Proton country %s", c.CC)
	}
	if err := os.MkdirAll(pvDir, 0o700); err != nil {
		return err
	}
	cp := filepath.Join(pvDir, "xray-"+c.CC+".json")
	if err := os.WriteFile(cp, pvHelperConfig(c, port), 0o600); err != nil {
		return err
	}
	bin := pvXrayBin()
	if out, err := run(20*time.Second, bin, "run", "-test", "-c", cp); err != nil {
		return fmt.Errorf("xray refused the %s WireGuard config: %s", strings.ToUpper(c.CC), tailLines(out, 3))
	}
	unit := fmt.Sprintf(`[Unit]
Description=XRay One Proton WireGuard exit %s (SOCKS5 127.0.0.1:%d)
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=%s run -c %s
Restart=always
RestartSec=5
MemoryMax=100M
Nice=5
CPUWeight=50
[Install]
WantedBy=multi-user.target
`, strings.ToUpper(c.CC), port, bin, cp)
	if err := os.WriteFile(filepath.Join(pvUnitDir, pvUnit+c.CC+".service"), []byte(unit), 0o644); err != nil {
		return err
	}
	_, err := run(20*time.Second, "systemctl", "daemon-reload")
	return err
}

func pvDropHelper(cc string) {
	_, _ = run(30*time.Second, "systemctl", "disable", "--now", pvUnit+cc)
	_ = os.Remove(filepath.Join(pvUnitDir, pvUnit+cc+".service"))
	_ = os.Remove(filepath.Join(pvDir, "xray-"+cc+".json"))
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
}

// ---------- pending logins (in memory, 15 minutes) ----------

type pvPending struct {
	User       string
	Sess       *pvSession
	Plan       string
	MaxConnect int
	Free       []pvLogical
	At         time.Time
}

var pvPend = struct {
	sync.Mutex
	m map[string]*pvPending
}{m: map[string]*pvPending{}}

func pvTakePending(id string) *pvPending {
	pvPend.Lock()
	defer pvPend.Unlock()
	for k, p := range pvPend.m {
		if time.Since(p.At) > 15*time.Minute {
			delete(pvPend.m, k)
		}
	}
	return pvPend.m[id]
}

// pvCountriesView: the free countries with how many servers are online and
// which account (if any) uses each.
func pvCountriesView(free []pvLogical, accts []*pvAccount) []map[string]any {
	var out []map[string]any
	for _, c := range pvCountries {
		x := map[string]any{"cc": c.CC, "name": c.Name, "port": c.Port}
		if free != nil {
			n, best := 0, 101
			for _, l := range free {
				if strings.EqualFold(l.ExitCountry, c.CC) && l.Status == 1 {
					n++
					if l.Load < best {
						best = l.Load
					}
				}
			}
			x["servers"] = n
			if n > 0 {
				x["load"] = best
			}
		}
		for _, a := range accts {
			if _, ok := a.Countries[c.CC]; ok {
				x["usedBy"] = a.ID
				x["usedByName"] = a.Username
			}
		}
		out = append(out, x)
	}
	return out
}

// pvInfo: the Proton part of GET /api/ipsiphon.
func pvInfo(ps IpsSettings) map[string]any {
	accts := pvLoad()
	var units []ipsExit
	for _, a := range accts {
		for cc := range a.Countries {
			units = append(units, ipsExit{ID: ipsModelPV + "-" + cc, Unit: pvUnit + cc})
		}
	}
	ipsFillStates(units)
	st := map[string]string{}
	for _, u := range units {
		st[u.ID] = u.State
	}
	var al []map[string]any
	for _, a := range accts {
		var cl []map[string]any
		var ccs []string
		for cc := range a.Countries {
			ccs = append(ccs, cc)
		}
		sort.Strings(ccs)
		for _, cc := range ccs {
			c := a.Countries[cc]
			id := ipsModelPV + "-" + cc
			cl = append(cl, map[string]any{"cc": cc, "id": id, "port": pvPortOf(cc), "server": c.Server, "city": c.City,
				"state": st[id], "on": !ps.Off[id], "expires": c.Expires})
		}
		al = append(al, map[string]any{"id": a.ID, "username": a.Username, "plan": a.Plan, "maxConnect": a.MaxConnect,
			"countries": cl, "session": a.Refresh != "", "max": pvMaxPer})
	}
	return map[string]any{"accounts": al, "countries": pvCountriesView(nil, accts), "max": pvMaxPer}
}

var rePVUser = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,128}$`)

// handlePVLogin: username + password (+ 2FA code, + a solved human
// verification token) -> a pending login with the free countries.
func (a *App) handlePVLogin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
		HVToken  string `json:"hvToken"`
		HVType   string `json:"hvType"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	pass := []byte(b.Password)
	b.Password = ""
	defer func() {
		for i := range pass {
			pass[i] = 0
		}
	}()
	b.Username = strings.TrimSpace(b.Username)
	if !rePVUser.MatchString(b.Username) {
		fail(w, 400, errors.New("enter the Proton username or email"))
		return
	}
	if len(pass) == 0 || len(pass) > 512 {
		fail(w, 400, errors.New("enter the Proton password"))
		return
	}
	res, err := pvLogin(b.Username, pass, b.Code, b.HVToken, b.HVType)
	if res != nil && res.HVURL != "" {
		writeJSONResp(w, 200, map[string]any{"hv": map[string]any{"url": res.HVURL, "token": res.HVToken, "methods": res.HVMethod}})
		return
	}
	if res != nil && res.Need2FA {
		m := map[string]any{"need2fa": true}
		if err != nil {
			m["error"] = err.Error()
		}
		writeJSONResp(w, 200, m)
		return
	}
	if err != nil {
		fail(w, 400, err)
		return
	}
	p := &pvPending{User: b.Username, Sess: res.Session, At: time.Now()}
	var v struct {
		VPN struct {
			PlanName   string
			MaxConnect int
		}
	}
	if pvCall(res.Session, "GET", "/vpn/v2", nil, &v) == nil {
		p.Plan, p.MaxConnect = v.VPN.PlanName, v.VPN.MaxConnect
	}
	if p.Free, err = pvFree(res.Session); err != nil {
		fail(w, 502, fmt.Errorf("logged in, but the server list failed: %v", err))
		return
	}
	id := randHex(8)
	pvPend.Lock()
	pvPend.m[id] = p
	pvPend.Unlock()
	accts := pvLoad()
	var mine []string
	for _, ac := range accts {
		if strings.EqualFold(ac.Username, b.Username) {
			for cc := range ac.Countries {
				mine = append(mine, cc)
			}
		}
	}
	sort.Strings(mine)
	writeJSONResp(w, 200, map[string]any{"login": id, "username": b.Username, "plan": p.Plan, "maxConnect": p.MaxConnect,
		"countries": pvCountriesView(p.Free, accts), "mine": mine, "max": pvMaxPer})
}

// handlePVSave: the countries one account should run. New ones get a
// certificate and their own helper Xray; unticked ones are stopped and their
// keys deleted. Works on a pending login or, with "account", on a saved
// account through its refresh token.
func (a *App) handlePVSave(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Login     string   `json:"login"`
		Account   string   `json:"account"`
		Countries []string `json:"countries"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	want := map[string]bool{}
	for _, cc := range b.Countries {
		cc = strings.ToLower(strings.TrimSpace(cc))
		if pvPortOf(cc) == 0 {
			fail(w, 400, fmt.Errorf("unknown Proton country %q", cc))
			return
		}
		want[cc] = true
	}
	if len(want) > pvMaxPer {
		fail(w, 400, fmt.Errorf("at most %d countries per Proton account (free accounts get cut off above their limit)", pvMaxPer))
		return
	}
	pvMu.Lock()
	defer pvMu.Unlock()
	accts := pvLoad()
	var acct *pvAccount
	var sess *pvSession
	var free []pvLogical
	if b.Login != "" {
		p := pvTakePending(b.Login)
		if p == nil {
			fail(w, 409, errors.New("the Proton login expired: log in again"))
			return
		}
		for _, x := range accts {
			if strings.EqualFold(x.Username, p.User) {
				acct = x
			}
		}
		if acct == nil {
			acct = &pvAccount{ID: randHex(4), Username: p.User, Countries: map[string]*pvCountry{}, Added: time.Now().Unix()}
			accts = append(accts, acct)
		}
		acct.Plan, acct.MaxConnect, acct.UID, acct.Refresh = p.Plan, p.MaxConnect, p.Sess.UID, p.Sess.Refresh
		sess, free = p.Sess, p.Free
	} else {
		for _, x := range accts {
			if x.ID == b.Account {
				acct = x
			}
		}
		if acct == nil {
			fail(w, 404, errors.New("account not found"))
			return
		}
	}
	for cc := range want {
		for _, o := range accts {
			if o != acct {
				if _, ok := o.Countries[cc]; ok {
					fail(w, 409, fmt.Errorf("%s is already active on Proton account %s", strings.ToUpper(cc), o.Username))
					return
				}
			}
		}
	}
	ps := a.store.ipsCopy()
	// removals first (frees connections on Proton's side)
	for cc := range acct.Countries {
		if !want[cc] {
			if err := ipsInUse(ps, ipsModelPV+"-"+cc); err != nil {
				fail(w, 409, err)
				return
			}
		}
	}
	for cc := range acct.Countries {
		if !want[cc] {
			pvDropHelper(cc)
			delete(acct.Countries, cc)
			delete(ps.Domains, ipsModelPV+"-"+cc)
		}
	}
	var errs []string
	for _, cc := range pvSorted(want) {
		if _, ok := acct.Countries[cc]; ok {
			continue
		}
		if sess == nil {
			s, err := pvRefresh(acct)
			if err != nil {
				fail(w, 409, err)
				return
			}
			sess = s
		}
		if free == nil {
			f, err := pvFree(sess)
			if err != nil {
				fail(w, 502, err)
				return
			}
			free = f
		}
		l, si, ok := pvPick(free, cc)
		if !ok {
			errs = append(errs, strings.ToUpper(cc)+": no online free server")
			continue
		}
		c, err := pvCert(sess, l, si, "xray-one-"+cc)
		if err != nil {
			errs = append(errs, strings.ToUpper(cc)+": "+err.Error())
			continue
		}
		c.CC = cc
		if err := pvWriteHelper(c); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		acct.Countries[cc] = c
		delete(ps.Off, ipsModelPV+"-"+cc)
	}
	if err := pvSave(accts); err != nil {
		fail(w, 500, err)
		return
	}
	// start what should run
	if !ps.ModelOff[ipsModelPV] {
		for cc := range acct.Countries {
			if !ps.Off[ipsModelPV+"-"+cc] {
				_, _ = run(30*time.Second, "systemctl", "enable", "--now", pvUnit+cc)
			}
		}
	}
	if err := a.applyIps(ps); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		fail(w, 502, errors.New(strings.Join(errs, "; ")))
		return
	}
	a.handleIpsGet(w, r)
}

func pvSorted(m map[string]bool) []string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// handlePVRemove: drop one saved account (its countries stop; their keys
// and the session token are deleted from this server).
func (a *App) handlePVRemove(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Account string `json:"account"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	pvMu.Lock()
	defer pvMu.Unlock()
	accts := pvLoad()
	ps := a.store.ipsCopy()
	var keep []*pvAccount
	found := false
	for _, x := range accts {
		if x.ID != b.Account {
			keep = append(keep, x)
			continue
		}
		found = true
		for cc := range x.Countries {
			if err := ipsInUse(ps, ipsModelPV+"-"+cc); err != nil {
				fail(w, 409, err)
				return
			}
		}
		for cc := range x.Countries {
			pvDropHelper(cc)
			delete(ps.Domains, ipsModelPV+"-"+cc)
		}
	}
	if !found {
		fail(w, 404, errors.New("account not found"))
		return
	}
	if keep == nil {
		keep = []*pvAccount{}
	}
	if err := pvSave(keep); err != nil {
		fail(w, 500, err)
		return
	}
	if err := a.applyIps(ps); err != nil {
		fail(w, 500, err)
		return
	}
	a.handleIpsGet(w, r)
}

func pvUninstallCLI() {
	l := pvLoad()
	if len(l) == 0 {
		return
	}
	fmt.Println("ipsiphon: Proton WireGuard exits (xo-proton-* services, keys in " + pvDir + ").")
	if !yes("Also remove the Proton exits and their keys?") {
		return
	}
	for _, a := range l {
		for cc := range a.Countries {
			pvDropHelper(cc)
		}
	}
	_ = os.RemoveAll(pvDir)
	fmt.Println("Proton exits removed.")
}
