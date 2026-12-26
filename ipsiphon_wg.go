package main

// ipsiphon, WireGuard model: hide.me free locations through HideRoute
// (github.com/icubaby/HideRoute). HideRoute is not shipped with XRay One (its
// license is all-rights-reserved): the embedded ipsiphon-hideroute.sh
// downloads it from upstream at a pinned commit, checks the files against
// their hashes and applies our own patch (ipsiphon-hideroute.patch):
//   1. kill switch: microsocks runs as nobody and nobody may leave the netns
//      only through lo or the WireGuard iface, so a dropped tunnel means no
//      traffic instead of the server's own address;
//   2. DNS: port 53 from nobody goes to hide.me's in-tunnel resolver (hide.me
//      blocks public resolvers in its tunnels).
// A location is used only when both patches are in place.
//
// One hide.me free account allows one connection, so each country gets its
// own account. The admin types the username and password once: the password
// goes to the hide.me client on a pty (`hide.me token`, never on its command
// line), the access token and meta.env are written like HideRoute's own
// login does, and the password is not kept anywhere. The location is then
// pinned to that account in locations.db and hideroute@<id> is started.
// A HideRoute already on the server (installed by hand, locations already
// running) is adopted as it is: nothing is reinstalled or restarted.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed ipsiphon-hideroute.sh
var hrScript []byte

//go:embed ipsiphon-hideroute.patch
var hrPatch []byte

// paths (vars so tests can point them at a temp dir)
var (
	hrDir    = "/opt/hideroute"
	hrConf   = "/etc/hideroute"
	hrState  = "/var/lib/hideroute"
	hrHideMe = "/opt/hide.me"
)

const hrCommit = "8b17b6a"

// wgLocations: the hide.me free locations we tested, with HideRoute's
// default location id and port for each.
var wgLocations = []struct {
	CC   string `json:"cc"`
	Name string `json:"name"`
	Loc  int    `json:"loc"`
	Port int    `json:"port"`
	Host string `json:"host"`
}{
	{"nl", "Netherlands", 1, 41101, "free-nl.hideservers.net"},
	{"gb", "United Kingdom", 5, 41105, "free-uk.hideservers.net"},
	{"fi", "Finland", 7, 41107, "free-fi.hideservers.net"},
}

func wgLocOf(cc string) (int, string, bool) {
	for _, l := range wgLocations {
		if l.CC == cc {
			return l.Loc, l.Host, true
		}
	}
	return 0, "", false
}

// hrRow: one line of locations.db: id|code|name|tier|host|port|bw|account
type hrRow struct {
	ID      int
	Code    string
	Name    string
	Tier    string
	Host    string
	Port    int
	Account string
}

func hrReadDB() map[int]hrRow {
	b, err := os.ReadFile(filepath.Join(hrConf, "locations.db"))
	if err != nil {
		return nil
	}
	out := map[int]hrRow{}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(ln), "|")
		if len(f) < 8 {
			continue
		}
		id, err1 := strconv.Atoi(f[0])
		port, err2 := strconv.Atoi(f[5])
		if err1 != nil || err2 != nil {
			continue
		}
		out[id] = hrRow{id, f[1], f[2], f[3], f[4], port, f[7]}
	}
	return out
}

// hrSetAccount pins location id to acc ("auto" unpins) in locations.db,
// leaving every other line as it is.
func hrSetAccount(id int, acc string) error {
	p := filepath.Join(hrConf, "locations.db")
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	found := false
	for i, ln := range lines {
		f := strings.Split(ln, "|")
		if len(f) >= 8 && f[0] == strconv.Itoa(id) {
			f[7] = acc
			lines[i] = strings.Join(f, "|")
			found = true
		}
	}
	if !found {
		return fmt.Errorf("location %d is not in %s", id, p)
	}
	tmp := p + ".xo-tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

var reMeta = regexp.MustCompile(`^([a-z_]+)="?([^"]*)"?$`)

func hrMeta(acc string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(filepath.Join(hrConf, "accounts", acc, "meta.env"))
	if err != nil {
		return out
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if m := reMeta.FindStringSubmatch(strings.TrimSpace(ln)); m != nil && m[1] != "password" {
			out[m[1]] = m[2]
		}
	}
	return out
}

func hrHasToken(acc string) bool {
	if acc == "" || acc == "auto" || strings.ContainsAny(acc, "/.") {
		return false
	}
	st, err := os.Stat(filepath.Join(hrConf, "accounts", acc, "accessToken.txt"))
	return err == nil && st.Size() > 0
}

// hrPatched checks netns.sh for both parts of our patch (the same checks
// as `ipsiphon-hideroute.sh verify`).
func hrPatched() error {
	b, err := os.ReadFile(filepath.Join(hrDir, "core", "netns.sh"))
	if err != nil {
		return errors.New("HideRoute is not installed")
	}
	return hrPatchedText(string(b))
}

var reGlobalLocalnet = regexp.MustCompile(`(?m)^[ \t]*sysctl -w net\.ipv4\.conf\.all\.route_localnet=1`)

func hrPatchedText(s string) error {
	for _, k := range []struct{ want, what string }{
		{"[hark-patch] kill switch", "kill-switch patch"},
		{`--uid-owner nobody -o "${VETH_NS}" -j REJECT`, "kill-switch REJECT rule"},
		{"setpriv --reuid=nobody", "microsocks as nobody"},
		{"\ndns_redirect_loop()", "DNS redirect patch"},
		{"\n    dns_redirect_loop &", "DNS redirect start"},
	} {
		if !strings.Contains(s, k.want) {
			return fmt.Errorf("HideRoute is not patched (%s missing): it is not used until the patch is in place", k.what)
		}
	}
	if reGlobalLocalnet.MatchString(s) {
		return errors.New("HideRoute still sets the global route_localnet=1: it is not used until the patch is in place")
	}
	return nil
}

// wgExits: the WireGuard exits the panel can route to: HideRoute patched,
// the location pinned to an account that has a token.
func wgExits() []ipsExit {
	if hrPatched() != nil {
		return nil
	}
	db := hrReadDB()
	var out []ipsExit
	for _, l := range wgLocations {
		r, ok := db[l.Loc]
		if !ok || r.Account == "auto" || !hrHasToken(r.Account) {
			continue
		}
		out = append(out, ipsExit{ID: ipsModelWG + "-" + l.CC, Model: ipsModelWG, CC: l.CC, Port: r.Port, Unit: fmt.Sprintf("hideroute@%d", l.Loc)})
	}
	return out
}

// wgOwned: the location runs on an account the panel made (xo-<cc>), so
// the panel may start and stop its unit. Other locations (made by hand or
// by another panel) are only routed to or not.
func wgOwned(cc string) bool {
	loc, _, ok := wgLocOf(cc)
	if !ok {
		return false
	}
	return strings.HasPrefix(hrReadDB()[loc].Account, "xo-")
}

// wgInfo: the WireGuard model's part of GET /api/ipsiphon.
func wgInfo(ps IpsSettings) map[string]any {
	_, err := os.Stat(filepath.Join(hrDir, "core", "netns.sh"))
	installed := err == nil
	m := map[string]any{"installed": installed, "commit": hrCommit, "dir": hrDir}
	if installed {
		if perr := hrPatched(); perr != nil {
			m["patchErr"] = perr.Error()
		} else {
			m["patched"] = true
		}
	}
	_, herr := os.Stat(filepath.Join(hrHideMe, "hide.me"))
	m["client"] = herr == nil
	db := hrReadDB()
	var locs []map[string]any
	var units []ipsExit
	for _, l := range wgLocations {
		units = append(units, ipsExit{Unit: fmt.Sprintf("hideroute@%d", l.Loc)})
	}
	if installed {
		ipsFillStates(units)
	}
	for i, l := range wgLocations {
		x := map[string]any{"cc": l.CC, "loc": l.Loc, "port": l.Port, "host": l.Host, "id": ipsModelWG + "-" + l.CC}
		if r, ok := db[l.Loc]; ok {
			x["port"], x["host"], x["inDB"] = r.Port, r.Host, true
			if r.Account != "auto" && r.Account != "" {
				x["account"] = r.Account
				x["token"] = hrHasToken(r.Account)
				meta := hrMeta(r.Account)
				x["username"], x["tier"], x["created"] = meta["username"], meta["tier"], meta["created_at"]
				if e := orDefault(ps.WGExpiry[ipsModelWG+"-"+l.CC], meta["expires"]); e != "" {
					x["expiry"] = e
				}
			}
		}
		if installed {
			x["state"] = units[i].State
		}
		x["on"] = !ps.Off[ipsModelWG+"-"+l.CC]
		x["owned"] = strings.HasPrefix(fmt.Sprint(x["account"]), "xo-")
		locs = append(locs, x)
	}
	m["locations"] = locs
	return m
}

// ---------- install ----------

// hrRunScript writes the embedded script and patch to a private temp dir
// and runs the script with the patch path.
func hrRunScript(to time.Duration, args ...string) (string, error) {
	dir, err := os.MkdirTemp("", "xo-ipsiphon-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	sp, pp := filepath.Join(dir, "ipsiphon-hideroute.sh"), filepath.Join(dir, "ipsiphon-hideroute.patch")
	if err := os.WriteFile(sp, hrScript, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(pp, hrPatch, 0o600); err != nil {
		return "", err
	}
	full := make([]string, 0, len(args)+1)
	full = append(full, sp)
	for _, a := range args {
		if a == "@patch" {
			a = pp
		}
		full = append(full, a)
	}
	return run(to, "bash", full...)
}

func (a *App) handleWGInstall(w http.ResponseWriter, r *http.Request) {
	if err := ipsStartJob("hideroute", func() (string, error) {
		out, err := hrRunScript(15*time.Minute, "install", "@patch")
		if err == nil {
			err = hrPatched()
		}
		return out, err
	}); err != nil {
		fail(w, 409, err)
		return
	}
	writeJSONResp(w, 202, ipsJobView())
}

// hrStageCLI: `xray-one ipsiphon-stage <dir>` downloads HideRoute at the
// pinned commit into <dir> and applies our patch, changing nothing else on
// the system (a dry run of the install's download + patch + verify).
func hrStageCLI(dir string) {
	out, err := hrRunScript(5*time.Minute, "stage", dir, "@patch")
	fmt.Println(out)
	if err != nil {
		fmt.Println("stage failed:", err)
		os.Exit(1)
	}
}

// ---------- account ----------

var (
	reHMUser = regexp.MustCompile(`^[A-Za-z0-9._@+-]{3,64}$`)
	reDate   = regexp.MustCompile(`^20[0-9]{2}-[01][0-9]-[0-3][0-9]$`)
	wgMu     sync.Mutex
)

// ptyRun runs a program on a new pty and answers its password prompt with
// secret. The secret never appears on a command line or in the output.
func ptyRun(to time.Duration, secret []byte, name string, args ...string) (string, error) {
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	master := os.NewFile(uintptr(mfd), "ptmx")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(mfd, unix.TIOCSPTLCK, 0); err != nil {
		return "", err
	}
	n, err := unix.IoctlGetInt(mfd, unix.TIOCGPTN)
	if err != nil {
		return "", err
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=dumb", "HOME=/root"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		slave.Close()
		return "", err
	}
	slave.Close()
	var out bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		sent := false
		for {
			k, rerr := master.Read(buf)
			if k > 0 {
				out.Write(buf[:k])
				if !sent && bytes.Contains(bytes.ToLower(out.Bytes()), []byte("password:")) {
					sent = true
					_, _ = master.Write(append(append([]byte{}, secret...), '\n'))
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
	werr := cmd.Wait()
	master.Close()
	<-done
	s := out.String()
	if len(secret) > 0 {
		s = strings.ReplaceAll(s, string(secret), "***")
	}
	if ctx.Err() != nil {
		return s, errors.New("hide.me did not answer in time")
	}
	return s, werr
}

func (a *App) handleWGAccount(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CC       string `json:"cc"`
		Username string `json:"username"`
		Password string `json:"password"`
		Expiry   string `json:"expiry"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&b); err != nil {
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
	loc, host, ok := wgLocOf(b.CC)
	switch {
	case !ok:
		fail(w, 400, errors.New("unknown location"))
		return
	case !reHMUser.MatchString(b.Username):
		fail(w, 400, errors.New("enter the hide.me username"))
		return
	case len(pass) == 0 || len(pass) > 256 || bytes.ContainsAny(pass, "\r\n"):
		fail(w, 400, errors.New("enter the hide.me password"))
		return
	case b.Expiry != "" && !reDate.MatchString(b.Expiry):
		fail(w, 400, errors.New("expiry must be YYYY-MM-DD"))
		return
	}
	if err := hrPatched(); err != nil {
		fail(w, 409, err)
		return
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	db := hrReadDB()
	row, ok := db[loc]
	if !ok {
		fail(w, 409, fmt.Errorf("location %d is not in HideRoute's locations.db", loc))
		return
	}
	if row.Account != "auto" && row.Account != "" {
		fail(w, 409, fmt.Errorf("location %d already uses account %s: remove it first", loc, row.Account))
		return
	}
	// one free account = one connection: refuse an account another location uses
	ents, _ := os.ReadDir(filepath.Join(hrConf, "accounts"))
	for _, e := range ents {
		if hrMeta(e.Name())["username"] == b.Username {
			for _, o := range db {
				if o.Account == e.Name() {
					fail(w, 409, fmt.Errorf("%s is already used by location %d (one free account = one connection)", b.Username, o.ID))
					return
				}
			}
		}
	}
	acc := "xo-" + b.CC
	accDir := filepath.Join(hrConf, "accounts", acc)
	if _, err := os.Stat(accDir); err == nil {
		fail(w, 409, fmt.Errorf("account folder %s already exists", accDir))
		return
	}
	tmp, err := os.MkdirTemp(filepath.Join(hrConf, "accounts"), ".xo-login-")
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer os.RemoveAll(tmp)
	_ = os.Chmod(tmp, 0o700)
	tok := filepath.Join(tmp, "accessToken.txt")
	out, err := ptyRun(100*time.Second, pass, filepath.Join(hrHideMe, "hide.me"),
		"--ca", filepath.Join(hrHideMe, "CA.pem"), "-t", tok, "-u", b.Username, "token", host)
	if st, serr := os.Stat(tok); err != nil || serr != nil || st.Size() == 0 {
		msg := tailLines(out, 6)
		if err != nil {
			msg += " (" + err.Error() + ")"
		}
		fail(w, 400, fmt.Errorf("hide.me login failed: %s", strings.TrimSpace(msg)))
		return
	}
	_ = os.Chmod(tok, 0o600)
	meta := fmt.Sprintf("tier=\"free\"\nmax_conn=\"1\"\nusername=\"%s\"\ncreated_at=\"%s\"\n", b.Username, time.Now().Format("2006-01-02 15:04:05"))
	if err := os.WriteFile(filepath.Join(tmp, "meta.env"), []byte(meta), 0o600); err != nil {
		fail(w, 500, err)
		return
	}
	if err := os.Rename(tmp, accDir); err != nil {
		fail(w, 500, err)
		return
	}
	if err := hrSetAccount(loc, acc); err != nil {
		fail(w, 500, err)
		return
	}
	_ = os.MkdirAll(hrState, 0o755)
	_ = os.WriteFile(filepath.Join(hrState, fmt.Sprintf("loc_%d.account", loc)), []byte(acc+"\n"), 0o644)
	if b.Expiry != "" {
		ps := a.store.ipsCopy()
		ps.WGExpiry[ipsModelWG+"-"+b.CC] = b.Expiry
		a.store.mu.Lock()
		a.store.Ips.WGExpiry = ps.WGExpiry
		_ = a.store.saveLocked()
		a.store.mu.Unlock()
	}
	unit := fmt.Sprintf("hideroute@%d", loc)
	if ps := a.store.ipsCopy(); ps.ModelOff[ipsModelWG] || ps.Off[ipsModelWG+"-"+b.CC] {
		_ = a.ipsRewrite()
		a.handleIpsGet(w, r)
		return
	}
	if o, err := run(30*time.Second, "systemctl", "enable", "--now", unit); err != nil {
		fail(w, 500, fmt.Errorf("account saved, but %s did not start: %s", unit, orDefault(o, err.Error())))
		return
	}
	_ = a.ipsRewrite()
	a.handleIpsGet(w, r)
}

func (a *App) handleWGExpiry(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CC     string `json:"cc"`
		Expiry string `json:"expiry"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	if _, _, ok := wgLocOf(b.CC); !ok || (b.Expiry != "" && !reDate.MatchString(b.Expiry)) {
		fail(w, 400, errors.New("expiry must be YYYY-MM-DD"))
		return
	}
	a.store.mu.Lock()
	if a.store.Ips.WGExpiry == nil {
		a.store.Ips.WGExpiry = map[string]string{}
	}
	if b.Expiry == "" {
		delete(a.store.Ips.WGExpiry, ipsModelWG+"-"+b.CC)
	} else {
		a.store.Ips.WGExpiry[ipsModelWG+"-"+b.CC] = b.Expiry
	}
	err := a.store.saveLocked()
	a.store.mu.Unlock()
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.handleIpsGet(w, r)
}

// handleWGRemove stops a location and unpins it. An account the panel made
// (xo-<cc>) is deleted with its token; an account made by hand is kept.
func (a *App) handleWGRemove(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CC string `json:"cc"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil {
		fail(w, 400, errors.New("bad request"))
		return
	}
	loc, _, ok := wgLocOf(b.CC)
	if !ok {
		fail(w, 400, errors.New("unknown location"))
		return
	}
	id := ipsModelWG + "-" + b.CC
	if !wgOwned(b.CC) {
		fail(w, 409, errors.New("this location runs on an account the panel did not make (it may serve another panel too): it is left as it is; switch it off here to stop using it"))
		return
	}
	ps := a.store.ipsCopy()
	if err := ipsInUse(ps, id); err != nil {
		fail(w, 409, err)
		return
	}
	if len(ps.Domains[id]) > 0 {
		delete(ps.Domains, id)
		if err := a.applyIps(ps); err != nil {
			fail(w, 500, err)
			return
		}
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	row := hrReadDB()[loc]
	_, _ = run(60*time.Second, "systemctl", "disable", "--now", fmt.Sprintf("hideroute@%d", loc))
	_ = os.Remove(filepath.Join(hrState, fmt.Sprintf("loc_%d.account", loc)))
	if err := hrSetAccount(loc, "auto"); err != nil {
		fail(w, 500, err)
		return
	}
	if strings.HasPrefix(row.Account, "xo-") && !strings.ContainsAny(row.Account, "/.") {
		_ = os.RemoveAll(filepath.Join(hrConf, "accounts", row.Account))
	}
	a.store.mu.Lock()
	delete(a.store.Ips.WGExpiry, id)
	_ = a.store.saveLocked()
	a.store.mu.Unlock()
	_ = a.ipsRewrite()
	a.handleIpsGet(w, r)
}

func wgUninstallCLI() {
	if _, err := os.Stat(hrDir); err != nil {
		return
	}
	fmt.Println("ipsiphon: HideRoute (hide.me WireGuard exits) is installed in " + hrDir + " (hideroute@* services).")
	fmt.Println("It keeps working without the panel and may also serve another panel on this server.")
	if !yes("Also remove HideRoute (" + hrDir + ", " + hrConf + " with the hide.me tokens, hideroute@ units, hide.me client)?") {
		return
	}
	out, err := hrRunScript(3*time.Minute, "uninstall")
	if err != nil {
		fmt.Println("HideRoute: " + orDefault(out, err.Error()))
		return
	}
	fmt.Println("HideRoute removed.")
}
