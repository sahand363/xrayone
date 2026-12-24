package main

// ipsiphon, Psiphon model: one Psiphon client per country (systemd unit
// psiphon-exit-<cc>, SOCKS5 127.0.0.1:<port>) installed by the embedded
// ipsiphon-psiphon.sh into /opt/psiphon-exits. Exits already installed there
// (by hand or by another panel) are adopted as they are and never restarted.

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ipsiphon-psiphon.sh
var psxScript []byte

const (
	psxDir  = "/opt/psiphon-exits"
	psxUnit = "psiphon-exit-" // systemd unit prefix (set by the script)
)

// psxCountries: the Psiphon EgressRegions we tested, each with its port.
var psxCountries = []struct {
	CC   string `json:"cc"`
	Name string `json:"name"`
	Port int    `json:"port"`
}{
	{"ca", "Canada", 40101}, {"fi", "Finland", 40102}, {"sg", "Singapore", 40105}, {"jp", "Japan", 40106},
	{"nl", "Netherlands", 40107}, {"us", "United States", 40108}, {"se", "Sweden", 40109},
}

func psxKnown(cc string) bool {
	for _, c := range psxCountries {
		if c.CC == cc {
			return true
		}
	}
	return false
}

// psxArchOK: Psiphon publishes its Linux client for x86_64 only.
func psxArchOK() bool { return runtime.GOARCH == "amd64" }

type psxExit struct {
	CC   string `json:"cc"`
	Port int    `json:"port"`
}

var (
	psxListRe = regexp.MustCompile(`^([a-z]{2}):([0-9]{2,5})$`)
	psxCCRe   = regexp.MustCompile(`^[a-z]{2}$`)
)

// psxList reads /opt/psiphon-exits/exits.list (also written by the script
// when it is run by hand).
func psxList(dir string) []psxExit {
	b, err := os.ReadFile(filepath.Join(dir, "exits.list"))
	if err != nil {
		return nil
	}
	var out []psxExit
	seen := map[string]bool{}
	for _, ln := range strings.Split(string(b), "\n") {
		m := psxListRe.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil || seen[m[1]] {
			continue
		}
		p, _ := strconv.Atoi(m[2])
		if p < 1 || p > 65535 {
			continue
		}
		seen[m[1]] = true
		out = append(out, psxExit{m[1], p})
	}
	return out
}

// psxHold: the list as it was when an install started. The script empties
// exits.list while it runs, so until it is done readers see the old list
// plus what the script has added so far.
var psxHold struct {
	sync.Mutex
	l []psxExit
}

// psxExits: the installed countries, safe to call during an install.
func psxExits() []psxExit {
	l := psxList(psxDir)
	psxHold.Lock()
	defer psxHold.Unlock()
	if psxHold.l == nil {
		return l
	}
	out := append([]psxExit{}, psxHold.l...)
	for _, e := range l {
		dup := false
		for i, o := range out {
			if o.CC == e.CC {
				out[i], dup = e, true
			}
		}
		if !dup {
			out = append(out, e)
		}
	}
	return out
}

func psxWriteList(dir string, l []psxExit) error {
	sort.Slice(l, func(i, j int) bool { return l[i].Port < l[j].Port })
	var b strings.Builder
	for _, e := range l {
		fmt.Fprintf(&b, "%s:%d\n", e.CC, e.Port)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "exits.list"), []byte(b.String()))
}

// psxRunScript writes the embedded script next to the exits and runs it.
func psxRunScript(dir string, to time.Duration, args ...string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "psiphon-exits.sh")
	if err := os.WriteFile(p, psxScript, 0o700); err != nil {
		return "", err
	}
	return run(to, "bash", append([]string{p}, args...)...)
}

// psxInstall adds countries. The script rewrites exits.list with only the
// countries it was given and restarts only those, so the exits already
// running (maybe serving another panel) are left alone and put back on the
// list afterwards.
func psxInstall(dir string, add []psxExit) (string, error) {
	old := psxList(dir)
	psxHold.Lock()
	psxHold.l = append([]psxExit{}, old...)
	psxHold.Unlock()
	defer func() {
		psxHold.Lock()
		psxHold.l = nil
		psxHold.Unlock()
	}()
	var args []string
	for _, e := range add {
		args = append(args, fmt.Sprintf("%s:%d", e.CC, e.Port))
	}
	out, err := psxRunScript(dir, 5*time.Minute, append([]string{"install"}, args...)...)
	got := map[string]psxExit{}
	for _, e := range old {
		got[e.CC] = e
	}
	for _, e := range psxList(dir) {
		got[e.CC] = e
	}
	var all []psxExit
	for _, e := range got {
		all = append(all, e)
	}
	if werr := psxWriteList(dir, all); werr != nil && err == nil {
		err = werr
	}
	return out, err
}

// psxRemove takes one country away; with none left everything the script
// installed goes.
func psxRemove(dir, cc string) (string, error) {
	var keep []psxExit
	for _, e := range psxList(dir) {
		if e.CC != cc {
			keep = append(keep, e)
		}
	}
	if len(keep) == 0 {
		return psxRunScript(dir, 2*time.Minute, "uninstall")
	}
	unit := psxUnit + cc
	_, _ = run(30*time.Second, "systemctl", "disable", "--now", unit)
	_ = os.Remove("/etc/systemd/system/" + unit + ".service")
	_ = os.RemoveAll(filepath.Join(dir, cc))
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
	return "removed " + cc, psxWriteList(dir, keep)
}

// psxInfo: the Psiphon model's part of GET /api/ipsiphon.
func psxInfo() map[string]any {
	m := map[string]any{"countries": psxCountries, "dir": psxDir, "arch": runtime.GOARCH, "archOK": psxArchOK()}
	if !psxArchOK() {
		m["archMsg"] = "Psiphon's Linux client is published for x86_64 (amd64) only; this server is " + runtime.GOARCH + ", so Psiphon exits cannot be installed here. WireGuard (hide.me) exits still work."
	}
	return m
}

func (a *App) handlePsxInstall(w http.ResponseWriter, r *http.Request) {
	if !psxArchOK() {
		fail(w, 400, fmt.Errorf("Psiphon's Linux client is x86_64-only; this server is %s", runtime.GOARCH))
		return
	}
	var b struct {
		Exits []psxExit `json:"exits"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&b); err != nil || len(b.Exits) == 0 {
		fail(w, 400, errors.New("pick at least one country"))
		return
	}
	if ipsBusy() {
		fail(w, 409, errors.New("another install is running"))
		return
	}
	cur := psxExits()
	ports := map[int]string{}
	for _, e := range cur {
		ports[e.Port] = e.CC
	}
	seen := map[string]bool{}
	for i, e := range b.Exits {
		e.CC = strings.ToLower(strings.TrimSpace(e.CC))
		b.Exits[i].CC = e.CC
		if !psxKnown(e.CC) || seen[e.CC] {
			fail(w, 400, fmt.Errorf("unknown or repeated country %q", e.CC))
			return
		}
		seen[e.CC] = true
		if e.Port < 1024 || e.Port > 65535 {
			fail(w, 400, fmt.Errorf("%s: port must be 1024-65535", e.CC))
			return
		}
		if o, ok := ports[e.Port]; ok && o != e.CC {
			fail(w, 400, fmt.Errorf("%s: port %d is used by %s", e.CC, e.Port, o))
			return
		}
		ports[e.Port] = e.CC
		mine := false
		for _, c := range cur {
			if c.CC == e.CC {
				// already installed: never reinstalled or restarted from here
				fail(w, 400, fmt.Errorf("%s is already installed", strings.ToUpper(e.CC)))
				return
			}
			mine = mine || c.Port == e.Port
		}
		if !mine && !portFree(e.Port) {
			fail(w, 400, fmt.Errorf("%s: port %d is already in use on this server", e.CC, e.Port))
			return
		}
	}
	if err := ipsStartJob("psiphon", func() (string, error) {
		out, err := psxInstall(psxDir, b.Exits)
		a.ipsSyncPorts()
		return out, err
	}); err != nil {
		fail(w, 409, err)
		return
	}
	writeJSONResp(w, 202, ipsJobView())
}

func (a *App) handlePsxRemove(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CC string `json:"cc"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil || !psxCCRe.MatchString(b.CC) {
		fail(w, 400, errors.New("bad request"))
		return
	}
	id := ipsModelPsi + "-" + b.CC
	ps := a.store.ipsCopy()
	if err := ipsInUse(ps, id); err != nil {
		fail(w, 409, err)
		return
	}
	if ipsBusy() {
		fail(w, 409, errors.New("an install is running"))
		return
	}
	if len(ps.Domains[id]) > 0 {
		delete(ps.Domains, id)
		if err := a.applyIps(ps); err != nil {
			fail(w, 500, err)
			return
		}
	}
	if out, err := psxRemove(psxDir, b.CC); err != nil {
		fail(w, 500, fmt.Errorf("%v %s", err, out))
		return
	}
	a.handleIpsGet(w, r)
}

func psxUninstallCLI() {
	if len(psxExits()) == 0 {
		if _, err := os.Stat(psxDir); err != nil {
			return
		}
	}
	fmt.Println("ipsiphon: Psiphon exits are installed in " + psxDir + " (psiphon-exit-* services).")
	fmt.Println("They keep working without the panel and may also serve another panel on this server.")
	if !yes("Also remove the Psiphon exits?") {
		return
	}
	out, err := psxRunScript(psxDir, 2*time.Minute, "uninstall")
	if err != nil {
		fmt.Println("Psiphon exits: " + orDefault(out, err.Error()))
		return
	}
	fmt.Println("Psiphon exits removed.")
}
