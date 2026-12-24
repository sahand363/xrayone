package main

// ipsiphon, Psiphon model: the panel's own Psiphon clients, one per country
// (unit xo-psiphon-<cc>, SOCKS5 127.0.0.1:<port>, files in
// /opt/psiphon-exits/xo/<cc>). They are separate from any psiphon-exit-*
// units another panel or script runs on the server (those are never read,
// restarted or changed from here).
//
// Restart fix: some regions (IT, JP, BR in our tests) never reconnect after
// a plain restart because Psiphon keeps tactics from the first connect in its
// datastore. Every start therefore wipes the country's datastore
// (ExecStartPre; it reconnects in 2-7 s), and the watchdog restarts an exit
// on its first failed check (two tries 10 s apart, every 2 minutes).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var (
	psxDir     = "/opt/psiphon-exits/xo" // the panel's own exits
	psxShared  = "/opt/psiphon-exits/psiphon-tunnel-core"
	psxUnitDir = "/etc/systemd/system"
)

const (
	psxUnit   = "xo-psiphon-"
	psxBinURL = "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/master/linux/psiphon-tunnel-core-x86_64"
)

// psxCountries: the 10 Psiphon EgressRegions picked from a 27-country test
// (speed, latency, stable IP, clean restarts), each with its own port.
var psxCountries = []struct {
	CC   string `json:"cc"`
	Name string `json:"name"`
	Port int    `json:"port"`
}{
	{"ca", "Canada", 40201}, {"us", "United States", 40202}, {"gb", "United Kingdom", 40203}, {"fr", "France", 40204},
	{"de", "Germany", 40205}, {"be", "Belgium", 40206}, {"ch", "Switzerland", 40207}, {"se", "Sweden", 40208},
	{"dk", "Denmark", 40209}, {"at", "Austria", 40210},
}

func psxPortOf(cc string) int {
	for _, c := range psxCountries {
		if c.CC == cc {
			return c.Port
		}
	}
	return 0
}

// psxArchOK: Psiphon publishes its Linux client for x86_64 only.
func psxArchOK() bool { return runtime.GOARCH == "amd64" }

func psxInstalled(cc string) bool {
	_, e1 := os.Stat(filepath.Join(psxDir, cc, "psiphon.config"))
	_, e2 := os.Stat(filepath.Join(psxUnitDir, psxUnit+cc+".service"))
	return e1 == nil && e2 == nil
}

// psxExits: the installed countries (on or off).
func psxExits() []ipsExit {
	var out []ipsExit
	for _, c := range psxCountries {
		if psxInstalled(c.CC) {
			out = append(out, ipsExit{ID: ipsModelPsi + "-" + c.CC, Model: ipsModelPsi, CC: c.CC, Port: c.Port, Unit: psxUnit + c.CC})
		}
	}
	return out
}

func psxConfig(cc string, port int) string {
	return fmt.Sprintf(`{
 "LocalSocksProxyPort": %d,
 "LocalHttpProxyPort": 0,
 "EgressRegion": "%s",
 "PropagationChannelId": "FFFFFFFFFFFFFFFF",
 "SponsorId": "FFFFFFFFFFFFFFFF",
 "RemoteServerListDownloadFilename": "remote_server_list",
 "RemoteServerListSignaturePublicKey": "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
 "RemoteServerListUrl": "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed",
 "UseIndistinguishableTLS": true,
 "DataRootDirectory": "%s",
 "ListenInterface": "lo",
 "LimitTunnelProtocols": ["TLS-OSSH", "OSSH", "SSH"]
}
`, port, strings.ToUpper(cc), filepath.Join(psxDir, cc))
}

func psxUnitText(cc string, port int) string {
	d := filepath.Join(psxDir, cc)
	return fmt.Sprintf(`[Unit]
Description=XRay One Psiphon exit %s (SOCKS5 127.0.0.1:%d)
After=network-online.target
Wants=network-online.target
[Service]
WorkingDirectory=%s
# wipe the datastore on every start: some regions never reconnect otherwise
ExecStartPre=/usr/bin/find %s -mindepth 1 -maxdepth 1 ! -name psiphon.config -exec rm -rf {} +
ExecStart=%s -config %s
Restart=always
RestartSec=5
MemoryMax=60M
Nice=5
CPUWeight=50
[Install]
WantedBy=multi-user.target
`, strings.ToUpper(cc), port, d, d, filepath.Join(psxDir, "psiphon-tunnel-core"), filepath.Join(d, "psiphon.config"))
}

const psxWatchdog = `#!/bin/bash
# XRay One: health check of the panel's Psiphon exits (xo-psiphon-*).
# An exit that fails its check (two tries 10 s apart) is restarted at once;
# every start wipes its datastore (ExecStartPre), which brings stuck regions back.
for u in /etc/systemd/system/xo-psiphon-??.service; do
  [ -e "$u" ] || continue
  n=$(basename "$u" .service); cc=${n#xo-psiphon-}
  systemctl is-enabled -q "$n" || continue
  port=$(grep -o '"LocalSocksProxyPort": *[0-9]*' /opt/psiphon-exits/xo/$cc/psiphon.config | grep -o '[0-9]*$')
  [ -n "$port" ] || continue
  chk(){ [ "$(curl -s -o /dev/null -m 20 -w '%{http_code}' --socks5-hostname 127.0.0.1:$port https://www.gstatic.com/generate_204)" = 204 ]; }
  if systemctl is-active -q "$n" && { chk || { sleep 10; chk; }; }; then continue; fi
  logger -t xo-psiphon-watchdog "$cc failed its check: restart (datastore wiped)"
  systemctl restart "$n"
done
`

// psxEnsureBase: the binary and the watchdog timer.
func psxEnsureBase() error {
	if !psxArchOK() {
		return fmt.Errorf("Psiphon's Linux client is x86_64-only; this server is %s", runtime.GOARCH)
	}
	if err := os.MkdirAll(psxDir, 0o755); err != nil {
		return err
	}
	bin := filepath.Join(psxDir, "psiphon-tunnel-core")
	if st, err := os.Stat(bin); err != nil || st.Size() < 1<<20 {
		if err := psxFetchBin(bin); err != nil {
			return err
		}
	}
	wd := filepath.Join(psxDir, "watchdog.sh")
	_ = os.WriteFile(wd, []byte(psxWatchdog), 0o755)
	svc := "[Unit]\nDescription=XRay One Psiphon exits health check\n[Service]\nType=oneshot\nExecStart=/bin/bash " + wd + "\n"
	tim := "[Unit]\nDescription=XRay One Psiphon exits health check every 2 min\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=2min\n[Install]\nWantedBy=timers.target\n"
	_ = os.WriteFile(filepath.Join(psxUnitDir, "xo-psiphon-watchdog.service"), []byte(svc), 0o644)
	_ = os.WriteFile(filepath.Join(psxUnitDir, "xo-psiphon-watchdog.timer"), []byte(tim), 0o644)
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
	_, _ = run(20*time.Second, "systemctl", "enable", "--now", "xo-psiphon-watchdog.timer")
	return nil
}

// psxFetchBin copies the client another install on this server already
// downloaded (read only), or downloads it from Psiphon's GitHub.
func psxFetchBin(dst string) error {
	tmp := dst + ".tmp"
	defer os.Remove(tmp)
	if in, err := os.Open(psxShared); err == nil {
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			in.Close()
			return err
		}
		_, err = io.Copy(out, in)
		in.Close()
		out.Close()
		if err == nil {
			return os.Rename(tmp, dst)
		}
	}
	cl := &http.Client{Timeout: 3 * time.Minute}
	resp, err := cl.Get(psxBinURL)
	if err != nil {
		return fmt.Errorf("downloading psiphon-tunnel-core: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("downloading psiphon-tunnel-core: HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, 200<<20))
	out.Close()
	if err != nil || n < 1<<20 {
		return errors.New("downloading psiphon-tunnel-core: short file")
	}
	return os.Rename(tmp, dst)
}

// psxInstall writes one country's files (not started).
func psxInstall(cc string) error {
	port := psxPortOf(cc)
	if port == 0 {
		return fmt.Errorf("unknown Psiphon country %q", cc)
	}
	if err := psxEnsureBase(); err != nil {
		return err
	}
	d := filepath.Join(psxDir, cc)
	if err := os.MkdirAll(d, 0o755); err != nil {
		return err
	}
	if !psxInstalled(cc) && !portFree(port) {
		return fmt.Errorf("%s: port %d is already in use on this server", strings.ToUpper(cc), port)
	}
	if err := os.WriteFile(filepath.Join(d, "psiphon.config"), []byte(psxConfig(cc, port)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(psxUnitDir, psxUnit+cc+".service"), []byte(psxUnitText(cc, port)), 0o644); err != nil {
		return err
	}
	_, err := run(20*time.Second, "systemctl", "daemon-reload")
	return err
}

// psxRemove takes one country away completely.
func psxRemove(cc string) {
	_, _ = run(30*time.Second, "systemctl", "disable", "--now", psxUnit+cc)
	_ = os.Remove(filepath.Join(psxUnitDir, psxUnit+cc+".service"))
	_ = os.RemoveAll(filepath.Join(psxDir, cc))
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
}

// psxInfo: the Psiphon model's part of GET /api/ipsiphon.
func psxInfo(ps IpsSettings) map[string]any {
	m := map[string]any{"dir": psxDir, "arch": runtime.GOARCH, "archOK": psxArchOK()}
	if !psxArchOK() {
		m["archMsg"] = "Psiphon's Linux client is published for x86_64 (amd64) only; this server is " + runtime.GOARCH + ", so Psiphon exits cannot run here. WireGuard exits still work."
	}
	var units []ipsExit
	for _, c := range psxCountries {
		units = append(units, ipsExit{Unit: psxUnit + c.CC})
	}
	ipsFillStates(units)
	var l []map[string]any
	for i, c := range psxCountries {
		id := ipsModelPsi + "-" + c.CC
		inst := psxInstalled(c.CC)
		x := map[string]any{"cc": c.CC, "name": c.Name, "port": c.Port, "id": id, "installed": inst, "on": inst && !ps.Off[id]}
		if inst {
			x["state"] = units[i].State
		}
		l = append(l, x)
	}
	m["countries"] = l
	return m
}

func psxUninstallCLI() {
	if _, err := os.Stat(psxDir); err != nil {
		return
	}
	fmt.Println("ipsiphon: the panel's Psiphon exits are installed in " + psxDir + " (xo-psiphon-* services).")
	if !yes("Also remove them?") {
		return
	}
	for _, c := range psxCountries {
		if psxInstalled(c.CC) {
			psxRemove(c.CC)
		}
	}
	_, _ = run(20*time.Second, "systemctl", "disable", "--now", "xo-psiphon-watchdog.timer")
	_ = os.Remove(filepath.Join(psxUnitDir, "xo-psiphon-watchdog.service"))
	_ = os.Remove(filepath.Join(psxUnitDir, "xo-psiphon-watchdog.timer"))
	_ = os.RemoveAll(psxDir)
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
	fmt.Println("Psiphon exits removed.")
}

// handlePsxRemove deletes one country's files (switch it off first).
func (a *App) handlePsxRemove(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CC string `json:"cc"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil || psxPortOf(b.CC) == 0 {
		fail(w, 400, errors.New("bad request"))
		return
	}
	id := ipsModelPsi + "-" + b.CC
	ps := a.store.ipsCopy()
	if err := ipsInUse(ps, id); err != nil {
		fail(w, 409, err)
		return
	}
	delete(ps.Domains, id)
	delete(ps.Off, id)
	psxRemove(b.CC)
	if err := a.applyIps(ps); err != nil {
		fail(w, 500, err)
		return
	}
	a.handleIpsGet(w, r)
}
