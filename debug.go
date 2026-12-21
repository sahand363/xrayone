package main

// Debug bundle: one text file with versions, service states, listening
// ports, recent logs and the settings files, with keys, passwords, UUIDs,
// tokens and the panel's secret path removed. Made with `xray-one debug
// [FILE]`, menu option 13 (panel or middle server) or GET /api/debug.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

var (
	reUUID    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reB64Key  = regexp.MustCompile(`\b[A-Za-z0-9+/_-]{42,44}={0,2}`)
	reHexTok  = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	reBcrypt  = regexp.MustCompile(`\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}`)
	reURLPass = regexp.MustCompile(`(://[^:/@\s]+:)[^@\s]+@`)
	reSecret  = regexp.MustCompile(`(?i)("?(?:password|passwd|pass|secret|secretkey|privatekey|presharedkey|token|license|auth|authorization|key|seed|psk|shortids?|subtoken|passhash|obfs-password)"?\s*[:=]\s*)("[^"]*"|\[[^\]]*\]|[^\s,}]+)`)
)

// debugRedactKeys: JSON keys whose values are always hidden.
var debugRedactKeys = map[string]bool{
	"id": true, "password": true, "pass": true, "secret": true, "secretkey": true, "privatekey": true,
	"presharedkey": true, "token": true, "license": true, "auth": true, "key": true, "seed": true,
	"psk": true, "shortids": true, "shortid": true, "subtoken": true, "passhash": true, "mldsa65seed": true,
	"decryption": true, "encryption": true, "publickey": true, "pbk": true, "sid": true, "acct": true,
	"saved": true, "basepath": true, "spiderx": true,
}

// redactJSON hides secret values in any JSON document; it falls back to
// text redaction when the input is not JSON.
func redactJSON(b []byte) []byte {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return []byte(redactText(string(b)))
	}
	v = redactValue(v)
	out, _ := json.MarshalIndent(v, "", "  ")
	return []byte(redactText(string(out)))
}

func redactValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if debugRedactKeys[strings.ToLower(k)] {
				if x != nil && x != "" {
					t[k] = "[hidden]"
				}
				continue
			}
			t[k] = redactValue(x)
		}
	case []any:
		for i := range t {
			t[i] = redactValue(t[i])
		}
	}
	return v
}

func redactText(s string) string {
	s = reBcrypt.ReplaceAllString(s, "[hidden]")
	s = reURLPass.ReplaceAllString(s, "${1}[hidden]@")
	s = reSecret.ReplaceAllString(s, "${1}[hidden]")
	s = reUUID.ReplaceAllString(s, "[uuid]")
	s = reHexTok.ReplaceAllString(s, "[token]")
	s = reB64Key.ReplaceAllString(s, "[key]")
	return s
}

// buildDebug collects the bundle. dir is the panel's state folder.
func buildDebug(dir string) []byte {
	var b bytes.Buffer
	sec := func(name string) { fmt.Fprintf(&b, "\n===== %s =====\n", name) }
	cmd := func(timeout time.Duration, name string, args ...string) string {
		out, err := run(timeout, name, args...)
		if err != nil && out == "" {
			return "(" + err.Error() + ")\n"
		}
		return out
	}
	fmt.Fprintf(&b, "XRay One debug bundle\nmade: %s\nversion: %s  %s/%s\n", time.Now().UTC().Format(time.RFC3339), version, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintln(&b, "Keys, passwords, UUIDs, tokens and the secret path are removed.")

	sec("system")
	if r, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(r), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				b.WriteString(l + "\n")
			}
		}
	}
	b.WriteString(cmd(5*time.Second, "uname", "-r"))
	b.WriteString(cmd(5*time.Second, "uptime"))
	b.WriteString(cmd(5*time.Second, "free", "-m"))
	b.WriteString(cmd(5*time.Second, "df", "-h", "/"))

	sec("xray")
	c := DetectCore()
	fmt.Fprintf(&b, "installed=%v version=%s service=%s config=%s api=%v configOK=%v\n", c.Installed, c.Version, c.Active, c.ConfigPath, c.APIAddr != "", c.ConfigOK)
	if c.ConfigPath != "" && c.Bin != "" {
		b.WriteString(redactText(cmd(20*time.Second, c.Bin, "run", "-test", "-c", c.ConfigPath)))
	}

	sec("services")
	units := cmd(10*time.Second, "systemctl", "list-units", "--all", "--no-legend", "--plain", "xray*", "xo-*")
	b.WriteString(units)
	var names []string
	for _, l := range strings.Split(units, "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.HasSuffix(f[0], ".service") {
			names = append(names, f[0])
		}
	}

	sec("listening ports (xray / xray-one / carriers)")
	for _, l := range strings.Split(cmd(10*time.Second, "ss", "-H", "-ltnup"), "\n") {
		if strings.Contains(l, "xray") || strings.Contains(l, "xo-") || strings.Contains(l, "frp") || strings.Contains(l, "backhaul") {
			b.WriteString(l + "\n")
		}
	}

	sec("network")
	b.WriteString(cmd(5*time.Second, "ip", "-br", "addr"))
	b.WriteString(cmd(5*time.Second, "ip", "rule"))

	for _, u := range names {
		sec("log " + u + " (last 150 lines)")
		b.WriteString(redactText(cmd(15*time.Second, "journalctl", "-u", u, "-n", "150", "--no-pager", "-o", "short-iso")))
	}

	// settings files of the panel and of every middle-server instance
	dirs := []string{dir}
	if m, _ := filepath.Glob(agentBaseDir + "*"); len(m) > 0 {
		dirs = append(dirs, m...)
	}
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(d, "*.json"))
		sort.Strings(files)
		for _, f := range files {
			base := filepath.Base(f)
			if base == "traffic.json" || base == "usage.json" || strings.HasSuffix(base, ".tmp") {
				continue
			}
			raw, err := os.ReadFile(f)
			if err != nil || len(raw) > 4<<20 {
				continue
			}
			sec(f)
			if base == "state.json" {
				raw = debugStateSummary(raw)
			}
			b.Write(redactJSON(raw))
			b.WriteString("\n")
		}
	}
	if c.ConfigPath != "" {
		if raw, err := os.ReadFile(c.ConfigPath); err == nil {
			sec(c.ConfigPath)
			b.Write(redactJSON(raw))
			b.WriteString("\n")
		}
	}
	return b.Bytes()
}

// debugStateSummary keeps state.json but replaces the client list with a
// count, so the bundle stays small and holds no user list.
func debugStateSummary(raw []byte) []byte {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	if cl, ok := m["clients"].(map[string]any); ok {
		dis := 0
		for _, v := range cl {
			if c, ok := v.(map[string]any); ok && c["disabled"] == true {
				dis++
			}
		}
		m["clients"] = fmt.Sprintf("%d clients (%d paused)", len(cl), dis)
	}
	out, _ := json.Marshal(m)
	return out
}

func debugFileName() string {
	return "xray-one-debug-" + time.Now().Format("20060102-150405") + ".txt"
}

func cliDebug(dir, file string) error {
	if file == "" {
		file = filepath.Join("/root", debugFileName())
		if _, err := os.Stat("/root"); err != nil {
			file = debugFileName()
		}
	}
	if err := os.WriteFile(file, buildDebug(dir), 0o600); err != nil {
		return err
	}
	fmt.Println("Debug file:", file)
	fmt.Println("Keys, passwords, UUIDs and tokens are removed. Look it over before you share it.")
	return nil
}

// GET /api/debug: the same bundle as a download.
func (a *App) handleDebug(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+debugFileName()+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buildDebug(a.store.dir))
}
