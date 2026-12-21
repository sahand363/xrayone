package main

// Several main servers on one middle server. Each main server gets its own
// agent instance: instance 1 keeps the original folder and service names,
// instance N uses /etc/xray-one-agent-N, xray-one-relay-N, xray-one-agent-N
// and its own control port, carrier services and GRE link name. Instances
// tell each other which ports they claim (claims.json), so they never take
// the same port, and each one reports every taken port to its main server.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// agentBaseDir: instance 1's folder (a var for tests).
var agentBaseDir = "/etc/xray-one-agent"

func setAgentInst(n int) {
	if n < 2 {
		n = 1
	}
	agentInst = n
	agentDir, agentRelay, agentUnit = agentDirOf(n), "xray-one-relay", "xray-one-agent"
	if n > 1 {
		sfx := "-" + strconv.Itoa(n)
		agentRelay += sfx
		agentUnit += sfx
	}
	agentKeyDir = agentDir
}

func agentDirOf(n int) string {
	if n < 2 {
		return agentBaseDir
	}
	return agentBaseDir + "-" + strconv.Itoa(n)
}

// instName: a service or link name for this instance ("xo-gre", "xo-gre2").
func instName(s string) string {
	if agentInst < 2 {
		return s
	}
	return s + strconv.Itoa(agentInst)
}

func instArg() string {
	if agentInst < 2 {
		return ""
	}
	return " --inst " + strconv.Itoa(agentInst)
}

// agentInsts: the installed instances, in order.
func agentInsts() []int {
	var out []int
	if _, err := os.Stat(filepath.Join(agentBaseDir, "agent.json")); err == nil {
		out = append(out, 1)
	}
	ds, _ := filepath.Glob(agentBaseDir + "-*")
	var more []int
	for _, d := range ds {
		n, err := strconv.Atoi(strings.TrimPrefix(d, agentBaseDir+"-"))
		if err != nil || n < 2 {
			continue
		}
		if _, err := os.Stat(filepath.Join(d, "agent.json")); err == nil {
			more = append(more, n)
		}
	}
	sort.Ints(more)
	return append(out, more...)
}

func loadAgentAt(n int) (agentState, error) {
	var s agentState
	b, err := os.ReadFile(filepath.Join(agentDirOf(n), "agent.json"))
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(b, &s)
	return s, err
}

// claimedPorts: every port this instance's relay wants (listening or not)
// plus its control ports.
func claimedPorts(want []byte, ctl int) []int {
	var c struct {
		Inbounds []struct {
			Listen string `json:"listen"`
			Port   any    `json:"port"`
		} `json:"inbounds"`
	}
	seen := map[int]bool{}
	if json.Unmarshal(want, &c) == nil {
		for _, ib := range c.Inbounds {
			if strings.HasPrefix(ib.Listen, "127.") {
				continue
			}
			if f, ok := ib.Port.(float64); ok && f > 0 {
				seen[int(f)] = true
			}
		}
	}
	if ctl > 0 {
		seen[ctl], seen[ctl+1] = true, true
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func writeClaims(want []byte) {
	st, _ := loadAgent()
	ctl := st.Ctl
	if ctl == 0 {
		ctl = agentCtlPort
	}
	b, _ := json.Marshal(claimedPorts(want, ctl))
	p := filepath.Join(agentDir, "claims.json")
	if cur, _ := os.ReadFile(p); string(cur) != string(b) {
		_ = os.WriteFile(p, b, 0o600)
	}
}

// greLinkName: the GRE link of instance n on this server.
func greLinkName(n int) string {
	if n < 2 {
		return "xo-gre"
	}
	return "xo-gre" + strconv.Itoa(n)
}

// greOther: another instance whose GRE link is up here (0 = none). One GRE
// link per middle server: both main servers would use the same addresses
// inside it. The first one keeps it; when two are up at once the lower
// number wins.
func greOther() int {
	up := map[string]bool{}
	for _, l := range greLinks("xo-gre") {
		up[l] = true
	}
	own := up[greLinkName(agentInst)]
	for _, n := range agentInsts() {
		if n != agentInst && up[greLinkName(n)] && (!own || n < agentInst) {
			return n
		}
	}
	return 0
}

// otherClaims: ports the other instances claim (only lower-numbered ones
// when lowerOnly: they win a port both want).
func otherClaims(lowerOnly bool) map[int]bool {
	out := map[int]bool{}
	for _, n := range agentInsts() {
		if n == agentInst || (lowerOnly && n > agentInst) {
			continue
		}
		var l []int
		if b, err := os.ReadFile(filepath.Join(agentDirOf(n), "claims.json")); err == nil {
			_ = json.Unmarshal(b, &l)
		}
		if st, err := loadAgentAt(n); err == nil && st.Ctl > 0 {
			l = append(l, st.Ctl, st.Ctl+1)
		}
		for _, p := range l {
			out[p] = true
		}
	}
	return out
}

// portHint: the range suggested to this instance's main server, only when
// the middle server serves more than one (20000-29999 for the first,
// 30000-39999 for the second …). A suggestion: nothing is forced.
func portHint() [2]int {
	if len(agentInsts()) < 2 {
		return [2]int{}
	}
	from := 10000 * (agentInst + 1)
	if from > 60000 {
		from = 60000
	}
	return [2]int{from, from + 9999}
}

// ---------- install: one main server ----------

var ttyIn *bufio.Reader

func ask(q string) string {
	if ttyIn == nil {
		if f, err := os.Open("/dev/tty"); err == nil {
			ttyIn = bufio.NewReader(f)
		} else {
			ttyIn = bufio.NewReader(os.Stdin)
		}
	}
	fmt.Print(q)
	s, _ := ttyIn.ReadString('\n')
	return strings.TrimSpace(s)
}

func instLabel(n int) string {
	st, err := loadAgentAt(n)
	if err != nil {
		return fmt.Sprintf("main server %d", n)
	}
	return fmt.Sprintf("main server %d: %s", n, st.Join.Domain)
}

// agentInstallPick decides which instance a join code goes to. Since
// 0.19.0 a middle server serves one main server: the same main server
// reinstalls in place, another one replaces it (asked, or --replace). Servers
// that already serve several (0.17.x/0.18.x) keep working until the extras
// are removed from the menu, but no new one is added.
func agentInstallPick(code, mode string) error {
	j, err := decodeJoin(code)
	if err != nil {
		return err
	}
	if mode == "add" {
		return errors.New("a middle server serves one main server since 0.19.0; use --replace to switch it to " + j.Domain)
	}
	insts := agentInsts()
	for _, n := range insts {
		if st, err := loadAgentAt(n); err == nil && (st.Join.ID == j.ID || strings.EqualFold(st.Join.Domain, j.Domain)) {
			setAgentInst(n)
			return agentInstall(code)
		}
	}
	if len(insts) == 0 {
		setAgentInst(1)
		return agentInstall(code)
	}
	if mode == "" {
		fmt.Println("This middle server already serves:")
		for _, n := range insts {
			fmt.Println("  -", instLabel(n))
		}
		fmt.Println("A middle server serves one main server. Replacing disconnects the current one from this middle server.")
		if strings.ToLower(ask("Replace it with "+j.Domain+"? (y/N): ")) != "y" {
			return errors.New("nothing changed")
		}
		mode = "replace"
	}
	if mode != "replace" {
		return errors.New("unknown install mode")
	}
	n := insts[0]
	if len(insts) > 1 {
		for _, m := range insts {
			fmt.Printf("  %d) %s\n", m, instLabel(m))
		}
		v, _ := strconv.Atoi(ask(fmt.Sprintf("Which one to replace [%d]: ", n)))
		if v > 0 {
			n = v
		}
	}
	if !containsInt(insts, n) {
		return errors.New("no such main server here")
	}
	setAgentInst(n)
	fmt.Printf("Replacing %s\n", instLabel(n))
	agentCarriersRemove()
	if err := agentInstall(code); err != nil {
		return err
	}
	if len(insts) > 1 {
		fmt.Println("This middle server still serves more than one main server. Remove the others from the menu (xray-one, option 2).")
	}
	return nil
}

func containsInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// agentRemove removes this instance; the shared Xray goes with the last one.
func agentRemove() {
	agentCarriersRemove()
	_, _ = run(20*time.Second, "systemctl", "disable", "--now", agentUnit, agentRelay)
	_ = os.Remove("/etc/systemd/system/" + agentUnit + ".service")
	_ = os.Remove("/etc/systemd/system/" + agentRelay + ".service")
	_ = os.RemoveAll(agentDir)
	if len(agentInsts()) == 0 {
		_ = os.RemoveAll(agentXrayDir)
	}
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
	if agentInst > 1 {
		fmt.Printf("Main server %d removed from this middle server.\n", agentInst)
	} else {
		fmt.Println("Tunnel agent removed.")
	}
}

// agentPurge: `xray-one uninstall` on a middle server. Everything XRay One
// put here goes: every main server's services and folder, FRP / Backhaul
// services, GRE links and their firewall rules, the shared Xray, leftovers of
// half-finished installs, and (asked) this program. Nothing else is touched.
func agentPurge(force bool) {
	if !force {
		fmt.Println("This removes XRay One from this middle server: every main server's tunnel,")
		fmt.Println("FRP / Backhaul services, GRE links, its Xray and all its data.")
		if strings.ToLower(ask("Uninstall everything? (y/N): ")) != "y" {
			fmt.Println("Nothing changed.")
			return
		}
	}
	for _, n := range agentInsts() {
		setAgentInst(n)
		agentCarriersRemove()
	}
	var units []string
	for _, pre := range []string{"xray-one-agent", "xray-one-relay", "xo-frps", "xo-bhs"} {
		units = append(units, unitsWith(pre)...)
	}
	for _, u := range units {
		_, _ = run(20*time.Second, "systemctl", "disable", "--now", u)
		_ = os.Remove("/etc/systemd/system/" + u + ".service")
	}
	for _, l := range greLinks("xo-gre") {
		greDrop(l)
	}
	_ = os.Remove("/etc/sysctl.d/90-xray-one-gre.conf")
	dirs, _ := filepath.Glob(agentBaseDir + "-*")
	for _, d := range append(dirs, agentBaseDir, agentXrayDir) {
		_ = os.RemoveAll(d)
	}
	_ = os.Remove(agentSnapFile)
	_, _ = run(20*time.Second, "systemctl", "daemon-reload")
	_, _ = run(20*time.Second, "systemctl", "reset-failed")
	fmt.Printf("Removed %d services and all tunnel data.\n", len(units))
	if force || strings.ToLower(ask("Also delete the xray-one program itself? (y/N): ")) == "y" {
		if exe, err := os.Executable(); err == nil {
			_ = os.Remove(exe)
		}
		fmt.Println("XRay One removed from this middle server.")
		return
	}
	fmt.Println("Done. Run a main server's install command here to start fresh.")
}

// ---------- the middle server's SSH menu ----------

// agentMenu: `xray-one` on a middle server.
func agentMenu() {
	for {
		insts := agentInsts()
		fmt.Println()
		fmt.Println("  XRay One " + version + " · middle server")
		if len(insts) == 0 {
			fmt.Println("  Not connected to a main server yet.")
		}
		for _, n := range insts {
			setAgentInst(n)
			st, _ := loadAgent()
			relay, _ := run(5*time.Second, "systemctl", "is-active", agentRelay)
			ag, _ := run(5*time.Second, "systemctl", "is-active", agentUnit)
			link := "waiting"
			if st.Token != "" {
				link = "joined"
			}
			hint := ""
			if h := portHint(); h[0] > 0 {
				hint = fmt.Sprintf(" · suggested ports %d-%d", h[0], h[1])
			}
			fmt.Printf("  [%d] %s  relay %s · agent %s · %s · control port %d%s\n", n, st.Join.Domain,
				strings.TrimSpace(relay), strings.TrimSpace(ag), link, st.Ctl, hint)
		}
		if len(insts) > 1 {
			fmt.Println()
			fmt.Println("  ! A middle server serves one main server since 0.19.0. The extra ones still")
			fmt.Println("    work for now, but their ports and GRE get in each other's way: keep one,")
			fmt.Println("    remove the others with option 2.")
		}
		fmt.Println()
		if len(insts) == 0 {
			fmt.Println("   1) Connect to a main server (paste the install command or join code from its Tunnel tab)")
		} else {
			fmt.Println("   1) Switch to another main server (replaces the current one)")
		}
		fmt.Println("   2) Remove a main server")
		fmt.Println("   3) Ports in use on this server")
		fmt.Println("   4) Restart services")
		fmt.Println("   5) Recent log")
		fmt.Println("   6) Subscription mirror (own domain + SSL, works when the panel is filtered)")
		fmt.Println("   7) Debug file (no keys or UUIDs, to share)")
		fmt.Println("   9) Uninstall everything (start fresh)")
		fmt.Println("   0) Exit")
		switch ask("  › Choose: ") {
		case "1":
			code := ""
			for _, f := range strings.Fields(ask("Install command or join code: ")) {
				if _, err := decodeJoin(f); err == nil {
					code = f
				}
			}
			if code == "" {
				fmt.Println("No join code found in that text.")
				continue
			}
			if err := agentInstallPick(code, ""); err != nil {
				fmt.Println("Error:", err)
			}
		case "2":
			if len(insts) == 0 {
				continue
			}
			for _, n := range insts {
				fmt.Printf("  %d) %s\n", n, instLabel(n))
			}
			n, _ := strconv.Atoi(ask("Which one: "))
			if !containsInt(insts, n) {
				continue
			}
			if strings.ToLower(ask(fmt.Sprintf("Remove %s from this middle server? (y/N): ", instLabel(n)))) != "y" {
				continue
			}
			setAgentInst(n)
			agentRemove()
		case "3":
			agentShowPorts(insts)
		case "4":
			for _, n := range insts {
				setAgentInst(n)
				_, _ = run(30*time.Second, "systemctl", "restart", agentRelay, agentUnit)
			}
			fmt.Println("Restarted.")
		case "5":
			for _, n := range insts {
				setAgentInst(n)
				out, _ := run(10*time.Second, "journalctl", "-u", agentUnit, "-n", "15", "--no-pager")
				fmt.Printf("--- %s ---\n%s\n", instLabel(n), out)
			}
		case "6":
			agentSubMenu()
		case "7":
			if err := cliDebug("/etc/xray-one", ""); err != nil {
				fmt.Println("Debug file failed:", err)
			}
		case "9":
			agentPurge(false)
			if len(agentInsts()) == 0 {
				return
			}
		case "0", "q", "":
			return
		}
	}
}

// agentShowPorts lists listening ports with who holds or claims them.
func agentShowPorts(insts []int) {
	claim := map[int][]string{}
	for _, n := range insts {
		var l []int
		if b, err := os.ReadFile(filepath.Join(agentDirOf(n), "claims.json")); err == nil {
			_ = json.Unmarshal(b, &l)
		}
		for _, p := range l {
			claim[p] = append(claim[p], "main server "+strconv.Itoa(n))
		}
	}
	ls := scanListeners()
	ports := map[int]bool{}
	for p, l := range ls {
		for _, x := range l {
			if x.tcp {
				ports[p] = true
			}
		}
	}
	for p := range claim {
		ports[p] = true
	}
	var all []int
	for p := range ports {
		all = append(all, p)
	}
	sort.Ints(all)
	fmt.Println("  Port   Held by / claimed by")
	for _, p := range all {
		who := ""
		if len(ls[p]) > 0 {
			u, name := portHolder(p)
			who = orDefault(u, name)
		} else {
			who = "(not listening now)"
		}
		if c := claim[p]; len(c) > 0 {
			who += " · " + strings.Join(c, ", ")
		}
		fmt.Printf("  %-6d %s\n", p, who)
	}
	fmt.Println("  Every port here is reported to each main server, which will not use it for another tunnel.")
}

func orInt(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// agentLeftovers: anything of a middle server here, even a half-finished
// install with no agent.json.
func agentLeftovers() bool {
	if _, err := os.Stat(agentBaseDir); err == nil {
		return true
	}
	if _, err := os.Stat(agentXrayDir); err == nil {
		return true
	}
	if d, _ := filepath.Glob(agentBaseDir + "-*"); len(d) > 0 {
		return true
	}
	return len(unitsWith("xray-one-relay")) > 0
}
