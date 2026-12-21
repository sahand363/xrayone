package main

// TCP congestion control (BBR) on this server and on the middle servers.
//
// BBR is the kernel's choice for TCP: it decides how fast TCP sends when the
// path loses or queues packets. Every TCP tunnel method (WS, XHTTP,
// REALITY, direct, FRP, Backhaul, SSH) and every TCP config of the users
// runs on it, on both ends: each side's setting governs what that side
// sends. UDP methods do not use it (Hysteria 2 runs its own BBR inside
// Xray; WireGuard and mKCP have their own logic).

import (
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

var reCC = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)

const bbrSysctl = "/etc/sysctl.d/90-xray-one-bbr.conf"

func readSys(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// netCC: the congestion control TCP uses now and the default queue.
func netCC() (cc, qdisc string) {
	return readSys("/proc/sys/net/ipv4/tcp_congestion_control"), readSys("/proc/sys/net/core/default_qdisc")
}

type ccInfo struct {
	CC    string   `json:"cc"`
	Qdisc string   `json:"qdisc"`
	Avail []string `json:"avail"`
	On    bool     `json:"on"`  // BBR in use
	Can   bool     `json:"can"` // the kernel has BBR (loaded or as a module)
}

func (a *App) ccView() ccInfo {
	cc, q := netCC()
	v := ccInfo{CC: cc, Qdisc: q, Avail: strings.Fields(readSys("/proc/sys/net/ipv4/tcp_available_congestion_control")), On: cc == "bbr"}
	v.Can = inList(v.Avail, "bbr") || bbrModule()
	return v
}

// bbrModule: tcp_bbr exists as a module for the running kernel.
func bbrModule() bool {
	rel := readSys("/proc/sys/kernel/osrelease")
	if rel == "" {
		return false
	}
	out, _ := run(5*time.Second, "modinfo", "-n", "tcp_bbr")
	return strings.TrimSpace(out) != "" && !strings.Contains(out, "not found")
}

// enableBBR turns BBR (with the fq queue) on now and after reboots.
func enableBBR() error {
	_, _ = run(10*time.Second, "modprobe", "tcp_bbr")
	if !inList(strings.Fields(readSys("/proc/sys/net/ipv4/tcp_available_congestion_control")), "bbr") {
		return errors.New("this kernel has no BBR (tcp_bbr); a kernel 4.9 or newer has it")
	}
	if err := os.WriteFile(bbrSysctl, []byte("net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n"), 0o644); err != nil {
		return err
	}
	_ = os.MkdirAll("/etc/modules-load.d", 0o755)
	_ = os.WriteFile("/etc/modules-load.d/xray-one-bbr.conf", []byte("tcp_bbr\n"), 0o644)
	if out, err := run(10*time.Second, "sysctl", "-q", "-p", bbrSysctl); err != nil {
		return errors.New("sysctl: " + trimTo(out, 200))
	}
	if cc, _ := netCC(); cc != "bbr" {
		return errors.New("BBR did not turn on (another sysctl file may override it)")
	}
	return nil
}

// GET /api/net/bbr: what TCP uses now. POST: turn BBR on.
func (a *App) handleBBR(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := enableBBR(); err != nil {
			fail(w, 400, err)
			return
		}
	}
	writeJSONResp(w, 200, a.ccView())
}
