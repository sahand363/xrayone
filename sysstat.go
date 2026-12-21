package main

import (
	"bufio"
	"bytes"
	"math"
	"os"
	"strconv"
	"strings"
)

// cpuTimes reads the first "cpu" line of /proc/stat: busy and total jiffies
// since boot. ok is false off Linux or when the file can't be read.
func cpuTimes() (busy, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	return parseCPULine(b)
}

func parseCPULine(b []byte) (busy, total uint64, ok bool) {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	// user nice system idle iowait irq softirq steal guest guest_nice;
	// guest time is already inside user/nice, so stop at steal.
	var idle uint64
	for i, s := range f[1:] {
		if i >= 8 {
			break
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += v
		if i == 3 || i == 4 { // idle, iowait
			idle += v
		}
	}
	return total - idle, total, total > 0
}

// cpuPercent turns two cpuTimes readings into a busy share, 0..100, one decimal.
func cpuPercent(pb, pt, b, t uint64) float64 {
	if t <= pt || b < pb {
		return 0
	}
	p := float64(b-pb) / float64(t-pt) * 100
	return math.Round(math.Min(100, math.Max(0, p))*10) / 10
}

// memUsage reads /proc/meminfo: used (total minus available) and total, in bytes.
func memUsage() (used, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	return parseMeminfo(b)
}

func parseMeminfo(b []byte) (used, total uint64, ok bool) {
	var avail, free, buf, cached uint64
	haveAvail := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, rest, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		v *= 1024 // kB
		switch k {
		case "MemTotal":
			total = v
		case "MemAvailable":
			avail, haveAvail = v, true
		case "MemFree":
			free = v
		case "Buffers":
			buf = v
		case "Cached":
			cached = v
		}
	}
	if total == 0 {
		return 0, 0, false
	}
	if !haveAvail { // very old kernels
		avail = free + buf + cached
	}
	if avail > total {
		avail = total
	}
	return total - avail, total, true
}
