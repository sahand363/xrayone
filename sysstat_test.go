package main

import "testing"

func TestParseCPULine(t *testing.T) {
	b, tot, ok := parseCPULine([]byte("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n"))
	if !ok || tot != 1000 || b != 150 {
		t.Fatalf("got busy=%d total=%d ok=%v", b, tot, ok)
	}
	if _, _, ok := parseCPULine([]byte("intr 1 2 3")); ok {
		t.Fatal("non-cpu line accepted")
	}
	if p := cpuPercent(150, 1000, 400, 1500); p != 50 {
		t.Fatalf("cpuPercent = %v", p)
	}
	if p := cpuPercent(150, 1000, 150, 1000); p != 0 {
		t.Fatalf("no time passed: %v", p)
	}
}

func TestParseMeminfo(t *testing.T) {
	u, tot, ok := parseMeminfo([]byte("MemTotal:  2000 kB\nMemFree: 300 kB\nMemAvailable:  500 kB\nBuffers: 10 kB\n"))
	if !ok || tot != 2000*1024 || u != 1500*1024 {
		t.Fatalf("got used=%d total=%d ok=%v", u, tot, ok)
	}
	u, _, _ = parseMeminfo([]byte("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 100 kB\nCached: 200 kB\n"))
	if u != 600*1024 {
		t.Fatalf("fallback used=%d", u)
	}
}
