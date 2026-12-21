package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnitOfCgroup(t *testing.T) {
	cases := map[string]string{
		"0::/system.slice/xray-samsung.service\n":                                     "xray-samsung",
		"0::/system.slice/xray.service":                                               "xray",
		"0::/user.slice/user-0.slice/session-3.scope":                                 "",
		"0::/user.slice/user-0.slice/user@0.service/app.slice/xray.service":           "",
		"12:pids:/system.slice/xray@main.service\n0::/system.slice/xray@main.service": "xray@main",
	}
	for in, want := range cases {
		if got := unitOfCgroup(in); got != want {
			t.Errorf("unitOfCgroup(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseXrayProc(t *testing.T) {
	cases := []struct {
		args []string
		unit string
		ok   bool
		cfg  string
	}{
		{[]string{"/usr/local/bin/xray", "run", "-config", "/etc/x.json"}, "xray", true, "/etc/x.json"},
		{[]string{"xray", "run", "-c=/etc/x.json"}, "", false, ""},
		{[]string{"xray", "run", "-config=/etc/x.json"}, "", true, "/etc/x.json"},
		{[]string{"/usr/local/bin/xray", "run", "-test", "-config", "/etc/x.json"}, "", false, ""},
		{[]string{"/usr/local/bin/xray", "run", "-config", "/etc/x.json", "-test=true"}, "xray", false, ""},
		{[]string{"/usr/local/bin/xray", "run", "-config", "/etc/x.json"}, "xray-one", false, ""},
		{[]string{"/usr/local/bin/xray", "run", "-config", "/r.json"}, "xray-one-relay-2", false, ""},
		{[]string{"/usr/bin/nginx", "-c", "/etc/nginx.conf"}, "", false, ""},
		{[]string{"/usr/local/bin/xray", "run"}, "xray", false, ""},
	}
	for _, c := range cases {
		f, ok := parseXrayProc(c.args, c.unit)
		if ok != c.ok || (ok && f.cfg != c.cfg) {
			t.Errorf("parseXrayProc(%v, %q) = %+v %v, want ok=%v cfg=%q", c.args, c.unit, f, ok, c.ok, c.cfg)
		}
	}
}

func TestRestartableUnit(t *testing.T) {
	for u, want := range map[string]bool{"xray": true, "xray@main": true, "": false, "user@0": false, "session-3": false} {
		if restartableUnit(u) != want {
			t.Errorf("restartableUnit(%q) != %v", u, want)
		}
	}
}

func TestUnitBin(t *testing.T) {
	cases := map[string]string{
		"{ path=/opt/xray/xray ; argv[]=/opt/xray/xray run -config /etc/x.json ; ignore_errors=no }": "/opt/xray/xray",
		"{ argv[]=/usr/local/bin/xray run -c /x.json ; }":                                            "/usr/local/bin/xray",
		"{ path=/bin/sh ; argv[]=/bin/sh -c xray run ; }":                                            "",
		"{ path=/usr/local/bin/xray-one ; argv[]=/usr/local/bin/xray-one serve ; }":                  "",
		"": "",
	}
	for in, want := range cases {
		if got := unitBin(in); got != want {
			t.Errorf("unitBin(%q) = %q, want %q", in, got, want)
		}
	}
}

// A failed change to a config that did not exist removes the file again,
// never leaving a 0-byte config behind.
func TestRestoreConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"new":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := restoreConfig(p, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("config not removed: %v", err)
	}
	if err := restoreConfig(p, nil); err != nil {
		t.Fatalf("removing a missing file: %v", err)
	}
	if err := restoreConfig(p, []byte(`{"old":1}`)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != `{"old":1}` {
		t.Fatalf("config not restored: %q", b)
	}
}
