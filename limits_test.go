package main

import (
	"strings"
	"testing"
	"time"
)

func TestFirstUseAndMonthly(t *testing.T) {
	now := time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC)
	m := &ClientMeta{}
	applyLimits(m, clientReq{ExpiryDays: 30, FirstUse: true, Monthly: ptrBool(true)}, true)
	if m.ExpiryUnix != 0 || m.StartDays != 30 || !m.Monthly || m.ResetAt != 0 {
		t.Fatalf("pending state wrong: %+v", m)
	}
	if !firstUse(m, now) {
		t.Fatal("first use did nothing")
	}
	if got := time.Unix(m.ExpiryUnix, 0).UTC(); !got.Equal(now.Add(30 * 24 * time.Hour)) {
		t.Fatalf("expiry %v", got)
	}
	if m.StartDays != 0 || m.ResetAt != now.AddDate(0, 1, 0).Unix() {
		t.Fatalf("after first use: %+v", m)
	}
	if firstUse(m, now.Add(time.Hour)) {
		t.Fatal("first use ran twice")
	}
	// a reset far in the past moves to the next future month boundary
	if n := nextReset(now.Unix(), now.AddDate(0, 3, 1)); n <= now.AddDate(0, 3, 1).Unix() {
		t.Fatalf("nextReset not in the future: %v", time.Unix(n, 0))
	}
	// turning monthly off clears it; on again without pending starts from now
	setMonthly(m, false, now)
	if m.Monthly || m.ResetAt != 0 {
		t.Fatal("monthly off failed")
	}
	setMonthly(m, true, now)
	if m.ResetAt != now.AddDate(0, 1, 0).Unix() {
		t.Fatal("monthly on failed")
	}
	// a client that already used traffic gets a normal expiry
	u := &ClientMeta{Up: 5}
	applyLimits(u, clientReq{ExpiryDays: 10, FirstUse: true, SetExpiry: true}, false)
	if u.StartDays != 0 || u.ExpiryUnix == 0 {
		t.Fatalf("used client: %+v", u)
	}
}

func ptrBool(b bool) *bool { return &b }

func TestUsageLog(t *testing.T) {
	u := openUsageLog(t.TempDir())
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	u.add("ali", 9, 9, now.AddDate(0, 0, -100))
	u.add("ali", 50, 0, now.AddDate(0, 0, -1))
	u.add("ali", 100, 200, now)
	u.add("ali", 1, 2, now)
	d := u.last("ali", 3, now)
	if len(d) != 3 || d[2].Up != 101 || d[2].Down != 202 || d[1].Up != 50 || d[0].Up != 0 {
		t.Fatalf("days %+v", d)
	}
	if len(u.Days["ali"]) != 2 {
		t.Fatalf("old day not pruned: %v", u.Days["ali"])
	}
	u.rename("ali", "reza")
	if len(u.last("reza", 1, now)) != 1 || u.last("reza", 1, now)[0].Up != 101 {
		t.Fatal("rename lost data")
	}
	u.save(true)
	v := openUsageLog(u.path[:strings.LastIndex(u.path, "/")])
	if v.last("reza", 1, now)[0].Down != 202 {
		t.Fatal("not saved")
	}
	bars, any := subChart(d)
	if !any || len(bars) != 3 || bars[2].H != 100 || bars[0].H != 0 {
		t.Fatalf("bars %+v", bars)
	}
}

func TestRedact(t *testing.T) {
	in := `{"inbounds":[{"settings":{"clients":[{"id":"6f1c2a3e-1111-4222-8333-123456789abc","email":"ali"}]},
"streamSettings":{"realitySettings":{"privateKey":"aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qga2V5IQ","shortIds":["ab12"],"serverNames":["www.example.com"]}}}],
"passHash":"$2a$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234","basePath":"/abc123/","note":"uuid 6f1c2a3e-1111-4222-8333-123456789abc token 0123456789abcdef0123456789abcdef"}`
	out := string(redactJSON([]byte(in)))
	for _, bad := range []string{"6f1c2a3e", "aGVsbG8", "ab12", "$2a$", "/abc123/", "0123456789abcdef0123"} {
		if strings.Contains(out, bad) {
			t.Fatalf("leaked %q in\n%s", bad, out)
		}
	}
	for _, keep := range []string{"ali", "www.example.com"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("lost %q", keep)
		}
	}
	txt := redactText("frpc token = s3cr3tvalue\nhttps://user:pw@host/x")
	if strings.Contains(txt, "s3cr3tvalue") || strings.Contains(txt, "pw@") {
		t.Fatalf("text leak: %s", txt)
	}
}
