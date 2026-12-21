package main

import "testing"

// The same vector is in X1's ActSignTest (Kotlin): both sides must agree.
func TestSniActVector(t *testing.T) {
	key := "0123456789abcdef0123"
	if got := sniActID(key); got != sniActIDWant {
		t.Fatalf("id %s", got)
	}
	if got := sniActSig(key, 1765000000); got != sniActSigWant {
		t.Fatalf("sig %s", got)
	}
}

func TestSniActCheck(t *testing.T) {
	key := "0123456789abcdef0123"
	ids := map[string]string{sniActID(key): key}
	used := map[string]int64{}
	now := int64(1765000000)
	good := sniActID(key) + "/1765000000/" + sniActSig(key, now)
	if k, _, why := sniActCheck(good, now+60, ids, used); k != key || why != "" {
		t.Fatalf("good: %q %q", k, why)
	}
	used[sniActSig(key, now)] = now + 600
	if _, _, why := sniActCheck(good, now, ids, used); why != "used" {
		t.Fatalf("replay: %q", why)
	}
	if _, _, why := sniActCheck(good, now+sniActWindow+1, ids, map[string]int64{}); why != "time" {
		t.Fatalf("old: %q", why)
	}
	if _, _, why := sniActCheck(sniActID(key)+"/1765000000/"+sniActSig("other", now), now, ids, map[string]int64{}); why != "sig" {
		t.Fatalf("forged: %q", why)
	}
	if _, _, why := sniActCheck("ffffffffffffffff/1765000000/00", now, ids, used); why != "unknown" {
		t.Fatalf("unknown: %q", why)
	}
	if _, _, why := sniActCheck(good+"/x", now, ids, used); why != "bad" {
		t.Fatalf("bad: %q", why)
	}
}

const (
	sniActIDWant  = "8cecd4b90fb9a7cc"
	sniActSigWant = "956acb2feb302b9ca2f0e93aa0f26d09"
)
