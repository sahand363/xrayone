package main

import "testing"

func TestSniExceptions(t *testing.T) {
	l := sniNormDomains([]string{"Riot Games.com", "riotgames.com", "!chat.si.riotgames.com", "! http://cdn.ea.com/x", "ea.com", "!ea.com"})
	want := []string{"!cdn.ea.com", "!chat.si.riotgames.com", "!ea.com", "ea.com", "riotgames.com"}
	if len(l) != len(want) {
		t.Fatalf("norm: %v", l)
	}
	for i := range want {
		if l[i] != want[i] {
			t.Fatalf("norm: %v", l)
		}
	}
	m := map[string]bool{}
	for _, d := range []string{"riotgames.com", "!chat.si.riotgames.com", "battle.net", "!actual.battle.net", "demonware.net"} {
		m[d] = true
	}
	cases := map[string]bool{
		"auth.riotgames.com":         true,
		"riotgames.com.":             true,
		"euw1.chat.si.riotgames.com": false,
		"chat.si.riotgames.com":      false,
		"eu.actual.battle.net":       false,
		"oauth.battle.net":           true,
		"stun.us.demonware.net":      false,
		"turn2.demonware.net":        false,
		"stunning.demonware.net":     true,
		"prod.demonware.net":         true,
		"example.com":                false,
	}
	for h, w := range cases {
		if got := sniMatch(m, h); got != w {
			t.Errorf("sniMatch(%q) = %v, want %v", h, got, w)
		}
	}
	if p := sniPositive(l); len(p) != 2 || p[0] != "ea.com" {
		t.Fatalf("positive: %v", p)
	}
}
