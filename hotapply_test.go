package main

import "testing"

func TestPlanHotInbounds(t *testing.T) {
	base := `{"api":{"tag":"api"},"inbounds":[{"tag":"api","port":1},{"tag":"a","port":2}],"outbounds":[{"protocol":"freedom"}],"routing":{"rules":[]}}`
	load := func(s string) *OMap {
		v, err := ParseOrdered([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return asMap(v)
	}
	// add one
	n := load(base)
	n.Set("inbounds", append(asArr(n.Get("inbounds")), om("tag", "b", "port", 3)))
	p, ok := planHotInbounds([]byte(base), n)
	if !ok || len(p.add) != 1 || len(p.remove) != 0 {
		t.Fatalf("add: %v %+v", ok, p)
	}
	// edit one: remove + add
	n = load(base)
	asMap(asArr(n.Get("inbounds"))[1]).Set("port", 9)
	p, ok = planHotInbounds([]byte(base), n)
	if !ok || len(p.add) != 1 || len(p.remove) != 1 || p.remove[0] != "a" {
		t.Fatalf("edit: %v %+v", ok, p)
	}
	// routing changed too: restart
	n = load(base)
	n.Set("inbounds", append(asArr(n.Get("inbounds")), om("tag", "b", "port", 3)))
	asMap(n.Get("routing")).Set("rules", []any{om("inboundTag", []any{"b"}, "outboundTag", "x")})
	if _, ok = planHotInbounds([]byte(base), n); ok {
		t.Fatal("routing change must restart")
	}
	// API inbound changed: restart
	n = load(base)
	asMap(asArr(n.Get("inbounds"))[0]).Set("port", 5)
	if _, ok = planHotInbounds([]byte(base), n); ok {
		t.Fatal("api inbound change must restart")
	}
	// nothing changed
	if _, ok = planHotInbounds([]byte(base), load(base)); ok {
		t.Fatal("no change: nothing to do")
	}
}
