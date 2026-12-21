package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"
)

// Hot apply: when a change touches only inbounds (add, edit, remove; the
// routing, outbounds and everything else stay byte-for-byte the same), apply
// it through Xray's API (api rmi / api adi) instead of restarting Xray.
// Restarting drops every connection on the server, including the admin's
// own when the panel is reached through one of these inbounds; the browser
// then may send the same request again ("port is busy" right after adding).
// With the API only the inbounds that changed are touched.

const hotMaxOps = 12 // more changes than this: a restart is simpler

type hotPlan struct {
	remove []string // tags to take down (removed or changed)
	add    []any    // inbounds to bring up (added or changed), in config order
}

// planHotInbounds compares the old file with the new config. ok=false means
// something other than inbounds changed (or the change can't be done live).
func planHotInbounds(orig []byte, next *OMap) (hotPlan, bool) {
	var p hotPlan
	ov, err := ParseOrdered(orig)
	if err != nil {
		return p, false
	}
	old := asMap(ov)
	if old == nil || next == nil {
		return p, false
	}
	// every top-level part except inbounds must be identical
	seen := map[string]bool{}
	for _, keys := range [][]string{old.keys, next.keys} {
		for _, k := range keys {
			if k == "inbounds" || seen[k] {
				continue
			}
			seen[k] = true
			if !bytes.Equal(EncodeIndent(old.Get(k)), EncodeIndent(next.Get(k))) {
				return p, false
			}
		}
	}
	index := func(arr []any) (map[string][]byte, []string, bool) {
		m := map[string][]byte{}
		var order []string
		for _, v := range arr {
			ib := asMap(v)
			tag := asStr(ib.Get("tag"))
			if ib == nil || tag == "" {
				return nil, nil, false
			}
			if _, dup := m[tag]; dup {
				return nil, nil, false
			}
			m[tag] = EncodeIndent(ib)
			order = append(order, tag)
		}
		return m, order, true
	}
	om1, _, ok1 := index(asArr(old.Get("inbounds")))
	nm, norder, ok2 := index(asArr(next.Get("inbounds")))
	if !ok1 || !ok2 {
		return p, false
	}
	api := apiTag(next)
	ops := 0
	for tag, enc := range om1 {
		if n, ok := nm[tag]; !ok || !bytes.Equal(n, enc) {
			if tag == api {
				return p, false // the API's own inbound: only a restart can change it
			}
			p.remove = append(p.remove, tag)
			ops++
		}
	}
	byTag := map[string]any{}
	for _, v := range asArr(next.Get("inbounds")) {
		byTag[asStr(asMap(v).Get("tag"))] = v
	}
	for _, tag := range norder {
		if o, ok := om1[tag]; !ok || !bytes.Equal(o, nm[tag]) {
			if tag == api {
				return p, false
			}
			p.add = append(p.add, byTag[tag])
			ops++
		}
	}
	if ops == 0 || ops > hotMaxOps {
		return p, false
	}
	return p, true
}

// hotInbounds runs the plan against the running Xray. Any error: the caller
// restarts Xray, which loads the (already written) file and so ends in the
// right state anyway.
func hotInbounds(core Core, orig []byte, next *OMap) error {
	if core.Bin == "" || core.APIAddr == "" || !serviceActive(core) {
		return errors.New("xray API not available")
	}
	p, ok := planHotInbounds(orig, next)
	if !ok {
		return errors.New("not an inbound-only change")
	}
	for _, tag := range p.remove {
		if out, err := run(10*time.Second, core.Bin, "api", "rmi", "--server="+core.APIAddr, tag); err != nil {
			return fmt.Errorf("rmi %s: %v: %s", tag, err, trimTo(out, 200))
		}
	}
	if len(p.add) > 0 {
		f, err := os.CreateTemp("", "xo-inbounds-*.json")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, _ = f.Write(EncodeIndent(om("inbounds", p.add)))
		f.Close()
		if out, err := run(15*time.Second, core.Bin, "api", "adi", "--server="+core.APIAddr, f.Name()); err != nil {
			return fmt.Errorf("adi: %v: %s", err, trimTo(out, 200))
		}
	}
	return nil
}
