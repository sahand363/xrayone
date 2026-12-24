package main

// ipsiphon per-client country configs ("Per-country exits" on a client):
// the client's subscription gets one extra config per enabled exit. Each
// extra config is a hidden client "<name>~<exit id>" on the client's first
// VLESS / VMess / Trojan inbound, with a secret derived from the client's own
// (HMAC, so it is stable across rewrites and nobody without the client's
// secret can compute it), routed by a user rule to that exit. The extra
// clients are written from scratch on every config write, so pausing,
// deleting or renaming the client, or turning an exit off, removes them.
// Their traffic counts toward the client.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const ipsExtraSep = "~" // never allowed in a client name (reEmail)

func isExtraEmail(e string) bool { return strings.Contains(e, ipsExtraSep) }

// extraBase: "ali~psi-ca" -> "ali", "psi-ca".
func extraBase(e string) (string, string) {
	b, id, _ := strings.Cut(e, ipsExtraSep)
	return b, id
}

func ipsExtraOK(proto string) bool { return proto == "vless" || proto == "vmess" || proto == "trojan" }

func ipsDerive(secret, id string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("xrayone-ipsiphon-extra:" + id))
	return m.Sum(nil)
}

func ipsDeriveUUID(secret, id string) string {
	b := ipsDerive(secret, id)[:16]
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ipsExtraClient: a copy of c with a derived secret and the extra name.
func ipsExtraClient(proto string, c *OMap, id string) *OMap {
	n := NewOMap()
	for _, k := range c.keys {
		n.Set(k, c.Get(k))
	}
	base := asStr(c.Get("email"))
	n.Set("email", base+ipsExtraSep+id)
	switch proto {
	case "vless", "vmess":
		n.Set("id", ipsDeriveUUID(asStr(c.Get("id")), id))
	case "trojan":
		n.Set("password", hex.EncodeToString(ipsDerive(asStr(c.Get("password")), id)[:16]))
	}
	return n
}

// ipsSetExtras removes every extra client and, for each email in cx, adds
// one per exit in ids on that client's first eligible inbound. It returns
// exit id -> extra emails (for the user routing rules).
func ipsSetExtras(root *OMap, cx map[string]bool, ids []string) map[string][]any {
	atag := apiTag(root)
	type spot struct {
		ib *OMap
		c  *OMap
	}
	first := map[string]spot{}
	for _, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil || !supportsClients(ib) {
			continue
		}
		var keep []any
		changed := false
		for _, cv := range clientsOf(ib) {
			if isExtraEmail(asStr(asMap(cv).Get("email"))) {
				changed = true
				continue
			}
			keep = append(keep, cv)
		}
		if changed {
			if keep == nil {
				keep = []any{}
			}
			setClients(ib, keep)
		}
		tag := asStr(ib.Get("tag"))
		if tag == "" || isSystemTag(tag) || tag == atag || !ipsExtraOK(asStr(ib.Get("protocol"))) {
			continue
		}
		for _, cv := range keep {
			c := asMap(cv)
			e := asStr(c.Get("email"))
			if _, ok := first[e]; !ok && cx[e] {
				first[e] = spot{ib, c}
			}
		}
	}
	out := map[string][]any{}
	if len(ids) == 0 {
		return out
	}
	var emails []string
	for e := range first {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	for _, e := range emails {
		s := first[e]
		proto := asStr(s.ib.Get("protocol"))
		cl := clientsOf(s.ib)
		for _, id := range ids {
			x := ipsExtraClient(proto, s.c, id)
			cl = append(cl, x)
			out[id] = append(out[id], asStr(x.Get("email")))
		}
		setClients(s.ib, cl)
	}
	return out
}

// ipsExtraLabel: the name an extra config gets in the subscription.
func ipsExtraLabel(email, id string) string {
	return email + " · " + ipsLabelEN(id)
}

func ipsLabelEN(id string) string {
	m, cc, _ := strings.Cut(id, "-")
	name := strings.ToUpper(cc)
	for _, c := range psxCountries {
		if c.CC == cc {
			name = c.Name
		}
	}
	for _, c := range pvCountries {
		if c.CC == cc {
			name = c.Name
		}
	}
	for _, c := range wgLocations {
		if c.CC == cc {
			name = c.Name
		}
	}
	flag := ""
	if len(cc) == 2 {
		flag = string(rune(0x1F1E6+int(cc[0]-'a'))) + string(rune(0x1F1E6+int(cc[1]-'a'))) + " "
	}
	model := map[string]string{ipsModelPsi: "Psiphon", ipsModelWG: "WireGuard·hide.me", ipsModelPV: "WireGuard·Proton"}[m]
	return flag + name + " · " + model
}
