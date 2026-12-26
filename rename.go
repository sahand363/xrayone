package main

// Renaming a client: the name is the Xray "email" on every inbound, the key
// of its limits and traffic, and the title of its subscription. The
// subscription link (its token) stays the same.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// POST /api/users/rename {from, to}
func (a *App) handleRenameUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, 400, err)
		return
	}
	from, to := req.From, strings.TrimSpace(req.To)
	if from == to {
		writeJSONResp(w, 200, map[string]bool{"ok": true})
		return
	}
	if !reEmail.MatchString(to) || isTunnelEmail(to) || isTunnelEmail(from) {
		fail(w, 400, errors.New("name may use letters, digits and . _ @ + - only"))
		return
	}
	if err := a.renameClient(from, to); err != nil {
		fail(w, 400, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func (a *App) renameClient(from, to string) error {
	a.store.mu.Lock()
	_, had := a.store.Clients[from]
	_, taken := a.store.Clients[to]
	a.store.mu.Unlock()
	root, _, err := a.cfg.Load()
	if err != nil {
		return err
	}
	if taken || emailInUse(root, to) {
		return errors.New("a client with this name already exists")
	}
	if !had && !emailInUse(root, from) {
		return errors.New("client not found")
	}
	// traffic counted under the old name until now goes to the client first
	if core := DetectCore(); core.APIAddr != "" {
		if st, err := statsQuery(core, core.APIAddr); err == nil {
			a.countTraffic(st)
		}
	}
	a.store.SetAlias(from, to) // a late counter for the old name still lands here
	err = a.cfg.Mutate(func(root *OMap) error {
		for _, v := range asArr(root.Get("inbounds")) {
			for _, c := range clientsOf(asMap(v)) {
				if cm := asMap(c); cm != nil && asStr(cm.Get("email")) == from {
					cm.Set("email", to)
				}
			}
		}
		return nil
	})
	if err != nil {
		a.store.SetAlias(from, "")
		return err
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	m := a.store.Clients[from]
	if m == nil {
		m = &ClientMeta{SubToken: randHex(16)}
	}
	delete(a.store.Clients, from)
	m.Email = to
	for id, raw := range m.Saved { // a disabled client's entries wait here
		v, err := ParseOrdered(raw)
		if cm := asMap(v); err == nil && cm != nil {
			cm.Set("email", to)
			if b, err := json.Marshal(cm); err == nil {
				m.Saved[id] = b
			}
		}
	}
	a.store.Clients[to] = m
	if m.CountryExits { // its per-country configs follow the new name
		go func() { _ = a.ipsRewrite() }()
	}
	a.usage.rename(from, to)
	a.usage.save(true)
	return a.store.saveLocked()
}

// Alias maps a client's old name to its new one (in memory only).
func (s *Store) Alias(email string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.renamed[email]; ok {
		return n
	}
	return email
}

func (s *Store) SetAlias(from, to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renamed == nil {
		s.renamed = map[string]string{}
	}
	if to == "" {
		delete(s.renamed, from)
		return
	}
	for k, v := range s.renamed { // a → b, then b → c: a goes to c
		if v == from {
			s.renamed[k] = to
		}
	}
	s.renamed[from] = to
}
