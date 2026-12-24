package main

// Client limits that move with time: validity that starts at the first
// connection (ClientMeta.StartDays) and a monthly traffic reset
// (ClientMeta.Monthly / ResetAt).

import (
	"log"
	"time"
)

// setMonthly turns the monthly reset on or off. When on, the first reset is
// one month after the first connection for a client waiting for it, else one
// month from now.
func setMonthly(m *ClientMeta, on bool, now time.Time) {
	if !on {
		m.Monthly, m.ResetAt = false, 0
		return
	}
	if m.Monthly && m.ResetAt > 0 {
		return // already running: keep its day
	}
	m.Monthly = true
	m.ResetAt = 0
	if m.StartDays <= 0 {
		m.ResetAt = now.AddDate(0, 1, 0).Unix()
	}
}

// firstUse starts what waits for the first connection. Returns true when
// something changed.
func firstUse(m *ClientMeta, now time.Time) bool {
	changed := false
	if m.StartDays > 0 {
		m.ExpiryUnix = now.Add(time.Duration(m.StartDays * 24 * float64(time.Hour))).Unix()
		m.StartDays = 0
		changed = true
	}
	if m.Monthly && m.ResetAt == 0 {
		m.ResetAt = now.AddDate(0, 1, 0).Unix()
		changed = true
	}
	return changed
}

// countTraffic adds core counters to the clients (Up/Down, the daily log)
// and starts first-use limits.
func (a *App) countTraffic(st map[string][2]int64) {
	now := time.Now()
	for email, v := range st {
		if v[0] == 0 && v[1] == 0 {
			continue
		}
		if isExtraEmail(email) { // a per-country config counts for its client
			email, _ = extraBase(email)
		}
		email = a.store.Alias(email)
		a.store.Update(email, func(m *ClientMeta) {
			m.Up += v[0]
			m.Down += v[1]
			if firstUse(m, now) {
				log.Printf("%s: first connection, limits start now", email)
			}
		})
		if !isTunnelEmail(email) {
			a.usage.add(email, v[0], v[1], now)
		}
	}
	a.usage.save(false)
}

// nextReset moves a reset time forward by whole months until it is after now.
func nextReset(at int64, now time.Time) int64 {
	t := time.Unix(at, 0)
	for i := 0; i < 1200 && !t.After(now); i++ {
		t = t.AddDate(0, 1, 0)
	}
	return t.Unix()
}

// monthlyResets zeroes the traffic of clients whose month is over, and
// turns back on a client that was paused only for running out of traffic.
func (a *App) monthlyResets(now time.Time) {
	for _, m := range a.store.All() {
		if !m.Monthly || m.ResetAt == 0 || now.Unix() < m.ResetAt {
			continue
		}
		email := m.Email
		a.store.Update(email, func(c *ClientMeta) {
			c.Up, c.Down = 0, 0
			c.ResetAt = nextReset(c.ResetAt, now)
		})
		log.Printf("%s: monthly traffic reset", email)
		if m.Disabled && m.Reason == "traffic" && (m.ExpiryUnix == 0 || now.Unix() < m.ExpiryUnix) {
			if err := a.enableClient(email); err != nil {
				log.Printf("%s: could not turn back on after the monthly reset: %v", email, err)
			}
		}
	}
}
