package main

// Flap detection on the middle server. The search in agent.go moves on only
// after failures in a row, and one good heartbeat clears them, so a path that
// stalls some connections but lets small ones through (ping fine, TCP flows
// hang) never made it switch. Here every heartbeat and data test is kept for
// a few minutes and not cleared by a success: enough bad ones in the window
// and the agent moves, GRE first, then a UDP way, then the rest, and after
// flapStay it tries the way it left again (a still-bad path sends it back).

import (
	"sync"
	"time"
)

const (
	flapWindow = 5 * time.Minute // bad results counted over this time
	flapBad    = 3               // this many bad ones in the window: move
	flapGap    = 3 * time.Minute // no second move within this time of the last
	flapStay   = 3 * time.Hour   // then try the way we left again
	flapProbe  = time.Minute     // data test this often while anything failed lately
	flapSlow   = 8 * time.Second // a data test slower than this counts as bad (≈32 KB/s)
)

type healthEv struct {
	at time.Time
	ok bool
}

// healthWin: recent heartbeat and data-test results.
type healthWin struct {
	mu  sync.Mutex
	evs []healthEv
}

func (h *healthWin) add(ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	h.evs = append(h.evs, healthEv{now, ok})
	cut := 0
	for cut < len(h.evs) && now.Sub(h.evs[cut].at) > 2*flapWindow {
		cut++
	}
	h.evs = h.evs[cut:]
}

// bad: bad results within d.
func (h *healthWin) bad(d time.Duration) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, e := range h.evs {
		if !e.ok && time.Since(e.at) <= d {
			n++
		}
	}
	return n
}

func (h *healthWin) reset() {
	h.mu.Lock()
	h.evs = nil
	h.mu.Unlock()
}

// flapOrder: the ways to try when the current one flaps: GRE first (not TCP
// at all), then the UDP ways, then the rest in their usual order; the way we
// are on goes last.
func flapOrder(ways []string, cur string) []string {
	rank := func(w string) int {
		switch w {
		case tunnelMethodGRE:
			return 0
		case tunnelMethodHY, tunnelMethodKCP, tunnelMethodWG:
			return 1
		}
		return 2
	}
	out := make([]string, 0, len(ways))
	for r := 0; r <= 2; r++ {
		for _, w := range ways {
			if w != cur && rank(w) == r {
				out = append(out, w)
			}
		}
	}
	if contains(ways, cur) {
		out = append(out, cur)
	}
	return out
}
