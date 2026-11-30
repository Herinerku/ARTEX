package veil

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Monitor observes a chain's health on an interval and logs transitions. It exists
// for AVAILABILITY visibility only: it reports whether the chain is up so the
// operator and the Status API can see a degraded engagement. It deliberately does
// NOT implement any untraceability "self-heal" — nothing here pursues operator
// unattributability (see CAPABILITIES-BOUNDARY.md). Restarting a dead chain for
// availability is the manager's job (a possible refinement; kept out of slice 1).
type Monitor struct {
	chain    *Chain
	interval time.Duration

	mu   sync.Mutex
	last bool
	seen bool
}

func NewMonitor(chain *Chain, interval time.Duration) *Monitor {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Monitor{chain: chain, interval: interval}
}

// Run blocks, checking health every interval until ctx is cancelled.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.interval)
	defer t.Stop()
	m.check(ctx) // one immediate check so Status is meaningful before the first tick
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.check(ctx)
		}
	}
}

func (m *Monitor) check(ctx context.Context) {
	h := m.chain.Healthy(ctx)
	m.mu.Lock()
	changed := !m.seen || h != m.last
	m.last, m.seen = h, true
	profile := m.chain.profile
	m.mu.Unlock()
	if !changed {
		return
	}
	if h {
		slog.Info("[veil] anonymity chain healthy", "profile", profile)
	} else {
		slog.Warn("[veil] anonymity chain unhealthy", "profile", profile)
	}
}

// Healthy returns the last observed chain health.
func (m *Monitor) Healthy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}
