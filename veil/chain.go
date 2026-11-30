package veil

import (
	"context"
	"errors"
	"fmt"
)

// ErrHopNotImplemented is returned when a profile needs a hop kind that is not yet
// runnable (currently the Nym hop used by Phantom — Phase 2).
var ErrHopNotImplemented = errors.New("veil: hop not implemented")

// Hop is a running anonymity hop that exposes a local SOCKS5 listener.
type Hop interface {
	Kind() HopKind
	// Start launches the hop and returns once it is ready, bounded by ctx.
	Start(ctx context.Context) error
	// SOCKSAddr is the hop's local SOCKS5 "host:port"; valid only after Start returns nil.
	SOCKSAddr() string
	// Healthy reports current liveness, bounded by ctx.
	Healthy(ctx context.Context) bool
	// Close stops the hop and releases its resources.
	Close() error
}

// hopFactory builds a Hop from a spec. Injected so tests can substitute a fake hop,
// and so the Nym hop can be registered when it lands.
type hopFactory func(spec HopSpec) (Hop, error)

// upstreamSetter is a Hop that can route its own egress through an upstream SOCKS5
// proxy (another hop). It is how a non-terminal hop chains into the next one — e.g.
// the Tor hop dials its guards through the Nym hop for Phantom. A terminal hop (the
// one that reaches the internet, such as Nym) does not implement it.
type upstreamSetter interface {
	SetUpstreamSOCKS(addr string)
}

// Chain is an ordered set of hops for one profile. The agent connects to the entry
// (first) hop; each hop routes its egress through the next, and the last hop reaches
// the internet. For single-hop Ghost, entry == the Tor hop. For Phantom the order is
// {Tor, Nym}: the agent connects to Tor (entry), Tor dials out through Nym, so the
// wire is operator -> Nym mixnet -> Tor guard -> Tor exit -> target.
type Chain struct {
	profile ProfileName
	hops    []Hop
}

// Build constructs (but does not start) the chain for a profile using factory. It
// never silently shortens a chain: an unavailable hop makes factory fail (e.g. the
// Nym hop without the WITH_NYM binary), and a non-terminal hop that cannot route
// through an upstream is rejected here rather than quietly bypassing the next hop.
func Build(p Profile, factory hopFactory) (*Chain, error) {
	if p.Name == ProfileOff {
		return &Chain{profile: ProfileOff}, nil
	}
	if len(p.Hops) == 0 {
		return nil, fmt.Errorf("veil: profile %q has no hops", p.Name)
	}
	hops := make([]Hop, 0, len(p.Hops))
	for _, spec := range p.Hops {
		h, err := factory(spec)
		if err != nil {
			for _, started := range hops {
				_ = started.Close()
			}
			return nil, err
		}
		hops = append(hops, h)
	}
	// Every hop but the last must be able to chain through the next one, or the
	// selected multi-hop path cannot be built — fail loudly instead of running a
	// shorter chain than the operator chose.
	for i := 0; i < len(hops)-1; i++ {
		if _, ok := hops[i].(upstreamSetter); !ok {
			for _, h := range hops {
				_ = h.Close()
			}
			return nil, fmt.Errorf("%w: profile %q hop %d (%s) cannot route through the next hop",
				ErrHopNotImplemented, p.Name, i, hops[i].Kind())
		}
	}
	return &Chain{profile: p.Name, hops: hops}, nil
}

// Start brings the chain up from the terminal hop back to the entry, so each hop's
// upstream listener is already running before the hop that dials through it starts.
// Before starting a non-terminal hop, its egress is pointed at the next hop's SOCKS
// address. On any failure the hops already started (the later ones) are stopped.
func (c *Chain) Start(ctx context.Context) error {
	for i := len(c.hops) - 1; i >= 0; i-- {
		if i < len(c.hops)-1 {
			// guaranteed by Build, but assert rather than route around a hop
			us, ok := c.hops[i].(upstreamSetter)
			if !ok {
				c.stopFrom(i + 1)
				return fmt.Errorf("veil: %s hop cannot route through the next hop", c.hops[i].Kind())
			}
			us.SetUpstreamSOCKS(c.hops[i+1].SOCKSAddr())
		}
		if err := c.hops[i].Start(ctx); err != nil {
			c.stopFrom(i + 1)
			return fmt.Errorf("veil: starting %s hop: %w", c.hops[i].Kind(), err)
		}
	}
	return nil
}

// stopFrom closes hops[from:] (the already-started, internet-ward hops).
func (c *Chain) stopFrom(from int) {
	for j := from; j < len(c.hops); j++ {
		_ = c.hops[j].Close()
	}
}

// EntryAddr is the SOCKS5 "host:port" the egress upstream points at (the first hop).
// Empty for the off profile.
func (c *Chain) EntryAddr() string {
	if len(c.hops) == 0 {
		return ""
	}
	return c.hops[0].SOCKSAddr()
}

// Healthy reports whether every hop is live (false for an empty/off chain).
func (c *Chain) Healthy(ctx context.Context) bool {
	if len(c.hops) == 0 {
		return false
	}
	for _, h := range c.hops {
		if !h.Healthy(ctx) {
			return false
		}
	}
	return true
}

// Close stops every hop in reverse order, returning the first error.
func (c *Chain) Close() error {
	var err error
	for i := len(c.hops) - 1; i >= 0; i-- {
		if cerr := c.hops[i].Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}
