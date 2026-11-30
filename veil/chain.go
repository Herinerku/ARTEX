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

// Chain is an ordered set of hops for one profile. The agent connects to the entry
// (first) hop. For the single-hop Ghost profile, entry == the Tor hop.
//
// Multi-hop forwarding (wiring hop N's egress through hop N+1, for Phantom's
// Tor->Nym) is deferred with the Nym hop; Build refuses a >1-hop profile until then,
// so a chain never silently drops a hop and routes through a shorter path than the
// operator selected.
type Chain struct {
	profile ProfileName
	hops    []Hop
}

// Build constructs (but does not start) the chain for a profile using factory.
func Build(p Profile, factory hopFactory) (*Chain, error) {
	if p.Name == ProfileOff {
		return &Chain{profile: ProfileOff}, nil
	}
	if len(p.Hops) == 0 {
		return nil, fmt.Errorf("veil: profile %q has no hops", p.Name)
	}
	if len(p.Hops) > 1 {
		return nil, fmt.Errorf("%w: profile %q needs %d hops; multi-hop chaining (Tor->Nym) is not implemented yet",
			ErrHopNotImplemented, p.Name, len(p.Hops))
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
	return &Chain{profile: p.Name, hops: hops}, nil
}

// Start brings up every hop in order.
func (c *Chain) Start(ctx context.Context) error {
	for _, h := range c.hops {
		if err := h.Start(ctx); err != nil {
			return fmt.Errorf("veil: starting %s hop: %w", h.Kind(), err)
		}
	}
	return nil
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
