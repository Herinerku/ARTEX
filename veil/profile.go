// Package veil is ARTEX's engagement-scoped operator egress anonymity layer.
//
// Veil builds a chain of local SOCKS5 hops (Tor today; Tor->Nym later) and exposes
// an entry SOCKS5 address that ARTEX points its recording proxy's egress upstream at.
// Because Veil sits at the upstream-egress position, every target request still
// passes through the scope gate and the recording/evidence proxy BEFORE it reaches
// Veil: Veil conceals the operator's origin IP from the TARGET, and it never routes
// around the scope gate, the recording proxy, or the operator-side audit.
//
// Out of scope by design (see CAPABILITIES-BOUNDARY.md): there is no "chameleon"
// profile. Residential-proxy consumer-identity spoofing to defeat third-party
// anti-fraud/bot/WAF controls is refused, so it does not exist in this type system.
// Veil also implements no general-untraceability goal: the health monitor restores a
// failed chain for availability only, and nothing pursues operator unattributability.
package veil

import (
	"fmt"
	"strings"
)

// ProfileName is a Veil posture.
type ProfileName string

const (
	// ProfileOff disables Veil (direct egress, or the operator's own global proxy).
	ProfileOff ProfileName = "off"
	// ProfileGhost is a single Tor hop: low-latency operator OPSEC.
	ProfileGhost ProfileName = "ghost"
	// ProfilePhantom is Tor -> Nym for traffic-analysis resistance. The Nym hop is
	// not yet runnable (Phase 2); the profile is recognized but Build refuses to run
	// it rather than silently route through a shorter chain.
	ProfilePhantom ProfileName = "phantom"
)

// HopKind identifies an anonymity hop implementation.
type HopKind string

const (
	HopTor HopKind = "tor"
	HopNym HopKind = "nym" // recognized but not yet runnable (Phase 2)
)

// HopSpec is one hop of a profile's chain.
type HopSpec struct {
	Kind HopKind
	// Transports are Tor pluggable transports (e.g. "obfs4"); empty = plain Tor.
	// A transport needs operator-supplied bridge lines to be useful.
	Transports []string
}

// Profile is a validated anonymity posture: an ordered chain of hops. The agent
// connects to the first hop, which forwards through the rest to the internet.
type Profile struct {
	Name ProfileName
	Hops []HopSpec
}

// errChameleon is returned for the removed consumer-identity-spoofing profile, so a
// request for it fails loudly instead of silently doing nothing.
var errChameleon = fmt.Errorf(
	"the 'chameleon' profile is out of scope and not implemented: residential-proxy " +
		"consumer-identity spoofing to defeat third-party anti-fraud/bot controls is refused " +
		"by CAPABILITIES-BOUNDARY.md")

// ParseProfile validates a profile name (case-insensitive). "chameleon" is refused.
func ParseProfile(name string) (ProfileName, error) {
	switch p := ProfileName(strings.ToLower(strings.TrimSpace(name))); p {
	case ProfileOff, ProfileGhost, ProfilePhantom:
		return p, nil
	case "chameleon":
		return ProfileOff, errChameleon
	case "":
		return ProfileOff, fmt.Errorf("empty veil profile (use off, ghost, or phantom)")
	default:
		return ProfileOff, fmt.Errorf("unknown veil profile %q (use off, ghost, or phantom)", name)
	}
}

// BuiltinProfile returns the built-in chain for a profile. Profiles are code-defined
// (not loaded from an editable store) so the capability boundary is part of the type
// system — there is no way to construct a chameleon chain. A config-driven profile
// store is a possible follow-on.
func BuiltinProfile(name ProfileName) (Profile, error) {
	switch name {
	case ProfileOff:
		return Profile{Name: ProfileOff}, nil
	case ProfileGhost:
		return Profile{Name: ProfileGhost, Hops: []HopSpec{{Kind: HopTor}}}, nil
	case ProfilePhantom:
		return Profile{Name: ProfilePhantom, Hops: []HopSpec{{Kind: HopTor}, {Kind: HopNym}}}, nil
	default:
		return Profile{}, fmt.Errorf("no built-in chain for profile %q", name)
	}
}
