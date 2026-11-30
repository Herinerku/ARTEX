package veil

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Status is a read-only snapshot of Veil's state. It carries no destination metadata.
type Status struct {
	Profile      ProfileName `json:"profile"`
	Running      bool        `json:"running"`
	Healthy      bool        `json:"healthy"`
	EntryAddr    string      `json:"entry_addr,omitempty"` // SOCKS5 host:port the egress upstream uses
	TorAvailable bool        `json:"tor_available"`
	NymAvailable bool        `json:"nym_available"` // nym-socks5-client present (WITH_NYM); needed by phantom
}

// Manager owns the active Veil chain for the instance. It is engagement-scoped: one
// profile at a time, instance-wide (the egress upstream is a global setting), which
// matches how ARTEX already treats the noise profile and run budgets. The caller
// applies the returned entry URL as the recording proxy's egress upstream; Veil
// never touches scope, recording, or audit.
type Manager struct {
	dataDir     string
	torBin      string // "" = tor not installed; non-off profiles then fail with a clear message
	nymBin      string // "" = nym-socks5-client not installed; phantom then fails clearly
	nymProvider string // optional operator-supplied Nym exit address (ARTEX_VEIL_NYM_PROVIDER)
	socksPort   int
	nymPort     int

	mu      sync.Mutex
	profile ProfileName
	chain   *Chain
	monitor *Monitor
	cancel  context.CancelFunc
}

// NewManager resolves the tor binary (from PATH when torBin is "") and prepares the
// manager in the off profile. dataDir holds the per-hop data directories. The Nym
// client (for the Phantom profile) is resolved from PATH, and its optional exit
// address from ARTEX_VEIL_NYM_PROVIDER — a config-driven provider store is a follow-on.
func NewManager(dataDir, torBin string) *Manager {
	if torBin == "" {
		if p, err := exec.LookPath("tor"); err == nil {
			torBin = p
		}
	}
	nymBin := ""
	if p, err := exec.LookPath("nym-socks5-client"); err == nil {
		nymBin = p
	}
	return &Manager{
		dataDir: dataDir, torBin: torBin,
		nymBin: nymBin, nymProvider: os.Getenv("ARTEX_VEIL_NYM_PROVIDER"),
		socksPort: 9050, nymPort: 1080, profile: ProfileOff,
	}
}

// TorAvailable reports whether the tor binary is present (WITH_VEIL build).
func (m *Manager) TorAvailable() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.torBin != ""
}

// NymAvailable reports whether the nym-socks5-client binary is present (WITH_NYM
// build). The Phantom profile needs it in addition to Tor.
func (m *Manager) NymAvailable() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nymBin != ""
}

// SocksURL is the SOCKS5 URL the egress upstream uses while a non-off profile is
// active. It is deterministic (the Tor SOCKS port), so the caller can apply it as a
// fail-closed egress upstream BEFORE Tor finishes bootstrapping: until Tor binds the
// port, egress through it is refused rather than leaking the origin directly.
func (m *Manager) SocksURL() string {
	return fmt.Sprintf("socks5://127.0.0.1:%d", m.socksPort)
}

// SetProfile tears down the current chain and brings up name's chain. It returns the
// entry SOCKS5 URL (socks5://host:port) the caller must apply as the egress upstream,
// or "" for the off profile.
func (m *Manager) SetProfile(ctx context.Context, name ProfileName) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.teardownLocked()
	if name == ProfileOff {
		m.profile = ProfileOff
		return "", nil
	}
	if m.torBin == "" {
		return "", fmt.Errorf("veil profile %q requires the tor binary; build the image with --build-arg WITH_VEIL=1", name)
	}
	prof, err := BuiltinProfile(name)
	if err != nil {
		return "", err
	}
	chain, err := Build(prof, m.hopFactory)
	if err != nil {
		return "", err
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	if err := chain.Start(ctx); err != nil {
		cancel()
		_ = chain.Close()
		return "", err
	}
	m.chain = chain
	m.profile = name
	m.cancel = cancel
	m.monitor = NewMonitor(chain, 30*time.Second)
	go m.monitor.Run(runCtx)
	return "socks5://" + chain.EntryAddr(), nil
}

// hopFactory builds a hop for a spec. Tor needs the WITH_VEIL binary; Nym (Phantom)
// needs the WITH_NYM binary. A missing binary returns ErrHopNotImplemented so the
// chain fails loudly rather than routing around the selected hop.
func (m *Manager) hopFactory(spec HopSpec) (Hop, error) {
	switch spec.Kind {
	case HopTor:
		return NewTorHop(m.torBin, filepath.Join(m.dataDir, "tor"),
			fmt.Sprintf("127.0.0.1:%d", m.socksPort), spec.Transports), nil
	case HopNym:
		if m.nymBin == "" {
			return nil, fmt.Errorf("%w: profile phantom requires the nym-socks5-client binary; build the image with --build-arg WITH_NYM=1", ErrHopNotImplemented)
		}
		return NewNymHop(m.nymBin, filepath.Join(m.dataDir, "nym"),
			fmt.Sprintf("127.0.0.1:%d", m.nymPort), m.nymProvider), nil
	default:
		return nil, fmt.Errorf("%w: hop kind %q", ErrHopNotImplemented, spec.Kind)
	}
}

// Status returns a snapshot of the current state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Profile: m.profile, TorAvailable: m.torBin != "", NymAvailable: m.nymBin != ""}
	if m.chain != nil {
		st.Running = true
		st.EntryAddr = m.chain.EntryAddr()
		if m.monitor != nil {
			st.Healthy = m.monitor.Healthy()
		}
	}
	return st
}

// Close stops the active chain.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.teardownLocked()
}

func (m *Manager) teardownLocked() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.chain != nil {
		_ = m.chain.Close()
		m.chain = nil
	}
	m.monitor = nil
	m.profile = ProfileOff
}
