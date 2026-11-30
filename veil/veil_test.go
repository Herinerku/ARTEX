package veil

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseProfile(t *testing.T) {
	cases := []struct {
		in   string
		want ProfileName
		err  bool
	}{
		{"off", ProfileOff, false},
		{"ghost", ProfileGhost, false},
		{"PHANTOM", ProfilePhantom, false},
		{"  Ghost ", ProfileGhost, false},
		{"chameleon", ProfileOff, true},
		{"", ProfileOff, true},
		{"bogus", ProfileOff, true},
	}
	for _, c := range cases {
		got, err := ParseProfile(c.in)
		if (err != nil) != c.err || got != c.want {
			t.Fatalf("ParseProfile(%q) = %q, %v; want %q, err=%v", c.in, got, err, c.want, c.err)
		}
	}
}

// The removed consumer-identity-spoofing profile must never resolve to a runnable
// chain — the capability boundary is part of the type system, not a runtime check.
func TestChameleonRefused(t *testing.T) {
	if _, err := ParseProfile("chameleon"); err == nil {
		t.Fatal("chameleon must be refused by ParseProfile")
	}
	if _, err := BuiltinProfile(ProfileName("chameleon")); err == nil {
		t.Fatal("no built-in chain may exist for chameleon")
	}
}

func TestTorrc(t *testing.T) {
	rc := torrc("127.0.0.1:9050", "/data/tor", "", "", nil)
	if !strings.Contains(rc, "SocksPort 127.0.0.1:9050") || !strings.Contains(rc, "DataDirectory /data/tor") {
		t.Fatalf("torrc missing core directives:\n%s", rc)
	}
	if strings.Contains(rc, "ClientTransportPlugin") {
		t.Fatalf("plain Tor must configure no transport:\n%s", rc)
	}
	if strings.Contains(rc, "Socks5Proxy") {
		t.Fatalf("plain Tor must set no upstream proxy:\n%s", rc)
	}
	rc = torrc("127.0.0.1:9050", "/d", "/usr/bin/obfs4proxy", "", []string{"obfs4"})
	if !strings.Contains(rc, "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy") {
		t.Fatalf("obfs4 transport not configured:\n%s", rc)
	}
	// Phantom: Tor reaches the Tor network through the Nym hop's SOCKS5 listener.
	rc = torrc("127.0.0.1:9050", "/d", "", "127.0.0.1:1080", nil)
	if !strings.Contains(rc, "Socks5Proxy 127.0.0.1:1080") {
		t.Fatalf("upstream SOCKS proxy not configured:\n%s", rc)
	}
}

func TestNymReadyLine(t *testing.T) {
	for _, l := range []string{
		"2026-11-30 INFO  All systems go. Press CTRL-C to stop the client.",
		"Client startup finished!",
		"SOCKS5 listener listening on 127.0.0.1:1080",
	} {
		if !nymReadyLine(l) {
			t.Fatalf("should detect ready: %q", l)
		}
	}
	for _, l := range []string{"Connecting to gateway...", "Starting nym-socks5-client", ""} {
		if nymReadyLine(l) {
			t.Fatalf("false ready on %q", l)
		}
	}
}

func TestTorBootstrapLine(t *testing.T) {
	if !torBootstrapLine("Nov 30 01:00:00.000 [notice] Bootstrapped 100% (done): Done") {
		t.Fatal("should detect bootstrap complete")
	}
	for _, l := range []string{"Bootstrapped 45% (requesting_descriptors)", "[notice] Opening Socks listener", ""} {
		if torBootstrapLine(l) {
			t.Fatalf("false bootstrap on %q", l)
		}
	}
}

// fakeHop is a Hop with no external process, for chain/manager tests.
type fakeHop struct {
	kind    HopKind
	addr    string
	started bool
}

func (f *fakeHop) Kind() HopKind                { return f.kind }
func (f *fakeHop) Start(context.Context) error  { f.started = true; return nil }
func (f *fakeHop) SOCKSAddr() string            { return f.addr }
func (f *fakeHop) Healthy(context.Context) bool { return f.started }
func (f *fakeHop) Close() error                 { f.started = false; return nil }

func TestChainBuildStartEntry(t *testing.T) {
	p, _ := BuiltinProfile(ProfileGhost)
	c, err := Build(p, func(HopSpec) (Hop, error) { return &fakeHop{kind: HopTor, addr: "127.0.0.1:9050"}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.EntryAddr() != "127.0.0.1:9050" {
		t.Fatalf("entry addr %q", c.EntryAddr())
	}
	if !c.Healthy(context.Background()) {
		t.Fatal("chain should be healthy")
	}
	_ = c.Close()
	if c.Healthy(context.Background()) {
		t.Fatal("chain should be unhealthy after close")
	}
}

// fakeChainHop is a non-terminal hop that records the upstream it is wired to and the
// order in which it starts (implements upstreamSetter).
type fakeChainHop struct {
	kind     HopKind
	addr     string
	upstream string
	order    *[]HopKind
}

func (f *fakeChainHop) Kind() HopKind                { return f.kind }
func (f *fakeChainHop) Start(context.Context) error  { *f.order = append(*f.order, f.kind); return nil }
func (f *fakeChainHop) SOCKSAddr() string            { return f.addr }
func (f *fakeChainHop) Healthy(context.Context) bool { return true }
func (f *fakeChainHop) Close() error                 { return nil }
func (f *fakeChainHop) SetUpstreamSOCKS(a string)    { f.upstream = a }

// fakeTermHop is a terminal hop (reaches the internet): no upstreamSetter.
type fakeTermHop struct {
	kind  HopKind
	addr  string
	order *[]HopKind
}

func (f *fakeTermHop) Kind() HopKind                { return f.kind }
func (f *fakeTermHop) Start(context.Context) error  { *f.order = append(*f.order, f.kind); return nil }
func (f *fakeTermHop) SOCKSAddr() string            { return f.addr }
func (f *fakeTermHop) Healthy(context.Context) bool { return true }
func (f *fakeTermHop) Close() error                 { return nil }

// Phantom {Tor, Nym}: the agent connects to Tor (entry), Tor is wired to dial through
// Nym, and the terminal (Nym) hop must start first so its listener exists before Tor.
func TestChainPhantomWiringAndOrder(t *testing.T) {
	var order []HopKind
	entry := &fakeChainHop{kind: HopTor, addr: "127.0.0.1:9050", order: &order}
	term := &fakeTermHop{kind: HopNym, addr: "127.0.0.1:1080", order: &order}
	seq := []Hop{entry, term}
	p, _ := BuiltinProfile(ProfilePhantom)
	i := 0
	c, err := Build(p, func(HopSpec) (Hop, error) { h := seq[i]; i++; return h, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.EntryAddr() != "127.0.0.1:9050" {
		t.Fatalf("entry addr %q; want the Tor hop", c.EntryAddr())
	}
	if entry.upstream != "127.0.0.1:1080" {
		t.Fatalf("Tor hop not wired through Nym: upstream=%q", entry.upstream)
	}
	if len(order) != 2 || order[0] != HopNym || order[1] != HopTor {
		t.Fatalf("start order %v; want [nym tor] (terminal first)", order)
	}
}

// A multi-hop profile whose non-terminal hop cannot route through an upstream must be
// rejected at Build, never run as a shorter chain than the operator selected.
func TestChainRejectsNonChainableHop(t *testing.T) {
	p, _ := BuiltinProfile(ProfilePhantom)
	_, err := Build(p, func(HopSpec) (Hop, error) { return &fakeHop{kind: HopTor, addr: "x"}, nil })
	if !errors.Is(err, ErrHopNotImplemented) {
		t.Fatalf("non-chainable multi-hop should be ErrHopNotImplemented, got %v", err)
	}
}

func TestManagerOffAndMissingTor(t *testing.T) {
	m := &Manager{dataDir: t.TempDir(), torBin: "", socksPort: 9050, profile: ProfileOff}

	// off is always fine and applies no upstream.
	url, err := m.SetProfile(context.Background(), ProfileOff)
	if err != nil || url != "" {
		t.Fatalf("off: url=%q err=%v", url, err)
	}
	if st := m.Status(); st.Running || st.TorAvailable {
		t.Fatalf("off status: %+v", st)
	}

	// ghost without tor installed fails with a clear WITH_VEIL message.
	if _, err := m.SetProfile(context.Background(), ProfileGhost); err == nil || !strings.Contains(err.Error(), "WITH_VEIL") {
		t.Fatalf("ghost without tor should mention WITH_VEIL, got %v", err)
	}
}

// With Tor present but the Nym client absent, phantom must fail at build with a clear
// WITH_NYM message (wrapping ErrHopNotImplemented) and start no Tor process.
func TestManagerPhantomWithoutNym(t *testing.T) {
	m := &Manager{dataDir: t.TempDir(), torBin: "/bin/true", nymBin: "", socksPort: 9050, nymPort: 1080, profile: ProfileOff}
	_, err := m.SetProfile(context.Background(), ProfilePhantom)
	if err == nil || !strings.Contains(err.Error(), "WITH_NYM") {
		t.Fatalf("phantom without nym should mention WITH_NYM, got %v", err)
	}
	if !errors.Is(err, ErrHopNotImplemented) {
		t.Fatalf("phantom without nym should wrap ErrHopNotImplemented, got %v", err)
	}
}
