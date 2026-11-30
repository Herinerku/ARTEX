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
	rc := torrc("127.0.0.1:9050", "/data/tor", "", nil)
	if !strings.Contains(rc, "SocksPort 127.0.0.1:9050") || !strings.Contains(rc, "DataDirectory /data/tor") {
		t.Fatalf("torrc missing core directives:\n%s", rc)
	}
	if strings.Contains(rc, "ClientTransportPlugin") {
		t.Fatalf("plain Tor must configure no transport:\n%s", rc)
	}
	rc = torrc("127.0.0.1:9050", "/d", "/usr/bin/obfs4proxy", []string{"obfs4"})
	if !strings.Contains(rc, "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy") {
		t.Fatalf("obfs4 transport not configured:\n%s", rc)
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

func (f *fakeHop) Kind() HopKind                 { return f.kind }
func (f *fakeHop) Start(context.Context) error   { f.started = true; return nil }
func (f *fakeHop) SOCKSAddr() string             { return f.addr }
func (f *fakeHop) Healthy(context.Context) bool  { return f.started }
func (f *fakeHop) Close() error                  { f.started = false; return nil }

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

// Phantom (Tor->Nym) must not run with only some hops wired, or it would route
// through a shorter chain than the operator selected.
func TestChainRefusesMultiHop(t *testing.T) {
	p, _ := BuiltinProfile(ProfilePhantom)
	_, err := Build(p, func(HopSpec) (Hop, error) { return &fakeHop{kind: HopTor, addr: "x"}, nil })
	if !errors.Is(err, ErrHopNotImplemented) {
		t.Fatalf("multi-hop profile should be ErrHopNotImplemented, got %v", err)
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
