package veil

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Anchor — control-plane access hardening.
//
// Onion runs a Tor hidden service that exposes the ARTEX control-plane UI (a local
// HTTP address) at a .onion, so the OPERATOR reaches their OWN instance privately and
// resiliently without publishing the host's origin IP. This is management-plane
// hygiene, the same category as fronting any admin UI behind Tor — it conceals the
// operator's own server from the internet, NOT attack traffic from a target and NOT
// the operator from attribution. There is deliberately no dead-drop command channel
// and no untraceability goal (see CAPABILITIES-BOUNDARY.md and PHASE3_VEIL.md).

// OnionStatus is a read-only snapshot of the hidden service.
type OnionStatus struct {
	Running  bool   `json:"running"`
	Hostname string `json:"hostname,omitempty"` // the .onion address
	Healthy  bool   `json:"healthy"`
}

// onionTorrc builds the torrc for a pure hidden service (no client SOCKS egress): it
// publishes a v3 onion that forwards virtual port 80 to target (the local ARTEX HTTP
// address). Pure, so it is unit-testable.
func onionTorrc(dataDir, hsDir, target string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "DataDirectory %s\n", dataDir)
	b.WriteString("SocksPort 0\n") // this instance only serves the hidden service
	b.WriteString("AvoidDiskWrites 1\n")
	fmt.Fprintf(&b, "HiddenServiceDir %s\n", hsDir)
	fmt.Fprintf(&b, "HiddenServicePort 80 %s\n", target)
	return b.String()
}

// readOnionHostname polls hsDir/hostname (written by tor shortly after startup) until
// it holds a .onion address or wait elapses. Pure enough to unit-test with a file.
func readOnionHostname(hsDir string, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	p := filepath.Join(hsDir, "hostname")
	for {
		if b, err := os.ReadFile(p); err == nil {
			if h := strings.TrimSpace(string(b)); strings.HasSuffix(h, ".onion") {
				return h, nil
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("hidden service hostname not published within %s", wait)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Onion manages a tor subprocess that serves one hidden service.
type Onion struct {
	binPath   string
	dataDir   string
	hsDir     string
	target    string
	bootstrap time.Duration

	mu       sync.Mutex
	cmd      *exec.Cmd
	done     chan struct{}
	hostname string
}

// NewOnion prepares (does not start) a hidden service forwarding to target
// (host:port of the local ARTEX HTTP server). binPath "" resolves tor from PATH.
func NewOnion(binPath, dataDir, target string) *Onion {
	if binPath == "" {
		if p, err := exec.LookPath("tor"); err == nil {
			binPath = p
		}
	}
	return &Onion{
		binPath: binPath, dataDir: dataDir, hsDir: filepath.Join(dataDir, "hs"),
		target: target, bootstrap: 90 * time.Second,
	}
}

// TorAvailable reports whether the tor binary was resolved (WITH_VEIL build).
func (o *Onion) TorAvailable() bool { return o.binPath != "" }

// Start launches tor, waits for bootstrap, and reads the published .onion hostname.
func (o *Onion) Start(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cmd != nil {
		return fmt.Errorf("onion already started")
	}
	if o.binPath == "" {
		return fmt.Errorf("tor binary not found: build the image with --build-arg WITH_VEIL=1")
	}
	if o.target == "" {
		return fmt.Errorf("onion target address is empty")
	}
	if err := os.MkdirAll(o.dataDir, 0o700); err != nil {
		return fmt.Errorf("onion data dir: %w", err)
	}
	if err := os.MkdirAll(o.hsDir, 0o700); err != nil {
		return fmt.Errorf("hidden service dir: %w", err)
	}
	rcPath := filepath.Join(o.dataDir, "torrc")
	if err := os.WriteFile(rcPath, []byte(onionTorrc(o.dataDir, o.hsDir, o.target)), 0o600); err != nil {
		return fmt.Errorf("write torrc: %w", err)
	}
	cmd := exec.Command(o.binPath, "-f", rcPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tor: %w", err)
	}
	o.cmd = cmd
	o.done = make(chan struct{})
	booted := make(chan struct{})
	var once sync.Once
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for sc.Scan() {
			if torBootstrapLine(sc.Text()) {
				once.Do(func() { close(booted) })
			}
		}
	}()
	go func() { _ = cmd.Wait(); close(o.done) }()

	select {
	case <-booted:
	case <-o.done:
		o.closeLocked()
		return fmt.Errorf("tor exited before bootstrapping")
	case <-time.After(o.bootstrap):
		o.closeLocked()
		return fmt.Errorf("tor bootstrap timed out after %s", o.bootstrap)
	case <-ctx.Done():
		o.closeLocked()
		return ctx.Err()
	}
	host, err := readOnionHostname(o.hsDir, 15*time.Second)
	if err != nil {
		o.closeLocked()
		return err
	}
	o.hostname = host
	return nil
}

// Hostname returns the published .onion address (empty until Start succeeds).
func (o *Onion) Hostname() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hostname
}

// Status returns a snapshot of the hidden service.
func (o *Onion) Status() OnionStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := OnionStatus{Hostname: o.hostname}
	if o.done != nil {
		select {
		case <-o.done:
		default:
			st.Running = true
			st.Healthy = o.hostname != ""
		}
	}
	return st
}

// Close stops tor.
func (o *Onion) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closeLocked()
	return nil
}

func (o *Onion) closeLocked() {
	if o.cmd == nil || o.cmd.Process == nil {
		return
	}
	_ = o.cmd.Process.Signal(os.Interrupt)
	select {
	case <-o.done:
	case <-time.After(5 * time.Second):
		_ = o.cmd.Process.Kill()
	}
	o.cmd = nil
}
