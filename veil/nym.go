package veil

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// nymReadyLine reports whether a nym-socks5-client log line signals that its local
// SOCKS5 listener is serving (the mixnet client has connected to a gateway and the
// proxy is up). Pure so it is unit-testable without a live Nym client. Readiness is
// the SIGNAL we gate on precisely so the chain never reports "up" before Nym can
// actually carry traffic — a miss fails visibly (timeout), it never leaks around Nym.
func nymReadyLine(line string) bool {
	l := strings.ToLower(line)
	switch {
	case strings.Contains(l, "all systems go"):
		return true
	case strings.Contains(l, "client startup finished"):
		return true
	case strings.Contains(l, "socks5") && strings.Contains(l, "listening"):
		return true
	default:
		return false
	}
}

// NymHop manages a nym-socks5-client subprocess exposing a local SOCKS5 proxy that
// packetizes TCP into Sphinx packets and sends them through the Nym mixnet to an Exit
// Gateway. In the Phantom chain it is the hop the Tor hop dials THROUGH
// (operator -> Nym mixnet -> Tor guard -> Tor exit -> target), so the target still
// sees a Tor exit while the operator->guard leg gets mixnet traffic-analysis
// resistance. It is a terminal hop: it has no SOCKS upstream (it egresses to the
// mixnet), so it intentionally does not implement upstreamSetter.
type NymHop struct {
	binPath   string
	dataDir   string // becomes the client's HOME; config lands under <dataDir>/.nym
	socksAddr string
	provider  string // optional Exit-Gateway / network-requester nym address; "" = auto-select
	id        string
	bootstrap time.Duration

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

// NewNymHop prepares (does not start) a Nym hop. dataDir must be writable and is used
// as the client's HOME so its config/keys stay inside the Veil data root. provider is
// an optional operator-supplied exit address; empty lets the client auto-select.
func NewNymHop(binPath, dataDir, socksAddr, provider string) *NymHop {
	return &NymHop{
		binPath: binPath, dataDir: dataDir, socksAddr: socksAddr,
		provider: provider, id: "veil", bootstrap: 120 * time.Second,
	}
}

func (h *NymHop) Kind() HopKind     { return HopNym }
func (h *NymHop) SOCKSAddr() string { return h.socksAddr }

// initIfNeeded runs `nym-socks5-client init` once (keys + config under HOME), skipping
// it when the client's config directory already exists.
func (h *NymHop) initIfNeeded(ctx context.Context) error {
	cfg := filepath.Join(h.dataDir, ".nym", "socks5-clients", h.id)
	if _, err := os.Stat(cfg); err == nil {
		return nil // already initialised
	}
	args := []string{"init", "--id", h.id}
	if h.provider != "" {
		args = append(args, "--provider", h.provider)
	}
	cmd := exec.CommandContext(ctx, h.binPath, args...)
	cmd.Env = append(os.Environ(), "HOME="+h.dataDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nym-socks5-client init: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Start initialises (once) and launches nym-socks5-client, blocking until its SOCKS5
// listener reports ready, or until the bootstrap deadline / ctx. Its stdout is drained
// for the hop's lifetime so a full pipe never blocks the process.
func (h *NymHop) Start(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cmd != nil {
		return fmt.Errorf("nym hop already started")
	}
	if h.binPath == "" {
		return fmt.Errorf("nym-socks5-client binary not found: build the image with --build-arg WITH_NYM=1")
	}
	if err := os.MkdirAll(h.dataDir, 0o700); err != nil {
		return fmt.Errorf("nym data dir: %w", err)
	}
	if err := h.initIfNeeded(ctx); err != nil {
		return err
	}
	cmd := exec.Command(h.binPath, "run", "--id", h.id)
	cmd.Env = append(os.Environ(), "HOME="+h.dataDir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start nym-socks5-client: %w", err)
	}
	h.cmd = cmd
	h.done = make(chan struct{})
	booted := make(chan struct{})
	var once sync.Once
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for sc.Scan() {
			if nymReadyLine(sc.Text()) {
				once.Do(func() { close(booted) })
			}
			// keep draining after readiness so the client never blocks on a full pipe
		}
	}()
	go func() { _ = cmd.Wait(); close(h.done) }()

	select {
	case <-booted:
		return nil
	case <-h.done:
		h.closeLocked()
		return fmt.Errorf("nym-socks5-client exited before its SOCKS5 listener was ready")
	case <-time.After(h.bootstrap):
		h.closeLocked()
		return fmt.Errorf("nym-socks5-client readiness timed out after %s", h.bootstrap)
	case <-ctx.Done():
		h.closeLocked()
		return ctx.Err()
	}
}

// Healthy reports whether the client is still running and its SOCKS port accepts a
// connection.
func (h *NymHop) Healthy(ctx context.Context) bool {
	h.mu.Lock()
	done, addr := h.done, h.socksAddr
	h.mu.Unlock()
	if done == nil {
		return false
	}
	select {
	case <-done: // process exited
		return false
	default:
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// Close stops the nym client.
func (h *NymHop) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeLocked()
	return nil
}

func (h *NymHop) closeLocked() {
	if h.cmd == nil || h.cmd.Process == nil {
		return
	}
	_ = h.cmd.Process.Signal(os.Interrupt)
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		_ = h.cmd.Process.Kill()
	}
	h.cmd = nil
}
