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

// torBootstrapLine reports whether a Tor log line signals a fully bootstrapped
// client ("Bootstrapped 100%"). Pure so it is unit-testable without Tor.
func torBootstrapLine(line string) bool {
	return strings.Contains(line, "Bootstrapped 100%")
}

// torrc builds a minimal tor configuration. A transport (e.g. "obfs4") needs
// operator-supplied bridge lines to be useful; plain Tor (no transports) is the
// Ghost default. A non-empty upstreamSocks makes Tor reach the Tor network THROUGH
// that SOCKS5 proxy (the Phantom chain: Tor dials its guards through the Nym hop).
// Pure so it is unit-testable.
func torrc(socksAddr, dataDir, obfs4Path, upstreamSocks string, transports []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SocksPort %s\n", socksAddr)
	fmt.Fprintf(&b, "DataDirectory %s\n", dataDir)
	b.WriteString("AvoidDiskWrites 1\n")
	if upstreamSocks != "" {
		fmt.Fprintf(&b, "Socks5Proxy %s\n", upstreamSocks)
	}
	for _, t := range transports {
		if t == "obfs4" && obfs4Path != "" {
			fmt.Fprintf(&b, "ClientTransportPlugin obfs4 exec %s\n", obfs4Path)
		}
	}
	return b.String()
}

// TorHop manages a tor subprocess exposing a local SOCKS5 proxy. It is a
// server-managed daemon, not an agent-sandbox process.
type TorHop struct {
	binPath    string
	obfs4Path  string
	dataDir    string
	socksAddr  string
	upstream   string // non-empty: reach the Tor network through this SOCKS5 proxy (Phantom)
	transports []string
	bootstrap  time.Duration

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

// NewTorHop prepares (does not start) a Tor hop. dataDir must be writable; socksAddr
// is the local listen address (e.g. "127.0.0.1:9050").
func NewTorHop(binPath, dataDir, socksAddr string, transports []string) *TorHop {
	return &TorHop{
		binPath: binPath, dataDir: dataDir, socksAddr: socksAddr,
		transports: transports, bootstrap: 90 * time.Second,
	}
}

// SetObfs4Path points obfs4 transports at an obfs4proxy binary (empty = disabled).
func (h *TorHop) SetObfs4Path(p string) { h.obfs4Path = p }

// SetUpstreamSOCKS makes Tor reach the Tor network through an upstream SOCKS5 proxy
// (the Nym hop, for Phantom). Bootstrapping through a mixnet is slow, so the deadline
// is widened. Called by the chain before Start, never concurrently with it.
func (h *TorHop) SetUpstreamSOCKS(addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.upstream = addr
	if addr != "" && h.bootstrap < 180*time.Second {
		h.bootstrap = 180 * time.Second
	}
}

func (h *TorHop) Kind() HopKind     { return HopTor }
func (h *TorHop) SOCKSAddr() string { return h.socksAddr }

// Start launches tor and blocks until it reports "Bootstrapped 100%", or until the
// bootstrap deadline / ctx. tor's stdout is drained for the hop's lifetime so a full
// pipe never blocks the process.
func (h *TorHop) Start(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cmd != nil {
		return fmt.Errorf("tor hop already started")
	}
	if h.binPath == "" {
		return fmt.Errorf("tor binary not found: build the image with --build-arg WITH_VEIL=1")
	}
	if err := os.MkdirAll(h.dataDir, 0o700); err != nil {
		return fmt.Errorf("tor data dir: %w", err)
	}
	rcPath := filepath.Join(h.dataDir, "torrc")
	if err := os.WriteFile(rcPath, []byte(torrc(h.socksAddr, h.dataDir, h.obfs4Path, h.upstream, h.transports)), 0o600); err != nil {
		return fmt.Errorf("write torrc: %w", err)
	}
	cmd := exec.Command(h.binPath, "-f", rcPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tor: %w", err)
	}
	h.cmd = cmd
	h.done = make(chan struct{})
	booted := make(chan struct{})
	var once sync.Once
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for sc.Scan() {
			if torBootstrapLine(sc.Text()) {
				once.Do(func() { close(booted) })
			}
			// keep draining after bootstrap so tor never blocks on a full pipe
		}
	}()
	go func() { _ = cmd.Wait(); close(h.done) }()

	select {
	case <-booted:
		return nil
	case <-h.done:
		h.closeLocked()
		return fmt.Errorf("tor exited before bootstrapping")
	case <-time.After(h.bootstrap):
		h.closeLocked()
		return fmt.Errorf("tor bootstrap timed out after %s", h.bootstrap)
	case <-ctx.Done():
		h.closeLocked()
		return ctx.Err()
	}
}

// Healthy reports whether tor is still running and its SOCKS port accepts a connection.
func (h *TorHop) Healthy(ctx context.Context) bool {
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

// Close stops tor.
func (h *TorHop) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeLocked()
	return nil
}

func (h *TorHop) closeLocked() {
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
