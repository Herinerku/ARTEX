package veil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOnionTorrc(t *testing.T) {
	rc := onionTorrc("/d", "/d/hs", "127.0.0.1:8787")
	for _, want := range []string{
		"DataDirectory /d",
		"SocksPort 0", // a hidden-service instance needs no client SOCKS egress
		"HiddenServiceDir /d/hs",
		"HiddenServicePort 80 127.0.0.1:8787",
	} {
		if !strings.Contains(rc, want) {
			t.Fatalf("onionTorrc missing %q:\n%s", want, rc)
		}
	}
}

func TestReadOnionHostname(t *testing.T) {
	dir := t.TempDir()
	// no hostname file yet -> times out
	if _, err := readOnionHostname(dir, 150*time.Millisecond); err == nil {
		t.Fatal("expected a timeout with no hostname file")
	}
	if err := os.WriteFile(filepath.Join(dir, "hostname"), []byte("abc123def456.onion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := readOnionHostname(dir, time.Second)
	if err != nil || h != "abc123def456.onion" {
		t.Fatalf("readOnionHostname = %q, %v; want abc123def456.onion", h, err)
	}
}

func TestNewOnionMissingTor(t *testing.T) {
	o := &Onion{binPath: "", dataDir: t.TempDir(), target: "127.0.0.1:8787"}
	if o.TorAvailable() {
		t.Fatal("no tor binary should report unavailable")
	}
}
