package server

import "testing"

// TestEffectiveUpstream pins the egress-selection guardrail: Veil is the egress
// upstream only, and when it is on the upstream is ALWAYS the Veil SOCKS entry —
// never "" (direct) and never a manual proxy — so a target request cannot bypass the
// anonymity chain and leak the operator's origin. When Veil is off, the manual global
// proxy (or direct) is used. This is the only egress change Veil makes; it never
// alters the scope gate or the recording path (applyEgressUpstream only calls
// traffic.SetUpstreamProxy), so a target request is still scope-checked and recorded
// before it reaches Veil.
func TestEffectiveUpstream(t *testing.T) {
	const veilURL = "socks5://127.0.0.1:9050"
	cases := []struct {
		name    string
		veilOn  bool
		global  string
		want    string
	}{
		{"veil on, no manual proxy -> veil entry (fail closed, never direct)", true, "", veilURL},
		{"veil on ignores a manual proxy -> veil entry", true, "http://manual:8080", veilURL},
		{"veil off with a manual proxy -> manual proxy", false, "http://manual:8080", "http://manual:8080"},
		{"veil off, no proxy -> direct", false, "", ""},
	}
	for _, c := range cases {
		if got := effectiveUpstream(c.veilOn, veilURL, c.global); got != c.want {
			t.Fatalf("%s: effectiveUpstream(%v, %q, %q) = %q, want %q", c.name, c.veilOn, veilURL, c.global, got, c.want)
		}
	}
}

// TestVeilOnNeverDirect is the sharp form of the no-leak guarantee: for any manual
// proxy value, Veil being on never selects a direct (empty) upstream.
func TestVeilOnNeverDirect(t *testing.T) {
	const veilURL = "socks5://127.0.0.1:9050"
	for _, global := range []string{"", "http://x:1", "socks5://y:2"} {
		if got := effectiveUpstream(true, veilURL, global); got == "" {
			t.Fatalf("veil on must never egress direct (global=%q)", global)
		}
	}
}
