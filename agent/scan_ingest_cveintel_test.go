package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cveintel"
)

// stubIntel is an injectable cveIntel for ingest-prioritization tests, so they
// do not depend on the live embedded snapshot's daily values.
type stubIntel struct{ m map[string]cveintel.Intel }

func (s stubIntel) Lookup(cve string) (cveintel.Intel, bool) {
	it, ok := s.m[cveintel.Normalize(cve)]
	return it, ok
}

func newStubIngest() *scanIngest {
	s := newScanIngest()
	s.intel = stubIntel{m: map[string]cveintel.Intel{
		// known-exploited + high EPSS → prioritized
		"CVE-2021-44228": {InKEV: true, KEVDateAdded: "2021-12-10", KEVKnownRansomware: true, HasEPSS: true, EPSS: 0.97, EPSSPercentile: 0.99},
		// scored but low + not KEV → annotated, not prioritized
		"CVE-2015-0001": {HasEPSS: true, EPSS: 0.01, EPSSPercentile: 0.10},
	}}
	return s
}

func TestEnrichCVEPrioritizesKnownExploited(t *testing.T) {
	s := newStubIngest()
	line := []byte(`{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical"},"host":"https://app.example.com","matched-at":"https://app.example.com/x"}`)
	s.addNuclei(line)

	if len(s.Facts) != 1 {
		t.Fatalf("want 1 fact, got %d", len(s.Facts))
	}
	// Intel is folded into the fact detail (a Go-quoted JSON string).
	if !strings.Contains(s.Facts[0].Detail, "intel") || !strings.Contains(s.Facts[0].Detail, "in_kev") {
		t.Fatalf("fact detail missing intel annotation: %s", s.Facts[0].Detail)
	}
	// The known-exploited CVE is raised into the prioritized notable list.
	pri := s.Notable["prioritized"]
	if len(pri) != 1 {
		t.Fatalf("want 1 prioritized note, got %v", pri)
	}
	if !strings.Contains(pri[0], "CVE-2021-44228") || !strings.Contains(pri[0], "KEV") || !strings.Contains(pri[0], "EPSS") {
		t.Fatalf("prioritized note malformed: %q", pri[0])
	}
	if !strings.Contains(pri[0], "ransomware") {
		t.Fatalf("ransomware flag missing from note: %q", pri[0])
	}
}

func TestEnrichCVEAnnotatesButDoesNotPrioritizeLowSignal(t *testing.T) {
	s := newStubIngest()
	v := trivyResult{Target: "package-lock.json", Class: "lang-pkgs", Type: "npm",
		Vulnerabilities: []trivyVuln{{VulnerabilityID: "CVE-2015-0001", PkgName: "x", Severity: "HIGH"}}}
	s.addTrivyResult(v)

	if len(s.Facts) != 1 {
		t.Fatalf("want 1 fact, got %d", len(s.Facts))
	}
	if !strings.Contains(s.Facts[0].Detail, "intel") {
		t.Fatalf("low-signal CVE should still be annotated: %s", s.Facts[0].Detail)
	}
	if len(s.Notable["prioritized"]) != 0 {
		t.Fatalf("low EPSS + not KEV must not be prioritized, got %v", s.Notable["prioritized"])
	}
}

func TestEnrichCVEIgnoresNonCVEAndNilIntel(t *testing.T) {
	// Non-CVE scanner id (a nuclei tech-detect template): no intel, no prioritized.
	s := newStubIngest()
	s.addNuclei([]byte(`{"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"host":"https://app.example.com","matched-at":"https://app.example.com/"}`))
	if len(s.Facts) != 1 {
		t.Fatalf("want 1 fact, got %d", len(s.Facts))
	}
	if strings.Contains(s.Facts[0].Detail, `"intel"`) {
		t.Fatalf("non-CVE id must not be annotated: %s", s.Facts[0].Detail)
	}
	if len(s.Notable["prioritized"]) != 0 {
		t.Fatalf("non-CVE must not be prioritized")
	}

	// Nil intel (the default, e.g. in other tests) is a clean no-op.
	s2 := newScanIngest()
	s2.addNuclei([]byte(`{"template-id":"CVE-2021-44228","info":{"name":"x","severity":"critical"},"host":"https://app.example.com","matched-at":"https://app.example.com/x"}`))
	if strings.Contains(s2.Facts[0].Detail, `"intel"`) {
		t.Fatalf("nil intel must not annotate: %s", s2.Facts[0].Detail)
	}
}
