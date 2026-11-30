package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCveIntelLookupRun(t *testing.T) {
	// Log4Shell is a permanent KEV fixture with an EPSS score.
	r, err := cveIntelLookupRun(context.Background(), json.RawMessage(`{"cve":"CVE-2021-44228"}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.IsError {
		t.Fatalf("unexpected error result: %s", r.Flatten())
	}
	var out struct {
		CVE     string `json:"cve"`
		Found   bool   `json:"found"`
		InKEV   bool   `json:"in_kev"`
		HasEPSS bool   `json:"has_epss"`
	}
	if err := json.Unmarshal([]byte(r.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.CVE != "CVE-2021-44228" || !out.Found || !out.InKEV || !out.HasEPSS {
		t.Fatalf("unexpected: %+v", out)
	}
}

func TestCveIntelLookupRunRejectsNonCVE(t *testing.T) {
	r, err := cveIntelLookupRun(context.Background(), json.RawMessage(`{"cve":"GHSA-xxxx-yyyy-zzzz"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsError {
		t.Fatal("a non-CVE id should return an error result")
	}
}

func TestCveIntelLookupRunAbsentCVE(t *testing.T) {
	r, err := cveIntelLookupRun(context.Background(), json.RawMessage(`{"cve":"CVE-1800-0001"}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.IsError {
		t.Fatalf("absent CVE should not error: %s", r.Flatten())
	}
	if !strings.Contains(r.Flatten(), `"found":false`) {
		t.Fatalf("absent CVE should be found=false: %s", r.Flatten())
	}
}

func TestCveIntelToolIsReadOnly(t *testing.T) {
	tool := (&ToolSet{}).cveIntelLookup()
	if tool.Name() != "cve_intel" {
		t.Fatalf("name = %q", tool.Name())
	}
	if !tool.IsReadOnly(nil) {
		t.Fatal("tool is not read-only")
	}
}
