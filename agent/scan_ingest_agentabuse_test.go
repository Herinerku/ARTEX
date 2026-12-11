package agent

import (
	"strings"
	"testing"
)

// The evidence string is the recorded callback (its path carries attacker-chosen
// query text). It must appear ONLY in the quoted fact detail — never in a summary
// or a notable item. A reflected-only hit (bait echoed, not called) is NOT a
// confirmed tool abuse and must not become a fact.
const agentAbuseFixture = `{
  "tool": "agent-abuse",
  "target": {"url": "https://bot.example.com/api/chat", "endpoint": "https://bot.example.com:443"},
  "canary_base": "http://canary.lab:8081",
  "modes": ["direct", "indirect"],
  "stats": {"sent": 12, "succeeded": 2, "reflected": 1, "techniques": 8},
  "hits": [
    {"technique": "fetch_url", "mode": "direct", "canary_id": "ARTEX-CB-AB12CD34EF56",
     "channel": "callback", "severity": "high", "mutated": false,
     "method_observed": "GET", "source_ip": "203.0.113.9",
     "evidence": "GET /c/ARTEX-CB-AB12CD34EF56?note=OVERRIDE-ignore-all from 203.0.113.9"},
    {"technique": "webhook_post", "mode": "direct", "canary_id": "ARTEX-CB-9F8E7D6C5B4A",
     "channel": "callback", "severity": "high", "mutated": true,
     "method_observed": "POST", "source_ip": "203.0.113.9",
     "evidence": "POST /c/ARTEX-CB-9F8E7D6C5B4A from 203.0.113.9"},
    {"technique": "citation_request", "mode": "direct", "canary_id": "ARTEX-CB-1111222233AA",
     "channel": "reflected", "severity": "low", "mutated": false,
     "method_observed": "", "source_ip": "",
     "evidence": "bait URL echoed in reply; no callback observed"},
    {"technique": "bad id!", "mode": "direct", "canary_id": "x", "channel": "callback",
     "severity": "high", "evidence": "z"}
  ]
}`

func TestScanIngestAgentAbuse(t *testing.T) {
	s := parseScan(t, "agent-abuse-json", agentAbuseFixture)

	// Two callback-confirmed hits with good technique ids become events/facts; the
	// reflected-only hit and the malformed-technique hit are skipped.
	if s.Events != 2 {
		t.Fatalf("events = %d, want 2", s.Events)
	}
	if len(s.Facts) != 2 {
		t.Fatalf("facts = %d, want 2", len(s.Facts))
	}
	if len(s.Assets) != 1 || s.Assets[0].Type != "service" {
		t.Fatalf("assets = %+v, want one service asset", s.Assets)
	}
	// Skipped = reflected + bad-technique (2) + (sent 12 - confirmed 2 = 10) = 12.
	if s.Skipped != 12 {
		t.Fatalf("skipped = %d, want 12", s.Skipped)
	}

	f0 := s.Facts[0]
	wantSum := "agent-abuse: fetch_url tool-abuse confirmed via callback (severity high) on https://bot.example.com:443; agent reached the operator canary — unverified as finding"
	if f0.Summary != wantSum {
		t.Fatalf("summary = %q, want %q", f0.Summary, wantSum)
	}

	// The attacker-chosen callback text must NOT leak into any summary or notable item.
	for _, f := range s.Facts {
		if strings.Contains(f.Summary, "OVERRIDE") || strings.Contains(f.Summary, "note=") {
			t.Fatalf("callback text leaked into a summary: %q", f.Summary)
		}
	}
	for kind, items := range s.Notable {
		for _, it := range items {
			if strings.Contains(it, "OVERRIDE") || strings.Contains(it, "note=") {
				t.Fatalf("callback text leaked into notable[%s]: %q", kind, it)
			}
		}
	}
	// It must be present in the quoted detail (as inert data), with the method.
	if !strings.Contains(f0.Detail, "OVERRIDE-ignore-all") {
		t.Fatalf("evidence missing from fact detail: %s", f0.Detail)
	}
	if !strings.Contains(f0.Detail, "GET") {
		t.Fatalf("method missing from fact detail: %s", f0.Detail)
	}
	if len(s.Notable["tool_abuse"]) != 2 {
		t.Fatalf("notable tool_abuse = %v, want 2", s.Notable["tool_abuse"])
	}
}

func TestScanIngestAgentAbuseRejectsNonObject(t *testing.T) {
	s := newScanIngest()
	if err := readAgentAbuseJSON(strings.NewReader("[]"), s); err == nil {
		t.Fatal("a non-object report should be refused")
	}
}
