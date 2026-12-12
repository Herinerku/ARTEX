package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The dispatched toolsmith's toolset is the containment-relevant surface: it must
// carry the evidence-write + read-only-intel tools and must NOT carry any tool that
// could widen the spine (planning/fan-out, scope or goal mutation, orchestration,
// the coverage ledger). Membership IS the allow-list, so this pins it.
func TestToolsmithToolsNarrow(t *testing.T) {
	ts := NewToolSet(nil, "")
	got := map[string]bool{}
	for _, tl := range ts.ToolsmithTools() {
		got[tl.Name()] = true
	}

	mustHave := []actool.CoreTool{
		ts.recordFact(), ts.addFinding(), ts.listFindings(),
		ts.insertAssets(), ts.listAssets(),
		ts.ingestScanOutput(), ts.nodeDetail(),
		ts.knowledgeLookup(), ts.cveIntelLookup(),
	}
	for _, tl := range mustHave {
		if !got[tl.Name()] {
			t.Errorf("toolsmith toolset missing expected tool %q", tl.Name())
		}
	}

	// Gate-bypass / planning / scope-mutation / orchestration tools must be absent.
	mustNotHave := []actool.CoreTool{
		ts.addIntent(),       // no planning/fan-out
		ts.addCompanyScope(), // no scope mutation
		ts.addTaskScope(),
		ts.setGoals(),       // no goal mutation
		ts.setConstraints(), // no constraint mutation
		ts.steerWorkTool(),  // no orchestration/steering
		ts.recordCoverage(), // coverage ledger withheld
		ts.listUntestedAssets(),
	}
	for _, tl := range mustNotHave {
		if got[tl.Name()] {
			t.Errorf("toolsmith toolset must NOT contain gate-/spine-widening tool %q", tl.Name())
		}
	}
}

// The gated executor path (Bash) and the workroot-confined file tools must be
// present in the role's assembled defaults, exactly as the worker composes them;
// the searching tools (Glob/Grep/MultiEdit) are dropped in favor of Bash(grep/find).
func TestToolsmithDefaultToolsHaveGatedBash(t *testing.T) {
	got := map[string]bool{}
	for _, tl := range defaultToolsExcept(".", "MultiEdit", "Glob", "Grep") {
		got[tl.Name()] = true
	}
	for _, want := range []string{"Bash", "Write", "Read", "Edit", "LS"} {
		if !got[want] {
			t.Errorf("toolsmith default tools missing %q (gated executor / confined file tools)", want)
		}
	}
	for _, bad := range []string{"MultiEdit", "Glob", "Grep"} {
		if got[bad] {
			t.Errorf("toolsmith default tools should drop %q", bad)
		}
	}
}

// IntentLane reads the dispatch lane from an intent node's payload. Absent or
// malformed → "" (the ordinary worker lane), so every pre-existing intent routes to
// the worker and only an explicit lane="toolsmith" dispatches to the toolsmith.
func TestIntentLane(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{"toolsmith lane", `{"summary":"x","lane":"toolsmith"}`, LaneToolsmith},
		{"no lane field", `{"summary":"x"}`, ""},
		{"empty lane", `{"summary":"x","lane":""}`, ""},
		{"whitespace trimmed", `{"lane":"  toolsmith  "}`, LaneToolsmith},
		{"empty payload", ``, ""},
		{"malformed", `{not json`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := &db.Node{Payload: json.RawMessage(c.payload)}
			if got := IntentLane(n); got != c.want {
				t.Errorf("IntentLane(%q) = %q, want %q", c.payload, got, c.want)
			}
		})
	}
	if got := IntentLane(nil); got != "" {
		t.Errorf("IntentLane(nil) = %q, want empty", got)
	}
}

// The toolsmith prompt is seeded, promotes the toolforge workflow, and carries the
// finding-dedup discipline (it reports findings). It deliberately does NOT carry the
// operator-handoff block (it builds tools in its work root and has no ask_operator
// tool) — this pins that decision so a future edit doesn't quietly add a dependency.
func TestToolsmithPromptSeed(t *testing.T) {
	seeds := BuiltinPromptSeeds()
	tmpl, ok := seeds["toolsmith"]
	if !ok || strings.TrimSpace(tmpl) == "" {
		t.Fatalf("toolsmith prompt not seeded")
	}
	for _, marker := range []string{
		"toolforge",                    // the mandatory gate
		"mints no new privileged path", // the governing rule
		"not registering a duplicate",  // dedup discipline (reports findings)
		"backstop, not the whole",      // honest limit on the static gate (stage 3: + sandbox)
		"bubblewrap sandbox",           // stage 3 containment layer is surfaced to the role
	} {
		if !strings.Contains(tmpl, marker) {
			t.Errorf("toolsmith seed missing marker %q", marker)
		}
	}
	if strings.Contains(tmpl, "Operator handoff on environmental blocks") {
		t.Errorf("toolsmith seed unexpectedly carries the operator-handoff block (it has no ask_operator tool)")
	}
}

// The toolsmith agent key must be bound in the builtin tool seeds, or ToolResolve
// would drop every tool for the new key at runtime.
func TestToolsmithToolSeedsBound(t *testing.T) {
	bound := false
	for _, seed := range BuiltinToolSeeds() {
		for _, a := range seed.Agents {
			if a == "toolsmith" {
				bound = true
				break
			}
		}
	}
	if !bound {
		t.Errorf("no builtin tool seed binds the \"toolsmith\" agent key")
	}
}
