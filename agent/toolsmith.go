package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// LaneToolsmith is the intent-lane discriminator (see add_intent's "lane" field)
// that routes a claimed intent to the dispatched Toolsmith agent instead of the
// generic Worker. An empty lane (the default and the only other accepted value)
// is the ordinary worker lane, so every pre-existing intent is unaffected.
const LaneToolsmith = "toolsmith"

// Toolsmith is the dispatched tool-synthesis role (Phase 5 stage 2). When the
// planner emits an intent on the toolsmith lane, the engine routes it here instead
// of to the generic Worker. The toolsmith writes a bespoke tool into its work root,
// runs it ONLY through the toolforge safety gate (Bash, under the privilege-dropped
// executor and the recording proxy), reads the output, iterates, and writes results
// back as facts/findings.
//
// Containment is NOT the narrow toolset — it is the shared spine. The run wires the
// SAME per-task Guard hooks and the SAME recording-proxy BashEnv the Worker uses, so
// the toolsmith mints no new privileged path: it is strictly downstream of the scope
// gate, recording, and audit. The toolset (ToolsmithTools + confined file tools +
// Bash) only decides which capabilities exist, not whether the gate runs.
//
// Deliberately simpler than Worker: no web search, no RSI lessons, no noa, no
// human-chat continuation. It reuses the worker's package-level helpers (proxyEnv,
// renderIntentTask, the untrusted/traffic tails, settlement, capture) so the
// safety-critical wiring is literally the same code, never a divergent copy.
type Toolsmith struct {
	findingRecorder   FindingRecorder
	triage            TriageClient
	prov              llm.Provider
	model             string
	workDir           string
	proxyAddr         string
	proxyCACert       string
	factTraffic       FactTrafficLookup
	tx                *transcript.Store
	window            int
	windowFn          func() int
	maxTurns          int
	runTimeout        time.Duration
	injectConstraints func() bool
	nonStreamingFn    func() bool
	maxTokensFn       func() int
}

// NewToolsmith mirrors NewWorker's constructor shape.
func NewToolsmith(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Toolsmith {
	return &Toolsmith{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (w *Toolsmith) SetFindingRecorder(r FindingRecorder)      { w.findingRecorder = r }
func (w *Toolsmith) SetTriageClient(c TriageClient)            { w.triage = c }
func (w *Toolsmith) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }
func (w *Toolsmith) SetProxy(addr, caCert string)              { w.proxyAddr, w.proxyCACert = addr, caCert }
func (w *Toolsmith) SetFactTraffic(l FactTrafficLookup)        { w.factTraffic = l }
func (w *Toolsmith) SetRunTimeout(run time.Duration)           { w.runTimeout = run }
func (w *Toolsmith) SetConstraintInject(fn func() bool)        { w.injectConstraints = fn }
func (w *Toolsmith) SetNonStreaming(fn func() bool)            { w.nonStreamingFn = fn }
func (w *Toolsmith) SetMaxTokens(fn func() int)                { w.maxTokensFn = fn }

func (w *Toolsmith) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }
func (w *Toolsmith) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}
func (w *Toolsmith) wantConstraints() bool {
	return w.injectConstraints == nil || w.injectConstraints()
}
func (w *Toolsmith) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// turnCap mirrors Worker.turnCap: the per-intent meter clamps the configured cap.
func (w *Toolsmith) turnCap(ctx context.Context) int {
	m, _ := ctx.Value(intentMeterKey{}).(*IntentMeter)
	if m == nil {
		return w.maxTurns
	}
	rem := m.Remaining().Turns
	if rem == Unlimited {
		return w.maxTurns
	}
	if c := int(max(rem, 1)); w.maxTurns <= 0 || c < w.maxTurns {
		return c
	}
	return w.maxTurns
}

// toolsmithSessionID is the stable transcript key for a toolsmith-run intent,
// distinct from WorkerSessionID so a lane change never collides a conversation.
func toolsmithSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-toolsmith-i%d", explorationID, intentID)
}

// Execute runs one toolsmith-lane intent. Its signature matches Worker.Execute so
// the engine's dispatch branch is a drop-in. hooks (the per-task Guard) gates every
// tool call and MUST be set here exactly as the worker sets it, or the run would
// bypass the spine.
func (w *Toolsmith) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTriageClient(w.triage)
	tsx.SetFactTraffic(w.factTraffic)
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(coverageOn(as, taskID))
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetWorkBase(w.workDir)
	tsx.SetOwnerNode(intent.ID)         // assets this run discovers anchor to its intent
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for written assets
	tsx.SetNotifyFinding(notifyFinding) // wake the planner the moment report_finding lands

	// base = the narrow toolsmith domain tools ∪ the SDK default tools (Bash + the
	// workroot-confined file tools; MultiEdit/Glob/Grep dropped as for the worker,
	// grep/find go through Bash). DropCoverageTools is a no-op here (the set has no
	// coverage tool) but is kept for parity.
	base := tsx.DropCoverageTools(tsx.ToolsmithTools())
	base = append(base, defaultToolsExcept(w.workDir, "MultiEdit", "Glob", "Grep")...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	tools, def, cleanup := AugmentTools(WithToolQuery(ctx, nodeSummary(intent)), "toolsmith", base)
	defer cleanup()

	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})

	// System prompt: editable body + the code-owned tails the worker also appends
	// (untrusted-content frame, traffic-tool note when recording is on, artifact
	// rules, noise profile), then the operation constraints and the claimed intent.
	body := renderSystem("toolsmith", toolsmithDefaultTmpl, ToolsmithVars{ProxyAddr: w.proxyAddr, DataDir: w.workDir, Now: nowStr()})
	sysText := body + untrustedContentTail(body) + workerTrafficBlock(w.proxyCACert != "")
	sysText += workerArtifactSpec(runDir) + noiseProfileBlock()
	if w.wantConstraints() {
		sysText += constraintBlock(ts)
	}
	sysText += renderIntentTask(intent)
	sysText += "\n\nStart executing the intent above: build only the tool it needs, gate it through toolforge, produce only facts/assets/findings, stop when done."
	system, boundary := deferredSystem(sysText, def)

	// Global situational overview (read-only context) rides the launch user message,
	// like the worker's. It is degradable, so compacting it away is harmless.
	overviewEnv := newDataEnvelope()
	overview := renderWorkerGraphOverview(tsx.graphOverviewData(), overviewEnv)

	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("toolsmith", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("toolsmith", []string{"Bash"}, clamped)
	}

	opts := agentcore.Options{
		Provider:                w.prov,
		SystemPrompt:            system,
		DynamicBoundary:         boundary,
		Tools:                   tools, // no WebFetch: the toolsmith's own HTTP rides the proxy through Bash
		DeferredTools:           def.Deferred,
		UnlockSet:               def.Unlock,
		PermissionMode:          permission.ModeBypass,
		BashEnv:                 proxyEnv(w.proxyAddr, w.proxyCACert), // child-command HTTP → recording proxy + trusts its CA
		WorkingDir:              runDir,
		MaxTurns:                w.turnCap(ctx),
		MaxDuration:             maxDur,
		Settlement:              settle,
		ToolOutputDir:           TaskToolOutputDir(w.workDir, taskID, runDir),
		Compaction:              compactionConfig(w.compactionWindow()),
		Todos:                   actool.NewTodoStore(),
		NonStreaming:            w.nonStreaming(),
		MaxTokens:               w.maxTokens(),
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	}
	if hooks != nil { // typed-nil guard, exactly as the worker does
		opts.Hooks = hooks
	}
	opts.Hooks = SpillHooks(opts.Hooks, opts.ToolOutputDir)
	opts.SessionID = toolsmithSessionID(ts.ID(), intent.ID)
	ctx = transcript.WithSessionID(ctx, opts.SessionID)
	if w.tx != nil {
		opts.Transcript = w.tx
	}

	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "Start executing the intent claimed in system: build only the tool it needs, gate it through toolforge, produce only facts/assets/findings, stop when done."
	}

	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	if w.tx != nil {
		if err := resumeSession(s, opts.SessionID); err != nil {
			return "", tsx.Writes(), err
		}
		if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "Continue."
		}
	}
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}

// IntentLane returns the dispatch lane stored on an intent node's payload
// ({"lane":"..."}), or "" when absent/malformed. "" is the ordinary worker lane,
// so every pre-existing intent (which has no lane field) routes to the worker.
func IntentLane(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var p struct {
		Lane string `json:"lane"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return ""
	}
	return strings.TrimSpace(p.Lane)
}
