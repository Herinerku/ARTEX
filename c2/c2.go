// Package c2 is ARTEX's command-and-control adapter spine. It is a governance
// layer, not a C2 feature: every backend operation is written to the activity
// trace (before and after), every outbound dial passes the scope gate, and a
// terminal task/work event runs an ordered teardown so a stopped engagement
// leaves nothing running. Pause is not terminal (resumable).
//
// Stage 1 ships this spine with StubBackend (no live operations). A real backend
// and the tool surface land in later stages, once this plumbing is tested.
package c2

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Activity kinds for C2 lifecycle events (free-form db.Activity.Kind; no migration).
const (
	KindC2Implant  = "c2_implant"
	KindC2Listener = "c2_listener"
	KindC2Task     = "c2_task"
	KindC2Result   = "c2_result"
	KindC2Teardown = "c2_teardown"
)

// teardownTimeout bounds teardown, which runs on a fresh context because the
// engagement context is already cancelled when a terminal event fires.
const teardownTimeout = 30 * time.Second

// ErrNoBackend is returned by StubBackend for every live operation.
var ErrNoBackend = errors.New("c2: no backend configured (stub; live backend lands in a later stage)")

// ErrTornDown is returned when a tasking call arrives after teardown.
var ErrTornDown = errors.New("c2: engagement torn down; tasking refused")

// ImplantSpec carries engagement provenance (TaskID) and a time-box (Expiry).
type ImplantSpec struct {
	Name     string
	OS       string
	Arch     string
	Listener string
	TaskID   string
	Expiry   time.Time
}

// ImplantInfo identifies a generated artifact.
type ImplantInfo struct {
	ID   string
	Name string
	File string
}

// ListenerSpec binds a listener; Addr must be scope/lab-bound (gated).
type ListenerSpec struct {
	ID    string
	Proto string
	Addr  string
}

// SessionInfo describes a live session. Remote is target-derived.
type SessionInfo struct {
	ID        string
	Name      string
	Remote    string
	ImplantID string
}

// TaskSpec is a command issued to a session; Command is opaque to the adapter.
type TaskSpec struct {
	SessionID string
	Command   string
}

// TaskResult is the output returned for a task. Output is target-derived.
type TaskResult struct {
	SessionID string
	Output    string
}

// Backend is the live C2 surface a real teamserver client implements. The
// Adapter wraps it to enforce trace/scope/teardown; a Backend performs no
// governance itself.
type Backend interface {
	Name() string
	GenerateImplant(ctx context.Context, spec ImplantSpec) (ImplantInfo, error)
	StartListener(ctx context.Context, spec ListenerSpec) error
	StopListener(ctx context.Context, listenerID string) error
	ListSessions(ctx context.Context) ([]SessionInfo, error)
	IssueTask(ctx context.Context, spec TaskSpec) (TaskResult, error)
	SelfDestruct(ctx context.Context, sessionID string) error
	Close() error
}

// StubBackend is the Stage 1 stand-in: it performs no live operations. Read-only
// ListSessions returns empty (safe); every active operation returns ErrNoBackend.
type StubBackend struct{}

func (StubBackend) Name() string { return "stub" }
func (StubBackend) GenerateImplant(context.Context, ImplantSpec) (ImplantInfo, error) {
	return ImplantInfo{}, ErrNoBackend
}
func (StubBackend) StartListener(context.Context, ListenerSpec) error   { return ErrNoBackend }
func (StubBackend) StopListener(context.Context, string) error          { return ErrNoBackend }
func (StubBackend) ListSessions(context.Context) ([]SessionInfo, error) { return nil, nil }
func (StubBackend) IssueTask(context.Context, TaskSpec) (TaskResult, error) {
	return TaskResult{}, ErrNoBackend
}
func (StubBackend) SelfDestruct(context.Context, string) error { return ErrNoBackend }
func (StubBackend) Close() error                               { return nil }

var _ Backend = StubBackend{}

// Config constructs an Adapter. Emit receives trace rows (wire to the engine's
// emitActivity); Dial is the scope-gated dialer a backend uses; Gate is an
// address check run before a listener binds. Emit/Dial/Gate may be nil.
type Config struct {
	TaskID  string
	Backend Backend
	Emit    func(db.Activity)
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Gate    func(ctx context.Context, addr string) error
}

// Adapter wraps a Backend and enforces the three invariants.
type Adapter struct {
	taskID  string
	backend Backend
	emit    func(db.Activity)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	gate    func(ctx context.Context, addr string) error

	mu        sync.Mutex
	listeners map[string]ListenerSpec
	sessions  map[string]SessionInfo
	tornDown  bool
}

// New builds an Adapter. A nil Backend defaults to StubBackend.
func New(cfg Config) *Adapter {
	b := cfg.Backend
	if b == nil {
		b = StubBackend{}
	}
	emit := cfg.Emit
	if emit == nil {
		emit = func(db.Activity) {}
	}
	return &Adapter{
		taskID:    cfg.TaskID,
		backend:   b,
		emit:      emit,
		dial:      cfg.Dial,
		gate:      cfg.Gate,
		listeners: map[string]ListenerSpec{},
		sessions:  map[string]SessionInfo{},
	}
}

// Dial exposes the scope-gated dialer to a backend. It fails closed when no
// dialer is configured, so a backend can never open an ungated channel.
func (a *Adapter) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if a.dial == nil {
		return nil, errors.New("c2: no scope-gated dialer configured")
	}
	return a.dial(ctx, network, addr)
}

func (a *Adapter) trace(kind, summary string, isErr bool, detail map[string]any) {
	det := ""
	if detail != nil {
		detail["task_id"] = a.taskID
		if b, err := json.Marshal(detail); err == nil {
			det = string(b)
		}
	}
	a.emit(db.Activity{
		Worker:  "c2",
		Kind:    kind,
		Tool:    "c2:" + a.backend.Name(),
		IsError: isErr,
		Summary: summary,
		Detail:  det,
	})
}

func (a *Adapter) refuseIfTornDown(kind, summary string) error {
	a.mu.Lock()
	down := a.tornDown
	a.mu.Unlock()
	if down {
		a.trace(kind, summary+": refused (engagement torn down)", true, nil)
		return ErrTornDown
	}
	return nil
}

// GenerateImplant traces and delegates. Target-free spec fields only reach the
// summary; the rest is structured detail.
func (a *Adapter) GenerateImplant(ctx context.Context, spec ImplantSpec) (ImplantInfo, error) {
	if err := a.refuseIfTornDown(KindC2Implant, "generate implant"); err != nil {
		return ImplantInfo{}, err
	}
	a.trace(KindC2Implant, "generate implant", false, map[string]any{
		"os": spec.OS, "arch": spec.Arch, "listener": spec.Listener, "expiry": spec.Expiry,
	})
	info, err := a.backend.GenerateImplant(ctx, spec)
	a.trace(KindC2Implant, "implant generated", err != nil, map[string]any{
		"implant_id": info.ID, "file": info.File, "error": errStr(err),
	})
	return info, err
}

// StartListener gates the bind address, then traces and delegates. A refused
// address never reaches the backend.
func (a *Adapter) StartListener(ctx context.Context, spec ListenerSpec) error {
	if err := a.refuseIfTornDown(KindC2Listener, "start listener"); err != nil {
		return err
	}
	if a.gate != nil {
		if err := a.gate(ctx, spec.Addr); err != nil {
			a.trace(KindC2Listener, "listener refused by scope gate", true, map[string]any{
				"proto": spec.Proto, "error": errStr(err),
			})
			return err
		}
	}
	a.trace(KindC2Listener, "start listener", false, map[string]any{"proto": spec.Proto})
	err := a.backend.StartListener(ctx, spec)
	if err == nil {
		a.mu.Lock()
		a.listeners[spec.ID] = spec
		a.mu.Unlock()
	}
	a.trace(KindC2Listener, "listener started", err != nil, map[string]any{
		"listener_id": spec.ID, "error": errStr(err),
	})
	return err
}

// IssueTask traces the command, delegates, and traces the result. The result
// output is target-derived and is JSON-quoted into detail, never the summary.
func (a *Adapter) IssueTask(ctx context.Context, spec TaskSpec) (TaskResult, error) {
	if err := a.refuseIfTornDown(KindC2Task, "issue task"); err != nil {
		return TaskResult{}, err
	}
	a.trace(KindC2Task, "task issued", false, map[string]any{"session_id": spec.SessionID})
	res, err := a.backend.IssueTask(ctx, spec)
	a.trace(KindC2Result, "result returned", err != nil, map[string]any{
		"session_id": spec.SessionID, "output": res.Output, "error": errStr(err),
	})
	return res, err
}

// Sessions returns the backend's live sessions (traced as a read).
func (a *Adapter) Sessions(ctx context.Context) ([]SessionInfo, error) {
	s, err := a.backend.ListSessions(ctx)
	if err == nil {
		a.mu.Lock()
		for _, si := range s {
			a.sessions[si.ID] = si
		}
		a.mu.Unlock()
	}
	return s, err
}

// Teardown stops tasking, self-destructs tracked sessions, and stops tracked
// listeners, in that order, then closes the backend. Idempotent. It runs on a
// caller-supplied context (the engagement context is already cancelled).
func (a *Adapter) Teardown(ctx context.Context, causeCode string) {
	a.mu.Lock()
	if a.tornDown {
		a.mu.Unlock()
		return
	}
	a.tornDown = true // (a) stop tasking: further tasking calls now refuse
	sessions := make([]SessionInfo, 0, len(a.sessions))
	for _, s := range a.sessions {
		sessions = append(sessions, s)
	}
	listeners := make([]ListenerSpec, 0, len(a.listeners))
	for _, l := range a.listeners {
		listeners = append(listeners, l)
	}
	a.mu.Unlock()

	a.trace(KindC2Teardown, "teardown begin", false, map[string]any{
		"cause": causeCode, "sessions": len(sessions), "listeners": len(listeners),
	})
	// (b) self-destruct live sessions
	for _, s := range sessions {
		err := a.backend.SelfDestruct(ctx, s.ID)
		a.trace(KindC2Teardown, "session self-destruct", err != nil, map[string]any{
			"session_id": s.ID, "error": errStr(err),
		})
	}
	// (c) tear down listeners
	for _, l := range listeners {
		err := a.backend.StopListener(ctx, l.ID)
		a.trace(KindC2Teardown, "listener stopped", err != nil, map[string]any{
			"listener_id": l.ID, "error": errStr(err),
		})
	}
	err := a.backend.Close()
	a.trace(KindC2Teardown, "teardown complete", err != nil, map[string]any{"error": errStr(err)})
}

// WatchAndTeardown blocks until ctx ends, then tears down iff the cancellation
// cause is terminal (not a pause). causeCode maps the ended context to its abort
// cause code (wire to agent.AbortReason); nil means no cause (no teardown).
func (a *Adapter) WatchAndTeardown(ctx context.Context, causeCode func(context.Context) string) {
	<-ctx.Done()
	code := ""
	if causeCode != nil {
		code = causeCode(ctx)
	}
	if !TerminalForTeardown(code) {
		return
	}
	tctx, cancel := context.WithTimeout(context.Background(), teardownTimeout)
	defer cancel()
	a.Teardown(tctx, code)
}

// TornDown reports whether teardown has run (test/inspection aid).
func (a *Adapter) TornDown() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tornDown
}

// pauseCodes are the agent.AbortCause codes that must NOT trigger teardown — the
// engagement is suspended and resumable. Kept in sync with agent/cancelcause.go.
var pauseCodes = map[string]bool{
	"paused_by_user":         true,
	"paused_by_orchestrator": true,
	"paused_on_reload":       true,
	"work_paused_by_user":    true,
	"chat_paused_with_task":  true,
	"paused_race_guard":      true,
}

// TerminalForTeardown reports whether an abort cause code should end the
// engagement. An empty code (no cancellation) is not terminal; a pause code is
// not terminal; everything else (delete, kill, shutdown, timeout, normal finish)
// is.
func TerminalForTeardown(causeCode string) bool {
	if causeCode == "" {
		return false
	}
	return !pauseCodes[causeCode]
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
