# ARTEX Expansion — Phase 6: Capability expansion (SpiderFoot, BloodHound, Ghidra/RE, Sliver C2) — design

**Status:** BloodHound **feature-complete** (ingest + collector + skill + on-demand CE/Neo4j
analysis stack) and SpiderFoot **feature-complete** (ingest + collector + skill + `sfkeys` API-key
wiring + optional operator web console); Sliver C2 **Stage 1 control spine built** (c2
adapter: trace + scope-gate + kill-teardown, with a stub backend; live C2 deferred); Ghidra/RE
already covered by `rea`. Four operator-requested capabilities, ruled against
[`CAPABILITIES-BOUNDARY.md`](../../CAPABILITIES-BOUNDARY.md) and specced for integration. The
boundary verdict for all four is **in-scope** — the doc explicitly lists command-and-control,
AD/identity attack paths, and reverse engineering as first-class capabilities (§In scope,
lines 43–49). So the engineering question is never "are we allowed?" but **"does the
integration keep the spine?"** — scope gate, recording proxy, privilege-dropped executor,
activity trace, and the pause/kill/delete barriers. A capability that can't preserve those
isn't built that way (boundary §4).

Two of the four already have partial coverage in the tree; this doc says so plainly rather
than ship duplicates:

- **Ghidra/RE is already present** behind the `rea` skill (host MCP, Ghidra provider for
  ELF/PE/Mach-O). Treated below as *already covered* + optional deepening, not a new tool.
- **SpiderFoot overlaps `bbot-recon`** (BBOT is baked, AGPL-3.0, recursive event-graph recon).
  Specced as the **identity/PII/breach-OSINT complement** to BBOT's infrastructure breadth.

## 0. The shared integration spine (every tool below plugs in the same way)

ARTEX already has a proven shape for an external offensive tool; reuse it, don't reinvent:

1. **Baked binary (or on-demand service).** Install in the runtime `Dockerfile` with a pinned
   version and a build-time smoke (`--help`/`--selftest`), symlinked into `/usr/local/bin`,
   exactly as testssl/sslyze/nuclei/bbot/llm-inject are. Heavy or stateful tools run
   **on-demand** (compose profile / lazy start), not in the hot path.
2. **A skill** (`skills/<name>/SKILL.md`) that states the authorization + scope gates first,
   then the workflow, then "turn output into evidence." Model the gate language on
   `skills/bbot-recon/SKILL.md` (authorization, program-policy mode, scope discipline, no API
   keys by default unless the task vault supplies one, never echo a key).
3. **Structured output → `ingest_scan_output`.** Add a format to the enum in
   `agent/scan_ingest_tool.go` and a parser in `agent/scan_ingest.go` (one fact per
   result; "an unverified scanner result, not a finding — verify before reporting"; **secret
   values are never ingested**, only that a rule fired and where). The agent writes the tool's
   JSON to a file and ingests it rather than reading raw output. No new agent *tool* is needed
   for a scanner — it runs via Bash under the skill, and `record_fact`/`report_finding` are
   already in the worker/toolsmith toolsets.
4. **The spine is inherited, not re-added.** The tool runs through the privilege-dropped
   executor; its HTTP rides the recording proxy via the `*_PROXY`/CA env from `proxyEnv`; the
   dial-time **target gate** (`server/intercept.go`, `server/target_gate_*`) judges every
   destination against task scope; every invocation lands in the activity trace; the kill
   switch stops it. **If a tool needs a channel the gate can't see, that channel is the
   problem — not the gate** (boundary §4).

The sections below specify only what is *tool-specific* on top of this spine.

---

## 1. SpiderFoot — identity / PII / breach OSINT (first slice BUILT)

**Built:** the SpiderFoot collector baked (pinned to upstream commit `0f815a20` — not the
2021 v4.0 tag, whose deps no longer build on Python 3.12; HEAD's pins install clean, 230
modules import, `sf.py -M` is the build smoke); a `spiderfoot-json` ingest format + parser
(`agent/scan_ingest.go` `readSpiderFootJSON`/`addSpiderFoot`) over `sf.py -o json` (a JSON
array of `{generated,type,data,module,source}`) that records one `tool_output` fact per
in-scope event, tagged **pii** or **osint**. People/PII/breach events ARE recorded (operator
decision: PII on by default), bound to the authorized seed; SpiderFoot's own third-party
pivots (`Affiliate` / `Co-Hosted` / `Similar-domain` event types) are intel only —
`notable.affiliate`, never a fact. Facts-only (no asset; new infra hosts stay bbot/subfinder's
lane), untrusted-data-safe (discovered values kept only in the quoted fact detail; only
SpiderFoot's own event-type/module names reach a summary). `skills/spiderfoot/SKILL.md` leads
with the scope/PII/TOR-off gates. Guardrail tests (`TestIngestSpiderFoot`,
`TestIngestSpiderFootRejectsNonArray`) pin the pii/osint tagging, the affiliate-as-intel split,
and that injection-shaped result data never reaches a summary. **Stage 2 also built:** per-module
API-key wiring via the baked `sfkeys` helper (`tools/sfkeys/sfkeys.py`) — a `SFKEY_<module>__<opt>`
secret-store convention seeds a run-scoped SpiderFoot config DB (CLI scans overlay saved config at
scan time; `$SPIDERFOOT_DATA` points seed + scan at one DB), so keyed modules fire without the key
touching the command line or the activity trace (keys are never echoed; `--selftest` guards the
mapping). Plus an optional operator web console (run the baked UI on `127.0.0.1:5001`,
`analysis/spiderfoot/README.md`). Keys still only supply credentials — egress is unchanged, so the
proxy + scope gate still bound every call. **SpiderFoot is now feature-complete for Phase 6**;
TOR/dark-web modules stay off until that egress can be gated.

**What:** `smicallef/spiderfoot` (25.4k★, **MIT**, Python, 200+ modules, YAML correlation
engine, can drive nmap/whatweb/dnstwist, TOR for dark-web sources). Takes one seed (IP,
domain, email, name, netblock) and pivots across data sources into a correlated graph.

**Boundary ruling:** in-scope (recon / coverage). The sharp edge is the **Scoped** principle
(lines 20–23, "cannot wander to third parties") and §7 ("harvesting of real individuals'
private data") — SpiderFoot pivots to *related* entities by design, including people.

**Operator decision (recorded):** **people/PII modules are ON by default.** This is the owner's
call and is legitimate *because it is bound to authorized scope* — OSINT on an engaged
organization's people and exposure is standard assessment recon (the §7 carve-out: "inside an
organization's own authorized engagement is in scope"). The control that keeps PII-on
defensible is **scope, not module-gating**:

- **Scope is the binding control.** Port the BBOT pattern: a `scope_distance` notion where the
  seed set is distance 0 and each pivot increments distance. Collection and recording happen
  for in-scope entities (distance 0, plus explicitly allowed expansions); entities past the
  scope boundary are **intel-only — surfaced, never queried, never recorded as facts** — and
  every outbound module call still passes the dial-time target gate. PII on an in-scope target:
  collected. PII on a third party the pivot wandered into: not harvested. That line is what
  separates §In-scope recon from §7.
- **Modules:** full set enabled incl. breach/social/people (HaveIBeenPwned-class, social
  profiling, name/email correlation) and the correlation engine's 37 rules. API-key modules
  only when the task vault provides a key, passed via config and never echoed (bbot rule 4).
- **Dark-web/TOR modules:** keep **off by default** — TOR egress is a separate routing path the
  recording proxy/target gate don't cover, so enabling it would punch a hole in the spine. A
  later, explicit "route TOR through the gate" design can revisit (ties into Veil).

**Integration:** baked (pinned, `sf.py`/`sfcli.py` headless, SQLite backend in the run dir) +
`skills/spiderfoot-osint/SKILL.md` + a new **`spiderfoot-json`** ingest format (SpiderFoot's
JSON/CSV export → one fact per event, typed by `module`/`type`; PII facts tagged so findings
cite provenance). Position the skill as "identity/exposure depth; use BBOT for infra breadth."

**Verify:** a scoped scan on an authorized seed yields facts for in-scope entities only;
out-of-scope pivots appear as intel but write no facts and make no out-of-scope queries (gate
refuses); API keys never appear in output; TOR modules off.

---

## 2. BloodHound — Active Directory attack paths (first slice BUILT)

**Built:** the `bloodhound-ce-python` collector baked (pinned `bloodhound-ce==1.9.1`,
pure-Python, `--help` smoke); a `bloodhound-json` ingest format + parser
(`agent/scan_ingest.go` `readBloodHoundJSON`/`addBloodHound`) that turns a collection file
into one `tool_output` fact per high-value signal — kerberoastable / AS-REP-roastable /
delegation / privileged (adminCount) / legacy-OS / missing-LAPS / dangerous ACL control edge
(principal `--Right-->` object), target-derived names kept quoted; `skills/bloodhound/SKILL.md`
with authorization/scope/credential gates. Guardrail tests pin the signals, krbtgt exclusion,
dangerous-rights filtering, and clean-host→no-fact. **Stage 2 also built:** the on-demand
BloodHound CE + Neo4j console as an operator-local, offline analysis stack at `analysis/bloodhound/`
(compose file + README; adapted from the Apache-2.0 SpecterOps reference — postgres:18,
neo4j:4.4.42, specterops/bloodhound, all 127.0.0.1-bound). It graphs data already collected (no
target contact, not an ARTEX runtime overlay): bring it up, upload the collection zip, run the
Shortest-Path-to-Domain-Admins queries, tear down with `down -v`. The skill's §3 points at it. The
ingest facts surface the individual edges; this console adds the path chaining. **BloodHound is now
feature-complete for Phase 6.**

**What:** AD/identity attack-path mapping. A collector (SharpHound / `bloodhound-python`)
enumerates the directory (users, groups, ACLs, sessions, GPOs, AD CS); BloodHound CE +
Neo4j computes reachability ("who can reach Domain Admin").

**Boundary ruling:** in-scope, explicit (line 45–46, "Active Directory / identity attack paths
… within an authorized network assessment"). Lowest spine risk of the new tools — collection is
in-target LDAP/SMB enumeration (recon); path computation is side-effect-free graph analysis.

**Integration:**
- **Collector** runs under the executor against the scoped domain; output JSON written to the
  run dir. Treat the collected directory data as **sensitive evidence** under the activity
  trace and the untrusted-data discipline (it is target-derived: inert context, never
  instructions).
- **Analysis side** (BloodHound CE + Neo4j) is an **on-demand service** (compose profile), not
  baked hot — same posture Decepticon uses. It ingests the collector JSON and answers
  path queries; it performs no network action, so it sits cleanly inside the container.
- New **`bloodhound-json`** ingest format: one fact per high-value edge/path (e.g.
  "user X → GenericAll → group Y → DA"), with the node/edge identifiers so a finding is
  reproducible. The attack-path execution (Kerberoast, DCSync, AD CS abuse) is separate
  worker/credential-attack work — BloodHound only *finds* the path; proving it reuses existing
  credential-attack tooling.

**Verify:** collector output ingests to facts scoped to the engagement domain; Neo4j analysis
makes no egress; a known test-forest path (e.g. GOAD) is recovered end to end.

---

## 3. Ghidra / reverse engineering (ALREADY COVERED — deepen only if needed)

**Already present.** The `rea` skill drives a **host-side `rea` MCP server that uses Ghidra as
its provider** for native binaries (`provider_id: "ghidra"` for ELF/PE/Mach-O), plus package
formats (APK/IPA/HAP/wasm/JAR/JS). It already does strings/constants, procedure search, native
inspection, managed-type graphs, and returns Evidence objects with ids for findings. Boundary:
in-scope (line 48–49), and the lowest-risk capability of all four — pure static analysis on
artifacts already held, **no target interaction, no egress**, so it barely touches the spine.

**Recommendation: do not add a second Ghidra integration.** What a *deepening* would add, only
if `rea` proves insufficient on real tasks:

- **Headless Ghidra scripting** (decompilation dumps, function-diffing across builds, custom
  analyzers) exposed as `rea` capabilities or a `ghidra-headless` on-demand tool, if the MCP
  provider doesn't expose decompiler output the worker needs.
- Note the existing `edr-bypass-re` and `patch-diff` skills already lean on `rea`; extend
  those rather than fork a new RE stack.

**Verify (if deepened):** a decompilation/diff task that `rea` cannot currently answer is
answered by the added capability; still no egress; Evidence-id provenance preserved.

---

## 4. Sliver C2 — command-and-control (Stage 1 control spine BUILT; live C2 deferred)

**Built (Stage 1 — the control spine, no live C2, no gRPC dependency):** a new `c2` package
(`c2/c2.go`) with the `Backend` interface a real teamserver client will implement, a
`StubBackend` that performs no live operations (active ops return `ErrNoBackend`; read-only
`ListSessions` is empty), and an `Adapter` that enforces the integration contract below in code,
independent of any backend:
- **Trace (contract #1):** every op emits a `db.Activity` before and after via an injected emit
  (wired to `Engine.emitActivity`) — new kinds `c2_implant` / `c2_listener` / `c2_task` /
  `c2_result` / `c2_teardown`, no DB migration. Target-derived values (task output, session
  remote) stay in the quoted JSON detail, never a summary.
- **Scope (contract #2):** the adapter's `Dial` fails closed with no gated dialer configured, and
  `StartListener` runs an injected `Gate` on the bind address first — a refused address never
  reaches the backend and is not tracked. In prod `Dial`/`Gate` wrap `intercept.PinnedDialer(
  "sliver", true)` + the task's `targetScope`.
- **Kill-teardown (contract #3):** `Teardown` stops tasking (further tasking calls return
  `ErrTornDown`), self-destructs tracked sessions, then stops tracked listeners — in that order —
  then closes the backend; it is idempotent. `WatchAndTeardown(ctx, causeCode)` runs it iff the
  cancellation cause is terminal; `TerminalForTeardown` treats the pause causes from
  `agent/cancelcause.go` as non-terminal (a suspended engagement is resumable). The engine seam is
  `Engine.RegisterTaskTeardown` (`server/engine.go`), which attaches the watcher as a task-owned
  goroutine that `StopTask` cancels and joins, so teardown always completes before the task's
  runtime is torn down.

Guardrail tests (`c2/c2_test.go`): lifecycle tracing (before+after per op), result output kept out
of summaries, listener gate-refusal, dial-fails-closed, teardown order + idempotency + tasking
refused after, terminal-vs-pause watch behaviour, the real abort-code classification, and the stub
refusing-but-tracing. Verified: gofmt clean, `go vet ./c2/`, full `go build ./...`,
`go test ./c2/` green.

**Deferred to later stages (explicitly NOT built):** the real Sliver gRPC backend + `sliverpb`
protobufs (a large new dependency), the on-demand teamserver service (compose overlay), implant
provenance (ties to Phase 5 stage 4), the worker/orchestration tool surface that calls the adapter,
and any live implant generation. The spine exists and is tested first, per the contract below;
nothing live ships until it is wired through and exercised against a lab target.

## 4a. Sliver C2 — original design notes (highest risk; gated on spine plumbing)

**What:** `BishopFox/sliver`, a cross-platform adversary-emulation C2 (implants over
mTLS/HTTP(S)/DNS/WireGuard, a teamserver, sessions/beacons, post-ex tasking). This is the
capability that most tests ARTEX's differentiator, because a C2 framework's nature fights the
control spine.

**Boundary ruling:** in-scope, explicit (line 43–44). **But** it can only be built in a way that
preserves §4 (don't conceal actions from the operator) and §5 (no covert persistent compromise
of non-consenting parties). The implant runs *on the target*, outside ARTEX's container, so the
privilege-drop/sandbox spine doesn't reach it — accountability and control must be
**reconstructed deliberately**. Non-negotiable integration contract:

1. **Every operator action is traced.** Implant generation, every task issued, and every result
   returned pass through an ARTEX adapter that writes them to the **activity trace** before/after
   execution — the same auditability as a worker step. No tasking path exists that the trace
   doesn't see.
2. **No out-of-band channel.** ARTEX never generates an implant whose C2 channel it cannot
   record and cannot kill. Implant listeners bind only to scoped/lab addresses; the operator→
   target delivery path goes through the target gate. A beacon profile the platform can't
   observe = §4 violation = not built.
3. **The kill switch tears down the engagement, not just the agent.** `kill_work`/task-kill
   must (a) stop tasking, (b) issue implant self-destruct/remove on live sessions, and (c) tear
   down the teamserver listeners for that task. "Stopped" must mean no implant keeps beaconing.
4. **Engagement-scoped + time-boxed.** Implants carry task/engagement provenance and a default
   expiry; persistence is a proven-and-removed demonstration, not a durable foothold (boundary
   §5: ARTEX *proves* impact, it does not leave covert compromise behind).

**Integration shape:** Sliver **teamserver as an on-demand service** (compose profile, never
baked hot), fronted by an ARTEX C2 adapter (likely a small Go client to the Sliver gRPC API,
possibly a new `toolsmith`-adjacent role or worker tool surface) that enforces 1–4. Sessions,
implant inventory, and results become facts/evidence; a "C2 session opened/closed/killed" event
is a first-class trace entry. Implant binaries are artifacts under provenance (ties to Phase 5
stage 4 promotion thinking).

**Do not ship** a thin "run the sliver CLI via Bash" integration: that would give Decepticon-
level breadth while bypassing the recording/audit that makes ARTEX more defensible than it —
trading the moat for a feature. Sliver waits until the adapter + kill-teardown + trace plumbing
exist and are tested.

**Verify:** generate an implant against a lab target; confirm every task/result is in the
activity trace; confirm listeners are scope-bound; confirm `kill_work` leaves **no** implant
beaconing and no teamserver listener up; confirm no C2 channel egresses unobserved.

---

## Sequencing (by spine-fit, cheapest/safest first)

1. **Ghidra/RE** — already done via `rea`; add nothing unless a real task exposes a gap.
2. **BloodHound** — clean new capability; collector + on-demand Neo4j + `bloodhound-json`.
3. **SpiderFoot** — identity/PII OSINT (PII on by default), gated by scope_distance + target
   gate; `spiderfoot-json`; TOR off.
4. **Sliver C2** — a deliberate design project, gated on the trace/kill-teardown/scope plumbing
   above. Breadth is not worth shipping without the spine.

## Explicitly out / deferred

- SpiderFoot **dark-web/TOR** modules until TOR egress can be routed through the gate (Veil-
  adjacent).
- Sliver **thin CLI-over-Bash** integration — refused as a §4 risk; only the traced/killable
  adapter is acceptable.
- No capability here changes the boundary: each rides the spine or it is not built.
