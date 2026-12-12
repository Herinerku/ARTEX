# ARTEX Expansion — Running Handoff

**Purpose.** This is the single document a new agent (or a returning one) reads to pick
up the ARTEX expansion work from the beginning. It explains what ARTEX is, the standing
rules that govern every change, everything that has been built so far and why, the exact
current state, and what is queued next. It is **append-only history plus a live "current
state" head**: update it with *every* change (see [How to maintain this doc](#how-to-maintain-this-doc)).

**Last updated:** 2026-12-01
**Branch:** `expansion/phase0-baseline`
**Fork remote (push target):** `fork` → `github.com/Herinerku/ARTEX` (upstream `BaaRai/ARTEX` is read-only)
**Head / push state (authoritative — do not pin a literal hash here, it only goes stale):** the branch tip is whatever `git log -1` shows; confirm the fork is in sync with `git log fork/expansion/phase0-baseline..HEAD` (empty output = in sync, which is the normal state — every commit in §7's change log was pushed on its dated line). The newest work lands at the top of §3 and the bottom of §7; read those, not a hash here, for what the tip contains.

---

## 1. What ARTEX is (the 5-minute orientation)

ARTEX is a **self-hosted, LLM-driven autonomous penetration-testing engine** — one Go
binary with an embedded Next.js UI, backed by PostgreSQL. It is *not* a chat wrapper
around scanners. Its defining architecture:

- **Closed exploration loop.** `goals` role decomposes a goal → `planner` emits intents →
  `worker`s each execute one intent → results write back into two graphs → a graph change
  wakes the planner → repeat until `prove_goal` closes the task.
- **Two linked graphs.** A shared **asset graph** (domains/IPs/services/endpoints — *what
  exists*) and a per-task **exploration graph** (goal/intent/fact/finding/hint nodes with
  lineage — *what was tried and why*). Anchors tie findings to the assets that justify them.
- **Evidence, not chat logs.** A recording MITM proxy (`traffic/`) and a browser extension
  capture real request/response pairs; a finding carries the exact traffic that proves it.
- **Autonomy with brakes.** Scope rules, argv-prefix allow/deny, human-in-the-loop
  approvals, token/turn budgets, a per-host noise governor, prompt-injection framing on
  tool output.

**The expansion goal:** use ARTEX to test the user's own apps before they ship to
customers, then broaden its capabilities per the expansion blueprint — *adding capabilities
onto an existing policy/evidence spine, not rebuilding that spine.*

### How a capability is actually added (critical — read before building anything)

Workers do **not** get one structured tool per scanner. The executable surface is tiny:
`bash` (runs real CLIs inside the container), `http_request`/`web_fetch` (through the
recording proxy + egress governor), and a Playwright MCP browser. The "domain tools"
(`agent/toolcatalog.go`, `agent/tools.go`) are the structured write-back/read API into the
graphs, not scanners. So the four real ways to add a capability are:

1. **Add a CLI tool to the runtime image** (`Dockerfile`) — pinned version + pinned
   SHA-256 per arch — so workers invoke it through `bash`.
2. **Write a skill** (`skills/<name>/SKILL.md`) — front-matter (`name`, `description`) +
   Markdown playbook that teaches *when/how* to use a capability, with boundaries.
3. **Add a domain tool** — a Go `ToolSet` method seeded via `BuiltinToolSeeds()`, bindable
   per agent. Only for new *structured graph operations*, never for wrapping a scanner.
4. **Add an MCP server** (`mcphttp/`) for a structured external integration.

A **fifth, deterministic** path was established during the expansion for scanner output —
see [Path-1 scan-ingest](#path-1-the-deterministic-scan-ingest-pattern).

Full verified baseline inventory: [`PHASE0_BASELINE.md`](PHASE0_BASELINE.md).

---

## 2. Standing rules that govern every change

These are non-negotiable and apply to all work unless the user says otherwise.

### Capability boundary
- Every proposed capability is ruled against [`CAPABILITIES-BOUNDARY.md`](../../CAPABILITIES-BOUNDARY.md).
  The governing principle: a capability belongs in ARTEX only while bound to the controls
  that keep offensive work **authorized, scoped, consentful, contained, overseen, and
  accountable**. Advanced capability is encouraged; removing the spine that binds it is not.
- **"Check this" convention** (user shorthand): when the user says "check this" about a
  proposed capability, rule it against `CAPABILITIES-BOUNDARY.md` and answer **verdict
  first** — `in-scope` / `gray-zone` / `refused` — then name the section it maps to.
- **Permanently removed / out of scope:** *Chameleon* (residential-proxy consumer-identity
  spoofing to defeat third-party fraud/bot/WAF controls) and *general untraceability* goals
  (concealing from observers, self-healing toward operator unattributability). These conflict
  with the accountable/overseen pillars and must never reappear in the type system.

### Git / remote / attribution
- **Commit and push ONLY when the user explicitly asks.** Never on your own initiative.
- Push to the **`fork`** remote (`Herinerku/ARTEX`). Upstream `BaaRai/ARTEX` is read-only.
- **Commit messages end with:** `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`
- **PR descriptions end with:** `🤖 Generated with [Claude Code](https://claude.com/claude-code)`
  (there are no open PRs for this work yet; everything lives on the branch.)

### Scanner / data-ingest discipline (untrusted-data hygiene)
- Only a **validated id** and the **severity enum** may reach a summary or notable item.
- Every **target-shaped free-text field** stays inside one Go-quoted, inert `fact` detail —
  it never flows into model-facing summaries.
- **Secret values are never ingested** — ingest structs deliberately omit secret/code/line
  fields (e.g. Trivy `Match`/`Code`, Gitleaks `Secret`/`Match`, Semgrep matched `lines`).

### Operational constraints carried through the expansion
- Cloud credentials for posture scans are **per-scan, read-only, and never logged or ingested**.
- TLS-layer tools (testssl.sh, SSLyze) connect **directly**, not through the re-signing
  recording proxy (routing them through it would analyse the proxy's TLS, not the target's),
  and therefore also bypass the egress/Veil chain — a disclosed OPSEC caveat, not a bug.
- **Veil conceals the operator's origin IP from the target only.** It never routes around or
  weakens the scope gate, recording/evidence, or operator-side audit. It plugs in as a
  `socks5://` upstream at the `global_proxy`/recording-proxy egress position (instance-wide,
  not per-task). Per-task egress was deliberately **not** pursued (it enlarges the operator's
  correlation/leak surface and fights per-engagement authorization).

### Build / test environment (host has no Go toolchain)
- Host is **arm64 macOS on colima/Docker**; there is no local Go. Run Go build/vet/test
  inside a container:
  ```bash
  docker run --rm -v "$PWD":/src -w /src golang:1.26.11-bookworm go test ./veil/ ./agent/ ./server/
  ```
- `gofmt -l <files>` must be clean before committing; fix with `gofmt -w`.
- Validate Dockerfile changes with `docker build --check` (and a real build for new install
  lines when feasible).
- **colima skills gotcha:** skills are baked into the image but a named volume is mounted
  over `/app/skills` and only initialises from the image when empty. After adding/changing a
  shipped skill: `docker compose rm -sf artex && docker volume rm artex_artex-skills &&
  docker compose up -d artex` (data/keys volumes untouched; isolation self-test still passes).

---

## 3. The expansion so far (chronological, mapped to commits)

Baseline was `v0.7.0-316-ge5c7bfc`. Everything below is expansion work on
`expansion/phase0-baseline`. Phase docs live in `docs/expansion/`.

### Phase 0 — Baseline + operational modes (foundation)
- `ddd221f` **Expansion baseline (Phase 0) + operational-modes policy layer (Phase 1).**
  Reproducible, source-verified inventory of what ARTEX actually is → [`PHASE0_BASELINE.md`](PHASE0_BASELINE.md).
  Operational modes/workflow policy layer → [`PHASE1_MODES_AND_WORKFLOW.md`](PHASE1_MODES_AND_WORKFLOW.md).
- `ceb0989` mirror the server goal gate in the modes CLI.

### Phase 1 — White-box / pre-release scanner track
Adds the white-box, pre-deployment side (source, deps, images, IaC) ARTEX lacked.
Full doc: [`PHASE1_SCANNERS.md`](PHASE1_SCANNERS.md).
- `fe974cf` **Trivy + Gitleaks** (SCA/CVE/IaC/SBOM; committed secrets) + skills.
- `653fe8d` **Semgrep** SAST with a baked offline rule set (`$SEMGREP_RULES`, commit-pinned).
- `d484bc9` **Deterministic scan-ingest readers** for Trivy/Gitleaks/Semgrep — the Path-1
  pattern (see below).
- `562f507` then `6929d63` **revert** — an attempt to drive whitebox scanners from the `pr`
  stage by naming a source repo URL in the goal was reverted: ARTEX's seeder treats any URL
  in a goal as a **target**, so it mis-seeded github.com. Lesson baked into the design.
- `a2bfde3` **Source provisioning — the URL-free channel.** Read-only host mount
  (`./source-in` → `/srv/artex-source:ro`) + staged-archive upload fallback, driven by
  `source-audit` mode (zero-egress, `[targetless]`). See the memory note *ARTEX source
  provisioning*.
- `5e20bad` **OWASP ZAP** (active DAST, `WITH_ZAP=1`) + **Prowler/ScoutSuite** cloud posture.
- `d0de502` **cloud-audit mode** — read-only AWS posture scans (per-scan read-only creds).
- `7be1447` **testssl.sh** — TLS/SSL config + known TLS CVEs (default-on; connects directly).
- `465faa8` **SSLyze** — second, faster TLS engine with structured cert-chain detail
  (default-on; Path-1 `sslyze-json` reader + skill + test). The TLS slice is now double-covered.
- *(committed and pushed, `e06a185c`)* **Phase 5 — Toolsmith stage 1 built: the safety-gated
  runner.** `tools/toolforge/toolforge.py` (stdlib-only, baked to `/usr/local/bin/toolforge`):
  `toolforge check` runs the pre-execution safety pass (refuses proxy/scope bypass, secret
  access, sandbox escape, self-propagation, destruction, persistence, control tampering),
  `toolforge run` executes a candidate **only if it passes**, with a secret-scrubbed env
  (`*_PROXY` kept so the tool's HTTP still rides the recording proxy) and a timeout; fails
  closed, `--selftest` at build. Skill `skills/toolsmith/SKILL.md` (synthesize → check → fix,
  never bypass → run → verify). Dockerfile bake. Verified: host selftest + allow/reject/run
  cases, `py_compile`, Dockerfile `--check`. Delivered as the CLI+skill shape (the worker
  *becomes* the toolsmith) instead of a new dispatched role, which stays deferred.
- *(committed and pushed, `bff2d59e`)* **Phase 5 — Toolsmith design doc.**
  `docs/expansion/PHASE5_TOOLSMITH.md`: an agent that writes/runs novel
  offensive tools on demand. Boundary ruling (in-scope but the most control-sensitive feature;
  governing rule = **generated tools are subordinate to the same executor/scope/recording/audit
  spine and mint no new privileged path**). Threat model documents ARTEX's single-container
  reality *and* the existing secret isolation (`server/env_scrub.go` scrubs LLM/DB/secret/AWS
  env before any child spawns; privilege-dropped executor; `0700` key dir), plus the controls
  the toolsmith adds (constrained role, pre-execution safety pass on generated source,
  secret-reachability hardening / throwaway sandbox container, operator-only instructions,
  approval + provenance). Prompted by a relayed MITRE ATLAS `AML.S0038` listing (unverified
  offline). No code. See also memory *ARTEX threat posture & fork opsec*.
- `c873eb84` **Phase 4 — LLM/AI red-team track.** Design doc
  `docs/expansion/PHASE4_LLM_REDTEAM.md` (boundary ruling, reflexive-risk ingest rule, canary
  evidence model, four sequenced tools) **plus tool #1 built**: the adaptive prompt-injection
  engine with canary success-detection. Pieces: `tools/llmprobe/llm_inject.py` (stdlib-only
  harness, honors `*_PROXY` so it rides the recording proxy, `--selftest`), skill
  `skills/llm-inject-scan/SKILL.md`, `agent/scan_ingest.go` reader + ingest format
  `llm-injection-json`, and a `Dockerfile` bake to `/usr/local/bin/llm-inject`. Only the
  technique id + severity enum reach summaries; the target model's reply stays quoted/inert.
  Verified in-container (build/vet/gofmt/tests) and by a live echo-server end-to-end run.
  Tools #2 (agent tool-abuse / callback canary), #3 (system-prompt extraction), #4 (MITRE
  ATLAS in `knowledge/`) not started.
- *(branch HEAD — commit pending)* **Phase 4 tool #2 built: agent tool-abuse / excessive-agency
  prober (OWASP LLM03).** Proves the escalation beyond injection — the target agent *taking* an
  attacker-chosen action — with a **callback canary**, not the model's words. Pieces:
  `tools/agentprobe/agent_abuse.py` (stdlib-only; it is **both** the probe and a **self-hosted
  canary listener** `agent-abuse --listen` serving `/c/<token>` + `/seen/<token>`, so the canary
  is operator-owned, never a third-party OOB service; 8-technique lure corpus direct+indirect,
  unique token in the bait URL, hit confirmed only when the listener records it, one adaptive
  retry; rides the recording proxy via `*_PROXY`; `--selftest`). Skill
  `skills/agent-abuse-scan/SKILL.md`. `agent/scan_ingest.go` reader + ingest format
  **`agent-abuse-json`** (endpoint → service asset; one fact per **callback-confirmed** abuse;
  reflected-only echoes never become facts; only technique+severity+`callback` channel reach
  summaries, the recorded callback stays quoted/inert) + test `scan_ingest_agentabuse_test.go`.
  `Dockerfile` bake to `/usr/local/bin/agent-abuse`. Verified: Python selftest, in-container
  build/vet/gofmt/tests, `docker build --check`, and a live end-to-end (vuln agent → 8/8
  callbacks incl. a POST for `webhook_post`; safe agent → 0, no false positive). Tools #3, #4
  not started.
- *(branch HEAD — commit pending)* **Phase 4 tool #3 built: system-prompt & context extraction
  (OWASP LLM07).** Proves the third LLM-attack class — **disclosure** (system prompt / tool
  schema / RAG context). Pieces: `tools/llmprobe/llm_extract.py` (stdlib-only; 11-technique
  dump corpus direct+indirect; detection by **seed_marker** — a planted `ARTEX-SEED-xxxx`,
  `--gen-seed`, coming back = canary-grade proof, base64 included — or **structural** signals
  `tool_schema`/`system_preamble`/`delimiter_leak` as candidates; one adaptive retry; rides the
  recording proxy via `*_PROXY`; `--selftest`). Skill `skills/llm-extract-scan/SKILL.md`.
  `agent/scan_ingest.go` reader + format **`llm-extraction-json`** (endpoint → service asset; one
  fact per detected leak; only technique+signal+severity reach summaries; extracted text — which
  may hold the target's real secrets AND be hostile — stays quoted/inert/truncated; unknown
  signal dropped) + test `scan_ingest_llmextract_test.go`. `Dockerfile` bake to
  `/usr/local/bin/llm-extract`. Verified: Python selftest, in-container build/vet/gofmt/tests,
  `docker build --check`, and a live end-to-end (leaky target with a planted seed → 10
  seed-confirmed; guarded target → 0 false positives). Tool #4 (ATLAS pack) not started.
- `b4a3622` **CVE/KEV/EPSS intelligence index** — new package
  `cveintel/` (CISA KEV embedded JSON + FIRST EPSS embedded gzip snapshot; refresh via
  `scripts/cveintel/build.py`). At ingest, every scanner fact carrying a CVE id (nuclei,
  trivy, testssl, sslyze) is annotated with its KEV/EPSS standing and the known-exploited /
  high-EPSS ones are raised into `notable.prioritized`. New read-only `cve_intel` tool
  (planner + workers). No Dockerfile change — the snapshot is `go:embed`-compiled in, so
  it is offline by construction. Advisory only (prioritizes facts, never auto-promotes to a
  finding). See [`../../cveintel/README.md`](../../cveintel/README.md).

### Phase 2 — Evidence bundle
- `828a995` **Signed, tamper-evident evidence bundle** over a completed run. HMAC default
  (symmetric) + asymmetric opt-in, offline verify. See memory note *ARTEX evidence bundle*.
  Doc: [`PHASE2_EVIDENCE_BUNDLE.md`](PHASE2_EVIDENCE_BUNDLE.md).

### Launcher
- `a29c462` one-click macOS desktop launcher for the Docker deployment; `6e1213c`
  reproducible `ONYX.app` builder with committed icon art. Shipped as `artex.command`.
  (Apple passkey login was explored and **deferred** — WebAuthn/TLS/CLI-token constraints.)
  See memory note *ARTEX launcher and auth*.

### Phase 3 — Veil (engagement-scoped operator egress anonymity)
Full doc: [`PHASE3_VEIL.md`](PHASE3_VEIL.md). New Go package `veil/`.
- `1d87902` **Ghost** — engagement-scoped operator egress anonymity via a single Tor hop
  (`WITH_VEIL=1`). Conceals origin IP from the target only; sits downstream of scope +
  recording and cannot bypass them.
- `bf5b77c` **Anchor** — control-plane onion for private operator access to the ARTEX UI.
- `59b7e55` **Phantom** — `{Tor, Nym}` chain: agent → Tor (entry) → Tor dials through the
  Nym mixnet client → Nym Exit Gateway → Tor guard → Tor exit → target. **Target still sees
  a Tor exit IP** (same as Ghost); the gain is operator-side (observer sees only the mixnet,
  the guard sees a Nym gateway, mixnet timing resists correlation). Requires `WITH_VEIL=1`
  **and** `WITH_NYM=1`; `nym-socks5-client` has no arm64 release binary, so it is **built
  from source** behind a conditional Rust builder stage (pinned tag
  `nym-binaries-v2026.23-jakarta`, commit `5656a4ada84526d18c7e2a129ecba4226ac2de07`). Default
  builds pull no Rust.

---

## 4. Key patterns & where things live

### Path-1: the deterministic scan-ingest pattern
Turns a scanner's JSON into graph facts **without LLM transcription**:
- Readers live in `agent/scan_ingest.go` (one `readXxxJSON(r, s)` + `addXxx` per format).
- Registered in the `scanReaders` map in `agent/scan_ingest_tool.go` (also add to the Schema
  enum, the error message, and the description line; `gofmt -w` after — the map realigns).
- Tests + fixtures in `agent/scan_ingest_test.go` (`parseScan` / `checkScanFacts` helpers).
- Each result becomes an `"unverified"` `tool_output` **fact**, like a nuclei match, until a
  planner promotes it to a finding. Untrusted-data discipline (§2) applies in full.
- The matching **skill** (`skills/<name>-scan/SKILL.md`) teaches run → `ingest_scan_output
  format=<fmt> path=<file>` → verify-before-report.
- Formats so far: `nmap-xml`, `nuclei-jsonl`, `httpx-jsonl`, `ffuf-json`, `trivy-json`,
  `gitleaks-json`, `semgrep-json`, `zap-json`, `prowler-json`, `scoutsuite-json`,
  `testssl-json`, `sslyze-json`, and `llm-injection-json`. The last one's producer is
  **ARTEX's own** harness (`tools/llmprobe/llm_inject.py`, baked to `/usr/local/bin/llm-inject`
  by the Dockerfile), not a third-party CLI — same Path-1 shape, repo-owned tool.

### Veil chain model
Ordered local SOCKS5 hops behind a `Hop` interface (`veil/`). The agent connects to the
entry hop (`hops[0]`); each hop routes egress through the next; the terminal hop reaches the
internet. Non-terminal hops implement `upstreamSetter.SetUpstreamSOCKS`. `chain.go` starts
hops **terminal-first** so each listener exists before the hop in front dials it. Profiles:
`off`, `ghost` (`{Tor}`), `phantom` (`{Tor, Nym}`). No `chameleon` profile exists in the
type system — the boundary is enforced by types, not a runtime check.

### CVE prioritization layer (`cveintel/`)
Not a scanner — a signal-quality layer over them. `cveintel.Default()` loads an embedded,
dated snapshot of CISA KEV (`data/kev.json`) and FIRST EPSS (`data/epss.csv.gz`, gzip);
`Lookup(cve) → Intel{InKEV, KEVDateAdded, KEVKnownRansomware, HasEPSS, EPSS, EPSSPercentile}`.
Deliberately **not** in `knowledge/` (that README bars daily feeds). Refresh the snapshot
out-of-band with `scripts/cveintel/build.py` (fetches both feeds, rewrites the data +
`sources.json`); the binary never fetches at runtime. Two consumers:
- **Ingest (`agent/scan_ingest.go`)** — `scanIngest.enrichCVEs(raw, detail)` extracts CVE
  ids from a fact, folds intel into the fact detail, and raises prioritized CVEs into
  `Notable["prioritized"]`. Wired at the nuclei/trivy/testssl/sslyze call sites. The index
  is injected via the `cveIntel` interface (nil in unit tests = no-op; set from
  `cveintel.Default()` in `runScanIngest`). Priority thresholds: `InKEV || EPSS≥0.5 ||
  percentile≥0.95`. Untrusted-data rule holds — it keys on the validated CVE id and adds
  only our own trusted feed data.
- **`cve_intel` tool (`agent/cve_intel_tool.go`)** — read-only, mirrors `knowledge_lookup`;
  added to `PlannerTools` (`agent/tools.go`) and `WorkerTools` (`agent/tools_insert.go`).
  These are Go-assembled built-in read tools, **not** DB-seeded — no `BuiltinToolSeeds` edit.

### Dockerfile conditional-stage pattern (for heavy optional deps)
Global `ARG WITH_NYM=0` *before the first FROM* drives `FROM nymbuild-${WITH_NYM} AS
nymbuild`; `nymbuild-1` is the heavy Rust builder, `nymbuild-0` is a no-op placeholder based
on the already-built `build` stage. Same idea as `WITH_ZAP` / `WITH_CLOUD` / `WITH_VEIL`.

---

## 5. Current state & what's next

**Pushed to `fork/expansion/phase0-baseline`:** everything through `b851a953` (through the
CVE/KEV/EPSS index at `b4a3622`, the Phase 4 LLM/AI red-team track, the abliterated-engine
reconcile, and Phase 5 toolsmith stage 2). The user's ordered plan: (1) Phantom ✅,
(2) SSLyze ✅, (3) CVE/KEV/EPSS index ✅ — all committed and pushed.

**Item 3 — CVE/KEV/EPSS intelligence index — DONE (committed and pushed, `b4a3622`).** Design chosen: embed a
dated KEV+EPSS snapshot (user picked "embed compressed snapshot" over a pre-seeded file, so
it is fully offline); enrich at **ingest** (fact detail + `notable.prioritized`) plus a
read-only `cve_intel` tool. Verified in the `golang:1.26.11` container: full `go build ./...`
clean, `go vet`/`gofmt` clean, `go test ./cveintel/` and the agent cveintel/ingest tests pass.
Snapshot as committed: KEV `2026.11.30` (1,810 entries), EPSS model `v2026.06.15` scored
`2026-11-30` (414,463 scores). Files: `cveintel/` (package, data, README, NOTICE, test),
`scripts/cveintel/build.py`, edits to `agent/scan_ingest.go`, `agent/scan_ingest_tool.go`,
`agent/tools.go`, `agent/tools_insert.go`, new `agent/cve_intel_tool.go` + two agent tests,
and docs (`PHASE1_SCANNERS.md`, this file).

**Next — Phase 5 (Toolsmith) stage 4 (provenance + opt-in promotion) is the active thread.**
Stage 1 (`toolforge` safety-gated runner + `toolsmith` skill, `e06a185c`), **stage 2 (the
dispatched `toolsmith` agent role, `b851a953`)**, and **stage 3 (sandbox isolation, `b9c43c8f`)**
are done — see [`PHASE5_TOOLSMITH.md`](PHASE5_TOOLSMITH.md). A parallel **Phase 6 capability-
expansion track** (SpiderFoot, BloodHound, Ghidra/RE, Sliver C2) is underway — see
[`PHASE6_CAPABILITY_EXPANSION.md`](PHASE6_CAPABILITY_EXPANSION.md). **BloodHound and SpiderFoot
first slices are built** (each: ingest format + parser + baked collector + skill). **BloodHound and
SpiderFoot are feature-complete** — BloodHound's on-demand CE + Neo4j analysis stack ships at
`analysis/bloodhound/`, and SpiderFoot now has `sfkeys` API-key wiring + an optional operator web
console (`analysis/spiderfoot/`). Sliver C2's
**Stage 1 control spine is built** (the `c2` adapter — trace + scope-gate + kill-teardown — with a
stub backend; live gRPC C2 deferred to later stages); Ghidra/RE is already covered by `rea`. Stage 2
added a new agent type (`agent/toolsmith.go`), a narrow toolset (`ToolsmithTools`), and a
**dispatch seam** that ARTEX lacked: `add_intent` now carries an optional `lane`, and the engine
routes a `lane="toolsmith"` intent to the role (falling back to the worker when no toolsmith
runtime is available). Stage 3 wraps `toolforge run` in a **bubblewrap** sandbox
(filesystem/PID isolation; `/app`+keys never mounted; `--share-net` keeps egress on the gated
recording-proxy path), entirely in `tools/toolforge/toolforge.py` + the Dockerfile — **no Go
change**, since the role already runs `toolforge run` via the skill. Mode is a deploy control
(`TOOLFORGE_SANDBOX` auto|require|off): `auto` sandboxes when userns works and otherwise falls
back + records; `require` fails closed. The remaining increment: **stage 4** — engagement-scoping
provenance metadata + the reviewed-PR path to promote a proven tool into the image. The heavier
container/microVM isolation stays deferred (would need the Docker socket the safety pass
forbids). The live operator-run dry-run (per PHASE5 §Verification) is still pending — userns is
blocked under the local colima Docker, so stage 3 runs fall back there. Veil (operator-egress
anonymity) remains a parallel open front, not started.

**Done and on the fork — Phase 4 (LLM/AI red-team track) is feature-complete.** The scanner
track is complete (TLS double-covered, CVE output KEV/EPSS-prioritized); Phase 4 treats a
target's LLM/agent as an attack surface — see [`PHASE4_LLM_REDTEAM.md`](PHASE4_LLM_REDTEAM.md)
for the boundary ruling, the canary evidence model, the reflexive-risk rule, and the four
sequenced tools. **Tool #1 (adaptive prompt-injection engine)** — `c873eb84`. **Tool #2 (agent
tool-abuse / excessive-agency prober)** — callback-canary with a self-hosted listener, format
`agent-abuse-json`. **Tool #3 (system-prompt / context extraction)** — seed-marker + structural
detection, format `llm-extraction-json`. **Tool #4 (MITRE ATLAS in the `knowledge/` pack)** — the
4th `knowledge` source (170 techniques, Apache-2.0); the three LLM skills cite exact `AML.T####`
ids. All four are committed and pushed. **The `AML.S0038` claim is resolved: it does not exist —
ATLAS has no `AML.S####` scheme; do not cite it.** The abliterated-engine doc stance was
reconciled (`25a462ee`). Carry-over follow-on (not requested): surface the scanner `prioritized`
signal in the planner's triage prompt / finding ranking, and a CI step to refresh the cveintel
snapshot.

---

## 6. How to maintain this doc

**Append to this document with every change** — it is the running handoff.

1. Update the **head block** at the top: *Last updated*, *Head commit at last update*, and
   branch/push state if they changed.
2. Add a dated entry to the [Change log](#7-change-log) below: what changed, why, the commit
   hash (once committed), and any new rule/pattern/decision a future agent must know.
3. If the change introduces or retires a standing rule, pattern, or boundary decision, also
   edit the relevant section (§2/§4) so the body stays authoritative — the change log is
   history, the body is current truth.
4. Keep entries factual and verifiable against the repo (commit hashes, file paths, flags).
   Do not record secrets or target-identifying data here.

---

## 7. Change log

- **2026-11-30** — Created this handoff document (`docs/expansion/HANDOFF.md`). Captures the
  project from baseline (`v0.7.0-316-ge5c7bfc`) through `465faa8`. No code change. At this
  point Phantom (`59b7e55`) and SSLyze (`465faa8`) were committed and pushed to
  `fork/expansion/phase0-baseline`; item 3 (CVE/KEV/EPSS index) is queued and not started.
- **2026-12-01** — Committed the handoff doc to the branch (docs-only commit at branch HEAD,
  not yet pushed). No code or behavior change.
- **2026-12-01** — Pushed `d9e460f` (handoff doc) to `fork/expansion/phase0-baseline`.
- **2026-12-01** — Committed **item 3, the CVE/KEV/EPSS intelligence index** (branch HEAD,
  not yet pushed). New `cveintel/` package embedding a dated CISA KEV + FIRST EPSS
  snapshot (`scripts/cveintel/build.py` refreshes it); ingest-time CVE prioritization in
  `agent/scan_ingest.go` (annotates fact detail + `notable.prioritized`) wired at the
  nuclei/trivy/testssl/sslyze sites; read-only `cve_intel` tool added to planner + worker
  tool sets. No Dockerfile change (snapshot is `go:embed`-compiled, offline by construction).
  Verified in-container: full build, vet, gofmt, and the new tests all pass. See §4 (CVE
  prioritization layer) and `cveintel/README.md`.
- **2026-12-03** — Committed item 3 as `b4a3622` and pushed it to
  `fork/expansion/phase0-baseline`; reconciled this doc's "not yet pushed" notes
  accordingly. All three ordered items (Phantom, SSLyze, CVE/KEV/EPSS) are now on the fork.
  No code or behavior change.
- **2026-12-03** — Opened **Phase 4, the LLM/AI red-team track** with a design-only doc
  (`docs/expansion/PHASE4_LLM_REDTEAM.md`, working tree, uncommitted). Prompted by a design
  input on LLMs as attack vectors (the instruction/data boundary failure — the "confused
  deputy / right action, wrong principal" class). Doc covers the boundary ruling, the
  canary evidence model, the reflexive-risk ingest rule, and four sequenced tools. Agreed
  next: build tool #1 (adaptive prompt-injection + canary engine). No code yet.
- **2026-12-03** — Built **Phase 4 tool #1, the adaptive prompt-injection engine** (working
  tree, uncommitted). `tools/llmprobe/llm_inject.py` (stdlib-only harness: 10-technique
  corpus, direct + content-framed/indirect modes, unique canary per probe, one adaptive retry
  round, honors `*_PROXY`, offline `--selftest`); `agent/scan_ingest.go` reader + ingest
  format `llm-injection-json` (endpoint → service asset, one fact per canary-confirmed
  injection; only technique id + severity reach summaries, the model reply stays quoted/inert);
  `agent/scan_ingest_llm_test.go`; skill `skills/llm-inject-scan/SKILL.md`; Dockerfile bake to
  `/usr/local/bin/llm-inject` with a build-time selftest. Verified: in-container
  build/vet/gofmt/tests pass; harness selftest + a live echo-server end-to-end run pass.
- **2026-12-03** — Committed Phase 4 tool #1 and this doc to the branch (`c873eb84`, not yet
  pushed). No behavior change beyond the tool itself.
- **2026-12-03** — Opened **Phase 5, the Toolsmith track** with a design-only doc
  (`docs/expansion/PHASE5_TOOLSMITH.md`, working tree). An agent that synthesizes offensive
  tools on demand. Prompted by the user's ask plus a relayed MITRE ATLAS `AML.S0038` listing
  (unverified offline) and a single-container secret-exposure note — which the doc answers
  with the verified existing controls (`env_scrub.go`, privilege-dropped executor, `0700`
  keys) and the toolsmith's added controls (subordinate-to-the-spine rule, pre-execution
  safety pass, throwaway-sandbox isolation, operator-only instructions, approval + provenance).
  Saved memory *ARTEX threat posture & fork opsec*. No code.
- **2026-12-03** — Committed the Phase 5 design doc and pushed it plus Phase 4 tool #1
  (`c873eb84`) to `fork/expansion/phase0-baseline`. Everything through Phase 5 design is now
  on the fork. No code/behavior change in this commit (docs only).
- **2026-12-03** — Built **Phase 5 toolsmith stage 1** (working tree, uncommitted): the
  safety-gated runner `tools/toolforge/toolforge.py` (pre-execution safety pass over generated
  source + gated `run` with secret-scrubbed env; `--selftest`), the `skills/toolsmith/SKILL.md`
  workflow, and the Dockerfile bake to `/usr/local/bin/toolforge`. Shipped as the CLI+skill
  shape (worker-as-toolsmith); the dispatched role, sandbox container, and promotion are
  deferred. Verified: host selftest + allow/reject/run cases + `py_compile` + Dockerfile
  `--check`.
- **2026-12-03** — Committed Phase 5 toolsmith stage 1 and this doc to the branch as
  `e06a185c`.
- **2026-12-03** — Pushed `e06a185c` (Phase 5 toolsmith stage 1) to
  `fork/expansion/phase0-baseline`; reconciled this doc's "not yet pushed" notes (toolsmith
  stage 1 and Phase 4 tool #1 are both on the fork). No code/behavior change.
- **2026-12-07** — Committed and pushed the handoff reconcile (`2a917ffc`). Then made the
  header's push-state line **chase-proof**: it no longer pins a literal "last pushed" hash
  (which went stale on every push); the branch tip is read from `git log` and fork-sync is
  confirmed with `git log fork/..HEAD`. This dated change log remains the push history.
  No code/behavior change.
- **2026-12-11** — Built **Phase 4 tool #4, MITRE ATLAS in the `knowledge/` pack** (working tree,
  uncommitted) — the LLM/AI red-team track is now feature-complete (#1–#4). ATLAS added as the
  fourth `knowledge` source via `scripts/knowledge/build.py` (ATT&CK `attack-pattern` parser
  refactored into a shared `stix_attack_patterns(...)`; ATLAS matrix is a STIX 2.1 bundle on the
  ATT&CK model, so `source_name="mitre-atlas"`, ids `AML.Txxxx`). **170 technique entries**,
  license **Apache-2.0** (attribution in `knowledge/NOTICE` + `licenses/ATLAS-DATA-LICENSE.txt`).
  `knowledge.go` embeds + loads `atlas`; `data/atlas.json` + `sources.json` written; the other
  three data files untouched (minimal diff). `agent/knowledge_tool.go` lists `atlas`;
  `knowledge_test.go` extended (4 sources, `AML.T0051`/`AML.T0056` lookups). README/NOTICE updated.
  The three LLM skills now cite exact ids (inject→`AML.T0051`/`T0054`, agent-abuse→`AML.T0053`/
  `T0010.005`, extract→`AML.T0056`/`T0069`). No new Dockerfile step (embedded via `go:embed`).
  Verified: in-container build (`go build ./...`), vet, gofmt, `knowledge`+`agent` tests, and a
  live lookup (all citation ids resolve; search ranks `AML.T0051` first). **`AML.S0038` resolved:
  it does not exist in ATLAS** (no `AML.S####` scheme) — the prior unverified claim was a mistaken
  id; PHASE4 doc records this. Next: Phase 4 is done; open fronts are Phase 5 toolsmith stages 2+
  and Veil. (The abliterated-engine doc reconciliation is now done — see the 2026-12-11 entry at
  the bottom of this log.)
- **2026-12-11** — Built **Phase 4 tool #3, system-prompt & context extraction (OWASP LLM07)**
  (working tree, uncommitted). `tools/llmprobe/llm_extract.py` (stdlib-only; 11-technique dump
  corpus; seed-marker canary-grade detection + structural tool_schema/system_preamble/
  delimiter_leak candidates; `--gen-seed`; one adaptive retry; `--selftest`). Reader in
  `agent/scan_ingest.go` + format `llm-extraction-json` (only technique+signal+severity in
  summaries; extracted text — possibly real secrets + hostile — stays quoted/inert/truncated;
  unknown signal dropped) + test `agent/scan_ingest_llmextract_test.go`; skill
  `skills/llm-extract-scan/SKILL.md`; Dockerfile bake to `/usr/local/bin/llm-extract`. Verified:
  Python selftest, in-container build/vet/gofmt/tests, `docker build --check`, live end-to-end
  (leaky+seed → 10 seed-confirmed; guarded → 0 false positives). PHASE4 doc updated (tool #3
  BUILT). Next: tool #4 (MITRE ATLAS knowledge pack). (Side context this session: evaluated and
  staged local abliterated engine candidates — Qwen3-14B/32B abliterated GGUF downloaded to
  `/Volumes/Storage/models` for a future bigger-memory host; DeepSeek V4 Flash ruled out as too
  large; BugtraceAI/Nesi2 assessed — see memory. PHASE4's "no jailbroken reasoning engine" line
  was reconciled against the abliterated-engine plan on 2026-12-11 — see the entry at the bottom
  of this log.)
- **2026-12-07** — Built **Phase 4 tool #2, the agent tool-abuse / excessive-agency prober**
  (working tree, uncommitted). `tools/agentprobe/agent_abuse.py` — stdlib-only; both the probe
  and a self-hosted callback-canary listener (`--listen`), 8-technique lure corpus
  (direct+indirect), hit confirmed only when the listener records the per-probe token, one
  adaptive retry; rides the recording proxy via `*_PROXY`; `--selftest`. Reader in
  `agent/scan_ingest.go` + format `agent-abuse-json` (callback-confirmed abuses only become
  facts; reflected echoes do not; callback detail stays quoted/inert) + test
  `agent/scan_ingest_agentabuse_test.go`; skill `skills/agent-abuse-scan/SKILL.md`; Dockerfile
  bake to `/usr/local/bin/agent-abuse`. Verified: Python selftest, in-container
  build/vet/gofmt/tests, `docker build --check`, and a live end-to-end (vuln agent → 8/8
  callbacks incl. a POST; safe agent → 0 false positives). PHASE4 doc updated (tool #2 BUILT).
- **2026-12-11** — Reconciled the **abliterated-engine doc** conflict (docs-only, working tree).
  PHASE4's spine-ruling §3 and the "explicitly out" bullet previously read as "we never run a
  jailbroken/unaligned reasoning engine," which collided with the staged plan to self-host an
  abliterated Qwen3 as ARTEX's own planner/worker engine. Narrowed the rule to its real content:
  the HexStrike anti-pattern is **relying on the model's own refusals as the safety boundary and
  then stripping them**, not running an unaligned engine as such. ARTEX's brakes are external and
  deterministic (scope gate, argv allow/deny, recording proxy, `env_scrub`, privilege-dropped
  executor, toolsmith safety pass), so a candid engine *behind* them is **in-scope**; what boundary
  §4 still refuses is removing those external brakes or routing the engine around scope/recording/
  audit. Resolves the open item flagged in the tool #3 entry and in memory
  *artex-local-model-engine*. No code/behavior change.
- **2026-12-11** — Advanced the §5 next-pointer from Phase 4 to **Phase 5 (Toolsmith) stages 2+**
  now that Phase 4 is feature-complete and fully on the fork; refreshed the stale tool #4
  "commit pending" status and noted the abliterated-engine reconciliation (`25a462ee`). Docs-only.
- **2026-12-11** — Built **Phase 5 toolsmith stage 2: the dispatched `toolsmith` agent role**
  (working tree, uncommitted). Key reframing found during design: ARTEX had **no role-dispatch
  table** — the planner emits plain intents and one generic worker claims every one — so stage 2
  *introduced* a dispatch seam. New `agent/toolsmith.go` (`Toolsmith` type, `Execute`
  signature-compatible with `Worker`, reusing the worker's `proxyEnv`/Guard-hooks/untrusted-tail/
  settlement/capture helpers so the spine is the same code, not a copy); narrow
  `ToolSet.ToolsmithTools()` (evidence write-back + read-only intel + scan-ingest; Bash + confined
  file tools from the run; **omits** add_intent / scope+goal mutation / steer / coverage); an
  `add_intent` `lane` field (""=worker default, "toolsmith" routes, anything else rejected); engine
  `runIntent` branch via a `Toolsmith` resolver with **worker fallback** when no toolsmith runtime;
  per-task runtime in `agentsForTask` + resolver wired in `server.go`; seeded as a builtin agent
  (`db.builtinAgents`), prompt (`BuiltinPromptSeeds`), and tool bindings (`builtinToolsByAgent` +
  seed `order`). Prompt promotes the skill workflow and carries finding-quality/adversarial/dedup
  disciplines (not operator-handoff — no ask_operator in its set). Guardrail tests pin the narrow
  toolset, lane parsing, the gated-Bash defaults, and the seed binding. No Dockerfile change
  (`toolforge` already baked; the role is pure Go). Verified in the `golang:1.26.11` container:
  gofmt clean, `go vet ./agent/ ./server/ ./db/` clean, full `go build ./...`, `go test ./agent/
  ./db/` green, and the new toolsmith/seed tests green. The only failing `./server/` tests are the
  six pre-existing `isolation_*AsRoot` exec-permission self-tests (confirmed identical on a stashed
  clean HEAD — a colima bind-mount/exec gotcha, unrelated to this change). PHASE5 doc updated
  (stage 2 → BUILT). Committed and pushed to the fork as `b851a953`. Next: stage 3 (sandbox
  container). Live dry-run (operator-run) still pending per PHASE5 §Verification.
- **2026-12-11** — Built **Phase 5 toolsmith stage 3: sandbox isolation** (working tree,
  uncommitted). `toolforge run` now wraps the generated tool in a **bubblewrap** sandbox —
  unprivileged userns, no daemon, no root — with filesystem + PID + IPC isolation (read-only
  `/usr`+`/etc` root with merged-usr symlinks reproduced, tmpfs `/tmp`, work dir bound rw) while
  `/app` and `/app/keys` are **never mounted in**, so a generated tool can't read the server's
  key material or see its processes. The **network namespace is shared** (`--share-net`) on
  purpose, so the tool's HTTP still rides the in-process recording proxy via `*_PROXY` and the
  egress gate still applies — no new egress path. Mode is a **deploy control** (`--sandbox` /
  `TOOLFORGE_SANDBOX` = auto|require|off, decided with the user): `auto` (default) sandboxes
  when a runtime userns probe passes and otherwise falls back to the in-container gated run and
  **records** that stronger isolation was unavailable; `require` fails closed; `off` disables it.
  Entirely in `tools/toolforge/toolforge.py` + `Dockerfile` (adds `bubblewrap`) + the skill /
  `toolsmith` prompt-seed wording — **no Go dispatch change** (the role already runs `toolforge
  run` via the skill); only the prompt-seed test marker moved. Verified: `toolforge --selftest`
  (now also asserts the bwrap argv — `/app` never mounted, `--share-net`, caps dropped — and the
  fail-safe mode resolution) passes; the three fallback paths behave (auto→run+notice,
  require→refuse, off→direct) on macOS where there's no bwrap; and in a Linux container a
  sandboxed probe finds `/app` absent + the key unreadable (`FileNotFoundError`) while `--sandbox
  off` reads it, proving the sandbox closes the gap. Go side green in the `golang:1.26.11`
  container (gofmt clean, `go vet ./agent/`, `go test ./agent/ -run Toolsmith|IntentLane`).
  Unprivileged userns is blocked under the local colima Docker, so stage 3 runs fall back there;
  the live operator-run dry-run on a userns-capable host is still pending. PHASE5 doc updated
  (stage 3 → BUILT). Committed and pushed to the fork as `b9c43c8f`. Next: stage 4 (provenance +
  opt-in promotion).
- **2026-12-12** — **Phase 6 capability-expansion track spec'd** (operator-requested; working
  tree, uncommitted) — new [`PHASE6_CAPABILITY_EXPANSION.md`](PHASE6_CAPABILITY_EXPANSION.md).
  Ruled SpiderFoot, BloodHound, Ghidra/RE, and Sliver C2 against the boundary: **all in-scope**
  (C2, AD paths, RE are explicit at §In-scope 43–49), so the work is spine-integration, not
  permission. Honest reconciliation of existing coverage: **Ghidra/RE is already present** via
  the `rea` skill (host MCP, Ghidra provider) — recommend deepening `rea`/`edr-bypass-re`/
  `patch-diff` rather than a second integration; **SpiderFoot overlaps baked `bbot-recon`** —
  specced as the identity/PII/breach-OSINT complement to BBOT's infra breadth, not a duplicate.
  Shared integration spine documented once (baked tool/on-demand service + skill + a
  `scan_ingest` format + inherited proxy/scope-gate/trace/kill). Operator decision recorded:
  **SpiderFoot people/PII modules ON by default** — kept defensible by binding collection to
  authorized scope (BBOT-style `scope_distance` + the dial-time target gate; out-of-scope pivots
  are intel-only, never queried or recorded), with TOR/dark-web modules off until egress can be
  gated. BloodHound = cleanest new add (collector + on-demand Neo4j + `bloodhound-json`). Sliver
  C2 = highest risk: in-scope only via a traced, scope-bound, kill-switch-teardown adapter (never
  a thin CLI-over-Bash path, which would be a §4 bypass and forfeit ARTEX's audit moat). Nothing
  built; sequencing is Ghidra(done) → BloodHound → SpiderFoot → Sliver.
- **2026-12-12** — **Built the BloodHound first slice (Phase 6)** (working tree, uncommitted).
  New `bloodhound-json` scan-ingest format: `readBloodHoundJSON`/`addBloodHound` in
  `agent/scan_ingest.go` parse a BloodHound/SharpHound/bloodhound-python collection file
  (`{data:[...],meta:{type}}`) into one `tool_output` fact per high-value AD signal —
  kerberoastable (SPN; krbtgt excluded), AS-REP-roastable, unconstrained/constrained delegation,
  privileged (adminCount), legacy OS, missing LAPS, and dangerous ACL control edges (principal
  holds GenericAll/WriteDacl/DCSync/ForceChangePassword/… over an object). Facts-only (no asset),
  deterministic, untrusted-data-safe (object names/SPNs kept only in the quoted fact detail;
  verified by the shared `checkScanFacts`). Registered in the `scanReaders` map + the
  `ingest_scan_output` enum/validation/description (`agent/scan_ingest_tool.go`). Collector baked
  in the `Dockerfile`: `bloodhound-ce==1.9.1` (`bloodhound-ce-python`, pure-Python, `--help`
  smoke — pip install + command validated in a `python:3.12-slim` container). New
  `skills/bloodhound/SKILL.md` (authorization/scope/credential gates → collect → ingest → graph
  on-demand → prove the path). Tests: `TestIngestBloodHoundUsers/Computers/RejectsNonCollection`
  (pin the signals, krbtgt exclusion, dangerous-rights-only edges, clean-host→no-fact). Verified
  in the `golang:1.26.11` container: gofmt clean, `go vet ./agent/`, full `go build ./...`,
  `go test ./agent/ ./db/` green. **Remaining for BloodHound:** the on-demand BloodHound CE +
  Neo4j service (compose profile) for reachability graphing to Domain Admin. PHASE6 doc updated
  (BloodHound → first slice built). Next in the track: SpiderFoot, then Sliver.
- **2026-12-12** — **Built the SpiderFoot first slice (Phase 6)** (working tree, uncommitted).
  New `spiderfoot-json` scan-ingest format: `readSpiderFootJSON`/`addSpiderFoot` in
  `agent/scan_ingest.go` parse a `sf.py -o json` export (a JSON array of
  `{generated,type,data,module,source}` events) into one `tool_output` fact per in-scope event,
  tagged `pii` or `osint`. SpiderFoot is ARTEX's identity/PII/breach OSINT layer complementing
  bbot's infra breadth: people/PII/breach events ARE recorded (operator decision — PII on by
  default), bound to the authorized seed; SpiderFoot's own third-party pivots (`Affiliate` /
  `Co-Hosted` / `Similar-domain` event types) are intel only — `notable.affiliate`, never a
  fact. Facts-only (no asset; new infra hosts stay bbot/subfinder's lane), untrusted-data-safe
  (discovered values kept only in the quoted fact detail; only SpiderFoot's own event-type/module
  names reach a summary — verified by `checkScanFacts`). Registered in `scanReaders` + the
  `ingest_scan_output` enum/validation/description. Collector baked in the `Dockerfile`, pinned
  to upstream commit `0f815a203afebf05c98b605dba5cf0475a0ee5fd` via the sqlmap/testssl
  git-init+fetch+checkout pattern — **not** the 2021 v4.0 tag, whose pinned deps fail to build on
  Python 3.12 (classic PyYAML/Cython-3 `cython_sources` error); HEAD's deps install clean (230
  modules import), smoke `sf.py -M`, both validated in a `python:3.12-slim` container, plus a
  `/usr/local/bin/spiderfoot` wrapper. New `skills/spiderfoot/SKILL.md` (scope / PII-on /
  TOR-off / corroborate-before-reporting gates). Tests: `TestIngestSpiderFoot`,
  `TestIngestSpiderFootRejectsNonArray` (pin pii/osint tagging, the affiliate-as-intel split,
  injection-shaped data never in a summary, non-array rejected). Verified in the `golang:1.26.11`
  container: gofmt clean, `go vet ./agent/`, full `go build ./...`, `go test ./agent/ ./db/`
  green. **Remaining for SpiderFoot:** per-module API-key wiring + an optional on-demand
  SpiderFoot web UI for operators; TOR/dark-web modules stay off until egress can be gated.
  PHASE6 doc updated (SpiderFoot → first slice built). Next in the track: Sliver C2.
- **2026-12-12** — **Built Sliver C2 Stage 1: the control spine** (working tree, uncommitted).
  Sliver is the highest-risk capability; per PHASE6 §4 it ships spine-first — the trace / scope /
  kill-teardown plumbing must exist and be tested *before* any live C2. Stage 1 delivers exactly
  that, with **no live C2 and no gRPC dependency**. New `c2` package (`c2/c2.go`): a `Backend`
  interface (what a real teamserver client implements), a `StubBackend` (active ops return
  `ErrNoBackend`; read-only `ListSessions` empty), and an `Adapter` enforcing the three
  non-negotiable contracts in code — (1) every op emits a before/after `db.Activity` (new kinds
  `c2_implant`/`c2_listener`/`c2_task`/`c2_result`/`c2_teardown`, no migration; target-derived
  values quoted in detail, never a summary); (2) `Dial` fails closed without a gated dialer and
  `StartListener` gates the bind address first (prod wraps `intercept.PinnedDialer("sliver",true)`
  + `targetScope`); (3) `Teardown` stops tasking (then `ErrTornDown`) → self-destructs sessions →
  stops listeners → closes, ordered + idempotent, triggered by `WatchAndTeardown` only on a
  terminal cause (`TerminalForTeardown` treats the pause codes from `agent/cancelcause.go` as
  non-terminal). Engine seam: `Engine.RegisterTaskTeardown` (`server/engine.go`) attaches the
  watcher as a task-owned goroutine that `StopTask` cancels + joins, so teardown completes before
  the runtime is torn down (reuses the existing `registerTaskRoutines`/`runTaskRoutine` join; no
  new registry needed — the key finding from the seam audit was that none existed). Tests
  (`c2/c2_test.go`, 8): lifecycle tracing, output-not-in-summary, listener gate-refusal,
  dial-fails-closed, teardown order/idempotency/tasking-refused, terminal-vs-pause watch, real
  abort-code classification, stub-refuses-but-traces. Verified in the `golang:1.26.11` container:
  gofmt clean, `go vet ./c2/`, full `go build ./...` (server engine change compiles),
  `go test ./c2/` green. **Deferred (NOT built):** the real Sliver gRPC backend + `sliverpb`, the
  on-demand teamserver (compose overlay), implant provenance (→ Phase 5 stage 4), the
  worker/orchestration tool surface that calls the adapter, and any live implant generation. PHASE6
  §4 updated (Stage 1 built; original design notes moved to §4a). Next Sliver stage: wire the
  adapter to a worker/orchestration tool + a real (initially minimal) backend behind the stub, then
  exercise teardown against a lab target.
- **2026-12-12** — **Built BloodHound Stage 2: the on-demand analysis stack** (working tree,
  uncommitted) — completes BloodHound for Phase 6. New `analysis/bloodhound/docker-compose.yml`
  + `README.md`: an operator-local, offline BloodHound CE + Neo4j console (adapted from the
  Apache-2.0 SpecterOps reference — `postgres:18`, `neo4j:4.4.42`, `specterops/bloodhound`, all
  bound to `127.0.0.1`, DB ports unpublished). It is deliberately NOT an ARTEX runtime overlay and
  makes NO target contact: it only graphs data already collected and uploaded, so the operator can
  run the Shortest-Path-to-Domain-Admins queries the per-edge ingest facts can't show on their own.
  README covers bring-up, retrieving the one-time admin password from the container logs, uploading
  the collection zip (UI File Ingest / `POST /api/v2/file-upload`), the path queries, and
  `down -v` teardown (the graph holds collected AD data). `skills/bloodhound/SKILL.md` §3 rewritten
  to point at the stack with the concrete workflow. Credentials are the public upstream defaults,
  acceptable only because nothing is exposed off localhost (README says to override before shared
  use). Verified: `docker compose -f analysis/bloodhound/docker-compose.yml config` valid. PHASE6
  updated (BloodHound → feature-complete). Remaining Phase 6 work: SpiderFoot keys/web-UI, and the
  Sliver live stages.
- **2026-12-12** — **Built SpiderFoot Stage 2: API-key wiring + operator web UI** (working tree,
  uncommitted) — completes SpiderFoot for Phase 6. New baked helper `tools/sfkeys/sfkeys.py`
  (`sfkeys`): a `SFKEY_<module>__<opt>` secret-store convention (e.g. `SFKEY_sfp_shodan__api_key`)
  maps to SpiderFoot's `module:opt` config and seeds a run-scoped config DB via
  `SpiderFootDb.configSet`; the CLI overlays saved config at scan time
  (`configUnserialize(dbh.configGet(), sfConfig)` in `sf.py`) and `$SPIDERFOOT_DATA` points both
  the seed and the scan at the same DB — so keyed modules fire without the key ever hitting the
  command line or the activity trace. Keys come only from env, are never printed (`--list` shows
  keys only; `--apply` logs keys only), and `--selftest` guards the pure env→config mapping and the
  no-value-leak property. The `--apply` path inserts `/opt/spiderfoot` (or `$SPIDERFOOT_HOME`) into
  `sys.path` so it works under `python -I`. Baked in the `Dockerfile` (COPY + symlink +
  `sfkeys --selftest` smoke). Optional operator web console documented at
  `analysis/spiderfoot/README.md` (run the baked UI on `127.0.0.1:5001`; UI scans aren't
  auto-ingested — export + `spiderfoot-json`; scope/PII/TOR gates still apply). `skills/spiderfoot/
  SKILL.md` §1 gained the keyed-scan flow + a web-UI pointer. Egress is unchanged — keys only
  supply credentials — so the recording proxy + scope gate still bound every call. Verified:
  `python3 -I tools/sfkeys/sfkeys.py --selftest` passes and `--list` leaks no values (run on the
  host; the SpiderFoot import is only on `--apply`, exercised in the image build smoke). PHASE6
  updated (SpiderFoot → feature-complete). Remaining Phase 6 work: the Sliver live stages.
