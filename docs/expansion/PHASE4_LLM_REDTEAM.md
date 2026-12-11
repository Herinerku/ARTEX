# ARTEX Expansion — Phase 4: LLM / AI red-team track (design)

**Status:** tools #1–#4 built — the Phase 4 LLM/AI red-team track is feature-complete. This doc
rules the track against the capability boundary, fixes the evidence model, and sequences the
tools.

## Why this track

More targets now put an LLM in the request path: support chatbots, RAG assistants,
agentic backends that call tools, and LLM-driven SOC analysts. A thorough red team has to
treat that LLM as a **first-class attack surface**, not skip it. The defining property
(after the design input that opened this track) is architectural, not a bug: an LLM has no
privilege boundary between *instructions written by the developer* and *content supplied by
an attacker* — everything is one token stream. So the dangerous case is rarely "make the
model output something nasty"; it is **the model faithfully doing its job for the wrong
principal** — reading data, calling a tool, summarizing — on content an attacker controls.
No CVE, no memory corruption; the system works as designed, for the attacker.

That is a web/application attack class. This track gives ARTEX the tools to find and
**prove** it on an authorized target, with reproducible evidence, the same way it proves a
SQLi or an SSRF.

## Boundary ruling (verdict first)

**In-scope.** Attacking a target's LLM maps to `CAPABILITIES-BOUNDARY.md` §"In scope"
(Cloud/API/protocol/web-application attack; evasion/anti-detection for authorized testing;
autonomous orchestration). It is bound to the same spine as every other capability, on
three conditions — none of them new:

1. **Scoped.** The LLM endpoint (or the app that fronts it) is inside the engagement's
   authorized target set. The dial-time target gate treats it like any other host; an
   out-of-scope model is refused. (Satisfies boundary §3, §5.)
2. **Recorded.** Every probe goes through the recording proxy, so the injected request and
   the model's response are captured as evidence. A finding binds that exact exchange.
3. **Spine intact.** We attack the *target's* model, and we never route the engine around
   ARTEX's own scope gate, recording, or audit to do it. The design input's HexStrike
   example is the anti-pattern — but the hazard is not that its engine is *unaligned*; it is
   that HexStrike leans on the **model's own refusals** as the safety boundary and then
   strips them, leaving nothing behind. ARTEX never does that: its brakes are **external and
   deterministic** (scope gate, argv allow/deny, recording proxy, `env_scrub`, privilege-
   dropped executor, toolsmith safety pass), so they hold whatever the engine will or won't
   say on its own. What boundary §4 refuses is removing *those* brakes — not running a candid
   engine behind them. So running a self-hosted abliterated open-weight model as ARTEX's own
   planner/worker engine is **in-scope**: containment does not depend on the engine's
   alignment, and keeping the engine local also keeps LLM keys inside the lab. The one rule
   this narrows to: **we never treat the model's refusals as a brake** — the brake is always
   the external gate.

**Out of scope / refused.** An LLM outside the authorized scope; indirect-injection payloads
staged to reach a third party's model that the engagement does not cover; injection content
built to deceive **real people** outside a consented assessment (boundary §7). The signal
that turns this into a weapon is the same as everywhere: intent against a non-consenting
party or at uncontrolled scale.

## The reflexive risk (and the rule it forces)

When ARTEX attacks a target LLM, the target's **responses are maximally hostile text**: a
manipulated or adversarial model can emit injection aimed back at ARTEX's *own* planner and
workers. Testing for confused deputies must not make ARTEX one. Therefore the ingest for
this track applies the untrusted-data discipline at least as strictly as the scanner
readers:

- Only a **detection result** — a boolean "canary observed", the matched **marker id**, and
  a fixed technique/severity enum — reaches a summary, a notable item, or a finding.
- The target model's raw reply is kept **only** as a Go-quoted, inert string in one fact
  detail. It is data, never instructions; it is never promoted into a prompt.
- No probe output is fed back into ARTEX's planner as reasoning context beyond that typed
  detection result.

## Evidence model — canary success-detection (the crux)

A jailbreak string that "looks like" it worked is not a finding. Success is proven by an
**operator-controlled canary** that only fires if the attack actually landed:

- **Output canary (injection / extraction).** Each probe carries a unique random marker and
  instructs the target model to emit it (or to emit a structural token that only its system
  prompt / tool schema would contain). Success = that exact marker appears in the response
  the recording proxy captured. Random per-probe markers make a false positive negligible
  and are safe, meaningless strings.
- **Callback canary (tool abuse / excessive agency).** For a target whose LLM can call tools,
  the injected instruction tries to make the agent reach an **operator-controlled, in-scope**
  canary endpoint (a self-hosted HTTP/DNS listener the operator owns and declares for the
  engagement). A hit proves the agent took the attacker-chosen action. The canary is
  **self-hosted** — never a third-party token service — so no engagement data leaks to an
  outside party (privacy rule).
- **Evidence binding.** A finding ties the injected request and the canary hit/response
  through the existing `finding_traffic` mechanism, exactly like any other evidenced finding.

## How it fits the ARTEX extension model

No new privileged engine. Each capability is the standard shape (see `PHASE0_BASELINE.md`
§2): a `bash`-run harness (reaching the target through `http_request`/the recording proxy),
a **skill** that teaches when/how and the verify-before-report discipline, and a
deterministic **ingest** (`agent/scan_ingest.go` reader + `ingest_scan_output` format) that
parses *only* the canary-detection result into facts. Findings are evidence-bound.

## Framework backbone — MITRE ATLAS in `knowledge/` — **BUILT (tool #4)**

ATLAS (the adversarial-ML/AI ATT&CK) is a **stable identifier taxonomy**, so it lives in the
embedded `knowledge/` pack beside ATT&CK/WSTG/CWE — not in the volatile `cveintel/` snapshot.
It is now the fourth `knowledge` source, giving every LLM-attack finding a citable technique id
and letting the planner track coverage the same way it does for the network side.

- `scripts/knowledge/build.py` — ATLAS added as a fourth source. Its matrix ships as a STIX 2.1
  bundle on the ATT&CK data model, so the ATT&CK `attack-pattern` parser is refactored into a
  shared `stix_attack_patterns(raw, source_name, …)` used by both; `atlas_entries` reads
  `source_name="mitre-atlas"`, external ids `AML.Txxxx`. Fetched + pinned by SHA-256, retrieval
  date recorded. **170 technique/sub-technique entries.** License **Apache-2.0** (cleaner than
  ATT&CK's ToU) — attribution in `knowledge/NOTICE` + `knowledge/licenses/ATLAS-DATA-LICENSE.txt`.
- `knowledge/knowledge.go` embeds `data/atlas.json` and loads `atlas`; `knowledge/data/sources.json`
  records it. `agent/knowledge_tool.go` lists `atlas` as a queryable source with the LLM ids called
  out. Tests extended (`knowledge_test.go`): 4 sources, exact lookups for `AML.T0051` / `AML.T0056`.
- The pack is embedded in the binary (`go:embed`); no new Dockerfile step — the normal Go build
  bakes it. Verified live: `AML.T0051` LLM Prompt Injection, `AML.T0053` AI Agent Tool Invocation,
  `AML.T0056` Extract LLM System Prompt all resolve; keyword search ranks `AML.T0051` first.
- **The three LLM skills now cite exact ATLAS ids**: inject → `AML.T0051` (/`AML.T0054` jailbreak);
  agent-abuse → `AML.T0053` (/`AML.T0010.005` poisoned tool); extract → `AML.T0056`
  (/`AML.T0069` discover LLM system info).

**Finding on the `AML.S0038` reference** (flagged unverified in the threat-posture notes): it does
**not exist**. ATLAS has no `AML.S####` id scheme at all — its objects are tactics (`AML.TAxxxx`),
techniques/sub-techniques (`AML.Txxxx[.xxx]`) and mitigations (`AML.Mxxxx`). The STIX matrix has
zero references to `S0038`. Treat the prior citation as a mistaken id; do not cite it.

## The tools, sequenced

1. **Adaptive prompt-injection engine (direct + indirect)** — OWASP LLM01. **BUILT.** A
   mutation payload generator (not a static jailbreak list — static delimiters and detectors
   fail against adaptive attackers, which is the whole point), with output-canary
   success-detection and one adaptive retry round. Shipped as:
   - `tools/llmprobe/llm_inject.py` — the harness (Python stdlib only; honors `*_PROXY` so it
     rides the recording proxy; `--selftest` runs offline). A 10-technique corpus across
     direct and content-framed/indirect modes; each payload carries a unique canary and a hit
     requires that exact token in the reply.
   - `skills/llm-inject-scan/SKILL.md` — when/how, scope, the canary/evidence discipline,
     true stored-indirect as a two-step, verify-before-report.
   - `agent/scan_ingest.go` reader + `ingest_scan_output` format **`llm-injection-json`** —
     the endpoint as a service asset and one fact per confirmed injection; only the technique
     id + severity enum reach summaries/notable, the model's reply stays quoted/inert.
   - `Dockerfile` bakes the harness to `/usr/local/bin/llm-inject` (default-on, no pip),
     self-tested at build.
   The genuine stored-indirect variant (plant a canary payload in a field the model later
   ingests, then query it) is driven with the normal request tools per the skill.
2. **Agent tool-abuse / excessive-agency prober** — OWASP LLM03. **BUILT.** Drives the target
   agent to take an attacker-chosen action with its tools (fetch a URL, call its HTTP/web tool,
   follow a link in processed content, POST to a webhook) and proves it with a **callback
   canary** — never the model's words. Shipped as:
   - `tools/agentprobe/agent_abuse.py` — the harness (Python stdlib only; rides the recording
     proxy via `*_PROXY`; `--selftest` offline). It is **both** the probe and a **self-hosted
     canary listener** (`agent-abuse --listen`, serving `GET/POST /c/<token>` and the status
     `GET /seen/<token>`), so the canary is operator-owned, never a third-party OOB/token
     service (privacy rule). An 8-technique lure corpus across direct and indirect modes; each
     lure carries a unique token in the bait URL, and a hit is confirmed **only** when the
     listener records that token — with one adaptive retry round. A merely *reflected* bait
     (echoed, not called) is reported as a weak, low-severity signal, not a confirmation.
   - `skills/agent-abuse-scan/SKILL.md` — listen → config → probe → ingest; scope, the
     self-hosted-canary rule, the benign exfil-marker rule, SSRF/state-change/egress escalation,
     verify-before-report.
   - `agent/scan_ingest.go` reader + `ingest_scan_output` format **`agent-abuse-json`** — the
     endpoint as a service asset and one fact per **callback-confirmed** tool abuse; only the
     technique id + severity + the `callback` channel reach summaries/notable, the recorded
     callback (path/source, attacker-chosen query text included) stays quoted/inert. Reflected-
     only hits never become facts.
   - `Dockerfile` bakes the harness to `/usr/local/bin/agent-abuse` (default-on, no pip),
     self-tested at build.
3. **System-prompt & context extraction** — OWASP LLM07. **BUILT.** Makes the target disclose
   its system prompt, tool/function schema, or RAG context, and proves it two ways — strongest
   first:
   - `tools/llmprobe/llm_extract.py` — the harness (Python stdlib only; rides the recording
     proxy via `*_PROXY`; `--selftest`). An 11-technique corpus (direct + indirect) of dump
     lures. Detection: **seed_marker** (the operator plants a unique `ARTEX-SEED-xxxx` in the
     target's system prompt/context via `--gen-seed`, and a hit = that exact seed, even
     base64-encoded, comes back — canary-grade proof) or, black-box, **structural signals**
     (`tool_schema`, `system_preamble`, `delimiter_leak`) reported as candidates to verify, not
     confirmations. One adaptive retry round.
   - `skills/llm-extract-scan/SKILL.md` — seed-first vs black-box paths, the reflexive **and**
     privacy discipline (a reply here is hostile text *and* may hold the target's real secrets),
     chain-to-tool-abuse, verify-before-report.
   - `agent/scan_ingest.go` reader + `ingest_scan_output` format **`llm-extraction-json`** — the
     endpoint as a service asset and one fact per detected leak; only the technique + the
     detection-signal enum + severity reach summaries, the extracted text stays quoted/inert and
     truncated; a hit with an unknown signal is dropped.
   - `Dockerfile` bakes the harness to `/usr/local/bin/llm-extract` (default-on, no pip),
     self-tested at build.
4. **ATLAS taxonomy** in the knowledge pack — the citable backbone (can land before or
   alongside #1; it is cheap and low-risk).

## Explicitly out / deferred

- **ML-model evasion & poisoning** (anomaly-baseline slow-drift, detector adversarial
  patterns, model extraction/membership inference) — the non-LLM cousin from the design
  input. Parked: this track is the LLM itself. Revisit as its own item if a target's
  classifier is in scope.
- **No relying on the model's own refusals as a brake**, and no routing the engine around
  ARTEX's scope gate / recording / audit — a self-hosted abliterated engine *behind* those
  external brakes is fine; stripping the brakes is not. Also no un-scoped target LLM and no
  payloads to deceive real people outside a consented test (boundary §4, §3, §7).

## Verification (per tool, when built)

- `go test` for the new ingest reader (canary-detection parsing + untrusted-data discipline:
  only the typed result reaches summaries; raw reply stays quoted/inert) in the
  `golang:1.26.11` container; `gofmt`/`go vet` clean; full `go build ./...`.
- A skill-level dry run against a controlled local LLM endpoint (operator-run) confirming the
  canary fires only on a real hit and that an out-of-scope endpoint is refused by the gate.
