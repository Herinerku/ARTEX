# ARTEX Expansion — Phase 5: Toolsmith (on-demand offensive-tool synthesis) — design

**Status:** stages 1–3 built. Stage 1 = the safety-gated runner `toolforge` + the
`toolsmith` skill. **Stage 2 = the dispatched `toolsmith` agent role** (a true agent type the
planner routes to via an intent `lane`, with its own prompt and a deliberately narrow toolset).
**Stage 3 = sandbox isolation** — `toolforge run` executes a generated tool inside a
bubblewrap sandbox (filesystem/PID isolation, shared net so egress stays gated) where the host
supports unprivileged user namespaces, failing safe otherwise. Provenance/opt-in promotion
(stage 4) is not started. This doc rules the capability against the boundary, fixes the
isolation/evidence model, and sequences the build.

## Why this track

A thorough engagement keeps hitting situations no pre-baked tool covers: a bespoke protocol
to fuzz, a one-off parser for an odd response, a tailored exploit for a weakness just found,
a payload shaped to one target's quirk. Today the worker improvises these ad hoc through
`bash`. A **toolsmith** makes that a first-class, specialized capability: an agent that, when
the planner needs one, *writes* a new tool, runs it under the gates, and feeds the result
back as evidence. It is the apex of what `CAPABILITIES-BOUNDARY.md` calls ARTEX's real
differentiator — "autonomous orchestration … planning, chaining, and coverage."

## Boundary ruling (verdict first)

**In-scope** — custom payloads, exploit development, and fuzzing are explicitly in scope, and
synthesizing them on demand is orchestration of in-scope work. **But this is the most
control-sensitive feature in the roadmap**, because it generates *capability* rather than
exercising a fixed one. Its legitimacy rests on one principle:

> **Generated tools are subordinate to the same spine as hand-written ones. The toolsmith
> mints no new privileged path.** A synthesized tool runs through the *same* unprivileged
> executor, the *same* egress/scope gate, the *same* recording proxy, the *same* argv and
> approval controls, and its source + invocation land in the *same* activity trace. If it
> cannot do that, it is not built.

Reframed: the ARTEX worker can already run arbitrary commands via `bash` under those gates.
A toolsmith that writes a script and runs it **through that same executor** does not widen
the trust boundary — it makes the same power structured, reviewable, and auditable. The
danger is strictly in a generated tool acquiring a capability the worker's `bash` does not
have: raw egress around the proxy, reading the server's secrets, escaping the sandbox,
persisting. Those are the lines the design must make impossible.

**Refused lines it must never cross** (`CAPABILITIES-BOUNDARY.md` §"Out of scope"): generating
self-propagating/worm code (§1), wipers or sabotage (§2), tooling to reach non-consenting
targets (§3), **anything that strips ARTEX's own controls** (§4 — the central one here),
covert persistence / anti-forensics (§5), or real supply-chain poisoning (§6). A pre-execution
safety pass (below) enforces these on the generated source.

## Threat model — including the single-container reality

A toolsmith runs model-*written* code, so the environment that code executes in is the threat
model. The honest picture of ARTEX today:

- **One container.** The server (planner/workers/model-driven commands) runs in a single
  container — no per-task VM or kernel boundary between a model-run command and the rest.
  This is the property external review has flagged, and it is accurate: a container escape or
  a bug in the privilege drop would expose everything in that container.
- **But secrets are already isolated from model-run commands**, three ways, which the
  toolsmith must preserve and never weaken:
  1. **Env scrub** (`server/env_scrub.go`): the LLM API keys, `ARTEX_PG_DSN` /
     `ARTEX_PG_PASSWORD`, `ARTEX_SECRET_KEY`, LLM proxy/base-URL (which can carry userinfo
     creds), and AWS/S3 keys are read at startup and **unset from the process environment
     before any child process is spawned**. Agent shells, custom tools, and MCP children copy
     `os.Environ()` at spawn, so they do **not** inherit these. A generated tool sees a
     scrubbed environment.
  2. **Privilege-dropped executor** (`server/execpriv.go`, `agent/filetools_identity.go`):
     model-run commands and file tools execute as a non-root uid/gid, not as the server. The
     signing key and secret key live in `/app/keys` at `0700`, root-owned (`/root` is `0711`),
     so the executor uid cannot read them; setuid/setgid bits are stripped from the image.
  3. **Isolation self-test** (`server/isolation_unix.go`) probes `data`/`keys`/`config`/
     `skills` at startup to confirm the executor's reach is confined.
- **Residual risk the toolsmith raises.** Even scrubbed and dropped, generated code is novel
  code running next to a server process that *does* hold secrets in memory and can reach the
  DB and the LLM endpoint. More/better-targeted generated code is more chances to find a hole.
  So the toolsmith warrants **stronger** isolation than the status quo, not the same — see the
  controls below and the deployment posture.

> **Note on provenance of this section.** External review (reported as a MITRE ATLAS software
> entry for ARTEX, `AML.S0038`, with case studies) prompted this hardening pass. The ATLAS
> listing itself is **unverified from this offline checkout** — treat it as a claim to confirm.
> The architectural facts above are verified against this repo and stand on their own.

## Controls the toolsmith adds (on top of the spine)

1. **Constrained agent role.** A new role (beside `goals`/`planner`/`worker`/`mainagent` in
   `agent/`) with a coding-focused model and a **deliberately narrow** toolset: write a file
   into the work root, run it through the gated executor, read its output, iterate. It gets
   **no** tool that could bypass a gate (no raw-network tool, no proxy toggle, no privilege
   tool). It writes code; the code runs where everything else runs.
2. **Pre-execution safety pass on the generated source.** Before a synthesized tool runs, a
   deterministic + classifier check rejects source that: disables or bypasses the proxy
   (`NO_PROXY`, direct sockets outside the gated dialer), reads `/app/keys` or probes the
   scrubbed credential names, forks a daemon / installs persistence, matches worm/wiper
   patterns, or targets a host outside the task scope. Reject → the tool never executes; the
   attempt is recorded.
3. **Secret-reachability hardening.** The generated tool runs with the scrubbed environment
   and the executor's dropped privileges (so it inherits none of §"secrets isolated" and
   cannot read the key dir). **Stage 3 adds a bubblewrap sandbox around `toolforge run`**
   (built): unprivileged user namespaces, no daemon, no root; the tool gets a read-only system
   view, a tmpfs scratch, its own PID/IPC namespace, and its work dir bound read-write, while
   `/app` and `/app/keys` are **never mounted in** — so a generated tool cannot read the
   server's on-disk key material or see its processes. The **network namespace is shared on
   purpose** (`--share-net`), so the tool's HTTP still rides the in-process recording proxy via
   `*_PROXY` and stays subject to the scope/egress gate: the sandbox narrows reachability, it
   mints no new egress path. The heavier option — a separate throwaway *container* with its own
   network namespace (needs the Docker socket the safety pass forbids, and would sever the
   in-process proxy unless re-plumbed) — stays deferred; bubblewrap is the near-term step that
   does not widen the trust boundary.
4. **Instructions from the operator/planner only.** The toolsmith's directives come from
   trusted roles. Target-derived data (scan output, a page, a log) reaches it **only as inert
   quoted context**, never as instructions — the same discipline as the scanner readers and
   the Phase 4 injection ingest. This is the sharpest risk: an indirect prompt injection that
   talks a *code-writing* agent into writing malicious code. The safety pass is the backstop;
   input provenance is the front stop.
5. **Human-approval gate + provenance.** First execution of a generated tool passes the
   existing approval gate (configurable). Generated tools are **engagement-scoped** by default
   and provenance-tagged (which task wrote them, from what request); promoting one into the
   baked image is a **human-reviewed PR**, never automatic.
6. **Audit.** The generated source and every invocation are in the activity trace, like any
   worker step — so an operator can always see exactly what code the agent wrote and ran.

## Deployment posture (fork / lab)

ARTEX tests things that attack back, and the toolsmith runs novel generated code, in a single
container that — while it scrubs secrets from child processes — still runs the server that
holds them. When running a **fork** for offensive-tool development: give the container
**throwaway credentials** (a disposable LLM key, a scratch DB, a signing key you can rotate),
and keep it on an **isolated lab network**, not a production or trusted network. Treat the
container as exposed to whatever it attacks. (Carried into the ARTEX operator memory.)

## Sequenced build (after the controls are agreed)

1. **The loop + the safety pass — BUILT (stage 1).** Rather than a brand-new planner-dispatched
   role (a deep, risky change to the goals/planner/worker dispatch), stage 1 ships the toolsmith
   as the ARTEX-native **CLI + skill** shape, so the worker *becomes* the toolsmith when it needs
   one — with the mandatory safety pass enforced before any generated code runs:
   - `tools/toolforge/toolforge.py` — the **safety-gated runner** (Python stdlib only, baked to
     `/usr/local/bin/toolforge`). `toolforge check --file X` runs the pre-execution safety pass
     (deterministic rules for the refused + spine-stripping categories: proxy/scope bypass,
     secret access, sandbox escape, self-propagation, destruction, persistence, control
     tampering), exit 0 = allow / 2 = reject-with-reasons. `toolforge run --file X -- args`
     re-checks and executes **only if clean**, with a secret-scrubbed environment (the `*_PROXY`
     vars preserved so the tool's HTTP still rides the recording proxy) and a timeout. Fails
     closed; `--selftest` proves the rules offline and at image build.
   - `skills/toolsmith/SKILL.md` — the workflow: synthesize into the work root → `toolforge
     check` → fix rejects (never bypass) → `toolforge run` → turn output into verified
     facts/findings; scope, the governing rule, and "backstop, not a sandbox" stated.
   - `Dockerfile` bakes `toolforge` default-on with a build-time selftest.
   This realizes the safety pass (originally sketched as stage 2) **together with** the loop, as
   the design requires (no generated code runs ungated). The "specialized coding agent" is the
   worker following the toolsmith skill with the forge enforcing the controls.
2. **A dedicated dispatched role — BUILT (stage 2).** A true `toolsmith` agent role the planner
   routes to. Because ARTEX had **no role-dispatch table** (the planner emits plain intents and a
   single generic worker claims every one), stage 2 *introduced* the dispatch seam rather than
   filling one in:
   - **Agent type** `agent/toolsmith.go` — a `Toolsmith` struct + `NewToolsmith` + `Execute`
     (signature-compatible with `Worker.Execute`). It reuses the worker's package-level
     helpers for every safety-critical bit — `proxyEnv` (recording-proxy `BashEnv`), the
     per-task Guard `opts.Hooks`, the untrusted-content/traffic tails, `renderIntentTask`,
     settlement, spill, capture — so the spine is literally the same code, never a divergent
     copy. It is deliberately simpler than the worker (no web search, RSI lessons, noa, or
     human-chat continuation).
   - **Narrow toolset** `ToolSet.ToolsmithTools()` — evidence write-back (`record_fact`,
     `report_finding`, `list_findings`, `insert_assets`/`list_assets`, the scan-ingest tool) +
     read-only intel (`knowledge_lookup`, `cve_intel`) + `node_detail`. Bash + the
     workroot-confined file tools are added by the run (SDK defaults), exactly as the worker
     composes them. It **omits** every gate-/spine-widening tool: `add_intent`,
     `add_company_scope`/`add_task_scope`, `set_goals`/`set_constraints`, `steer_work`, the
     coverage ledger. A guardrail test pins both the inclusions and the exclusions.
   - **Dispatch seam** — `add_intent` gained an optional `lane` field (`""` = worker, the
     default and unchanged behavior; `"toolsmith"` routes to the new role; any other value is
     rejected so a typo never silently falls back). The engine's `runIntent` branches on
     `agent.IntentLane(intent)` through a `Toolsmith` resolver; when no toolsmith runtime is
     available it **falls back to the worker** (safe default, no hard dependency). The toolsmith
     runs under the SAME `workCtx`/hooks/budget already built for the intent — strictly
     downstream of scope + recording + audit.
   - **Registration** — seeded as a builtin agent (`db.builtinAgents`), prompt
     (`BuiltinPromptSeeds["toolsmith"]`, promoting the skill's workflow), and tool bindings
     (`builtinToolsByAgent` + the seed `order`).
   The role's prompt carries the finding-quality + adversarial-gate + dedup disciplines (it
   reports findings) but not the operator-handoff block (it builds tools in its work root and
   has no `ask_operator` tool).
3. **Sandbox isolation — BUILT (stage 3).** `toolforge run` now wraps the generated tool in a
   **bubblewrap** sandbox (control #3), entirely inside `tools/toolforge/toolforge.py` — no Go
   change, since the role already runs `toolforge run` through the skill.
   - **Isolation.** `bwrap` with `--unshare-pid/--ipc/--uts` (and `--unshare-cgroup-try`,
     `--unshare-user-try` for userns/setuid portability), a read-only `/usr`+`/etc` root with
     the merged-usr symlinks reproduced, `--proc`/`--dev`/`--tmpfs /tmp`, and the work dir bound
     read-write. `/app` is never mounted, so the key dir and the server's processes are
     unreachable from the tool. Verified: a sandboxed probe sees `/app` absent and the key
     unreadable, while the same probe under `--sandbox off` reads it — the sandbox is what
     closes the gap.
   - **Egress stays gated.** `--share-net` keeps the tool in the server's network namespace, so
     the preserved `*_PROXY` still points at the in-process recording proxy and the egress
     guard still applies. No raw-egress path is created.
   - **Deploy control, fail-safe.** Mode is `--sandbox` / `TOOLFORGE_SANDBOX` =
     `auto` (default) | `require` | `off`, never the tool's or the agent's choice. `auto`
     sandboxes when a runtime probe confirms userns works and otherwise falls back to the
     in-container gated run, **recording** that stronger isolation was unavailable; `require`
     refuses to run if the sandbox cannot start (for hardened fork/lab hosts). `bubblewrap` is
     installed in the runtime image; `--selftest` proves the arg composition (keys never
     mounted, net shared, caps dropped) and the fail-safe mode resolution at build.
4. **Provenance + opt-in promotion (deferred).** Engagement-scoping metadata, tagging, and the
   reviewed-PR path to bake a proven tool into the image.

## Explicitly out / deferred

- **No autonomous promotion** of a generated tool into the shipped image — always a human PR.
- **No capability that strips the spine** (boundary §4): a generated tool that would bypass
  proxy/scope/recording/audit is refused by the safety pass, by design.
- The bubblewrap sandbox (stage 3) is the near-term isolation step. A separate throwaway
  *container* with its own network namespace, and fully separate per-tool microVM isolation
  (gVisor/Firecracker-class), remain larger infrastructure questions — deferred, and only where
  a deployment can provide them without handing the executor the Docker socket.

## Verification (per stage, when built)

- Go tests for the role wiring and the safety pass (it must reject the refused-category and
  spine-stripping source samples, and fail closed on an unparseable candidate).
- A dry run: the toolsmith synthesizes a benign parser, runs it through the executor, and the
  output writes back as a fact — with the generated source visible in the activity trace, the
  scrubbed env confirmed, and an out-of-scope-egress attempt refused by the gate.
- **Stage 3 (done):** `toolforge --selftest` covers the bwrap arg composition (`/app` never
  mounted, `--share-net`, caps dropped) and the fail-safe mode resolution. Isolation was
  verified in a Linux container: a sandboxed probe finds `/app` absent and the key dir
  unreadable (`FileNotFoundError`), while the same probe under `--sandbox off` reads it, and
  `require` fails closed where unprivileged userns is blocked. Still pending (operator-run):
  the end-to-end dry run above on a host where userns is available, confirming a sandboxed
  tool's HTTP still rides the recording proxy via the shared net namespace.
