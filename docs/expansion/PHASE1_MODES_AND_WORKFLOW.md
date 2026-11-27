# ARTEX Phase 1 — Operational Modes (§9) + Release-Security Workflow (§10)

**Date:** 2026-11-27
**Status:** Implemented as a policy orchestration layer (`scripts/policy/`). Native-engine follow-ons listed at the end.
**Builds on:** [PHASE0_BASELINE.md](PHASE0_BASELINE.md)

## Why

The expansion blueprint asks for three operational **modes** (§9 — Research / Assessment / Laboratory) and a staged **release-security workflow** (§10 — PR → staging → deep-audit). ARTEX has no `RunMode` or pipeline primitive, but Phase 0 found it already has every *guardrail* a mode needs. This phase composes those existing controls into named postures and a staged pipeline, without changing the Go engine — the project's own sanctioned extension path, and the only one buildable without a Go toolchain on the current host.

The proving ground is ONYX (the PLTS.AI engagement): its hand-built task — `target_gate` off, an exact-domain allow-whitelist, nondisruptive constraints — ran autonomously and touched **0 out-of-scope assets**. Assessment mode reproduces that configuration from one command.

## What a "mode" is

A mode is a preset (`scripts/policy/modes.json`) that fills a single `POST /api/tasks` body plus post-create deny-constraints. It composes ARTEX's existing per-task controls:

| Control | ARTEX primitive | Enforcement |
| --- | --- | --- |
| Scope | task `intercept_rules` — `action:"allow"`, `kind:"exact_domain"`, one per host | **Hard** — an asset must match an allow rule to be tested (proven on ONYX) |
| Target execution | `target_gate` (bool) | **Hard** — per-target human approval at the network gate |
| Intensity / behavior | `task_constraints` (deny text) + the `operational-modes` skill | **Soft** — highest-priority prompt block the planner/worker self-check against |

### The three modes

| Mode | `target_gate` | allow-whitelist | constraints | recommended noise | hard guarantee |
| --- | --- | --- | --- | --- | --- |
| **Research** | on | none | no live execution; intel/passive only | quiet | target gate blocks every host; the layer approves none → no autonomous network reach |
| **Assessment** | off | exact_domain per scoped host | nondisruptive; no exploitation/injection/fuzzing/state-change | balanced | only scoped hosts testable (ONYX: 0 out-of-scope) |
| **Laboratory** | on | exact_domain per lab host | exploitation permitted inside the lab | aggressive | gate + allow-list confine to the lab host; risky argv can require operator approval |

> **Refinement vs. the plan:** Assessment keeps `target_gate` **off** because the allow-whitelist alone enforced scope on ONYX and let it run autonomously; turning the gate on would prompt for approval on every target. Research and Laboratory use the gate deliberately (to withhold, or to require approval). The CLI only ever tightens posture — `modes.build_task_body` refuses to emit a body that disables a gate or that scopes an "allow"-mode with no whitelist.

### Honest limits (today)

These levers are **process-global** in ARTEX, not per-task, so a mode records them as recommendations, not per-task guarantees:
- **Noise profile** (`ARTEX_NOISE_PROFILE` / the `noise_profile` setting) — one value for the whole instance.
- **Budgets** (`ARTEX_{TASK,INTENT}_BUDGET_*`) — env-global.
- **Tool argv approval rules** and the **LLM judge** — global `intercept_rules`, not task-scoped.

Making any of these per-task (resolved from the task's `TargetScope`) is the native-engine follow-on below.

## The release workflow (§10)

`scripts/policy/workflows/release.json` defines ordered **stages**, each a mode-configured run plus a gate:

- **pr** — fast assessment pass; gate **advisory** (never blocks), mirroring `ci.yml`'s `continue-on-error` → "required later" convention.
- **staging** — authenticated assessment (test accounts, synthetic data) for BOLA/IDOR/BFLA, auth and business-logic; gate **fail on `high`**.
- **deep-audit** — broad coverage + input-handling/rate-limit/data-exposure; gate **fail on `critical`**.

Each stage carries documentation-only `standards` tags mapping acceptance criteria to **OWASP ASVS** and the **API Security Top 10**. These are reviewer/report tags, not a runtime lookup: the embedded knowledge pack holds ATT&CK/WSTG/CWE, not ASVS/API-Top10/MASVS (extending it via `scripts/knowledge/build.py` is a follow-on). The CLI runs stages in order, applies each gate, and exits non-zero on a blocking failure — usable directly as a CI step (sample: [`examples/release-gate.ci.yml`](examples/release-gate.ci.yml), kept out of `.github/workflows/` so it never auto-runs).

## How to use it

```bash
# list modes
python3 scripts/policy/cli.py modes

# reproduce ONYX as a repeatable, gated operation
python3 scripts/policy/cli.py run --mode assessment \
    --scope plts.ai,www.plts.ai --goal "recon baseline" --fail-on high

# the staged release pipeline (dry-run shows the stages; omit it to execute)
python3 scripts/policy/cli.py release --scope staging.plts.ai --dry-run
```

Auth and the full contract are in [`scripts/policy/README.md`](../../scripts/policy/README.md).

## Verification

- **Offline unit tests** (CI `python` job): `python3 -m unittest discover -s scripts/policy -p 'test_*.py'` — asserts Assessment builds an exact-domain allow-whitelist per host with `target_gate` off, the safety invariants hold, and the gate severity logic is correct.
- **Dry-run parity**: `run --mode assessment --scope plts.ai,www.plts.ai --dry-run` emits a body structurally identical to the ONYX task.
- **Live smoke**: with a token (see the README), `run --mode assessment --scope plts.ai,www.plts.ai` recreates ONYX, polls to `done`, pulls findings, exports the report, and applies the gate; confirm via the DB that 0 out-of-scope assets were touched.

## Deferred (named follow-ons)

- Native per-task `RunMode` field + per-task egress/budget/argv-rule plumbing (engine change; needs a Go build).
- The full `codereview/` Go PR-gate package (`docs/ai-pr-review-technology.md`).
- Knowledge-pack extension with ASVS / API Security Top 10 / MASVS (`scripts/knowledge/build.py`).
- Scanner tooling (ZAP / Semgrep / Trivy / Gitleaks) — a separate capability track.
