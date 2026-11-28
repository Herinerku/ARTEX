# ARTEX Expansion — Phase 0 Baseline Inventory

**Date:** 2026-11-27
**Repo:** `~/GitHub/ARTEX` (cloned from `github.com/BaaRai/ARTEX`, which is itself a fork — `go.mod` module path is `github.com/Autumn-27/artex`)
**Version at baseline:** `v0.7.0-316-ge5c7bfc` (v0.7.0 tag + 316 commits)
**License:** AGPL-3.0
**Goal of the expansion:** use ARTEX to test the user's own apps before shipping to customers, then broaden its capabilities per the expansion blueprint (v3 doc, §§1–16).

This document is the Phase 0 deliverable from the roadmap: a reproducible baseline of what ARTEX actually is, verified against the source — **not** a copy of the planning docs' aspirational tool list.

---

## 1. What ARTEX actually is

ARTEX is **not** a chat wrapper around scanners. It is a self-hosted, LLM-driven autonomous pentest engine, written in Go (one binary, Next.js UI embedded), backed by PostgreSQL. Its defining ideas:

- **Closed exploration loop.** A `goals` role decomposes a goal → a `planner` emits intents → `worker`s claim and execute one intent each → results write back into two graphs → graph change wakes the planner → repeat until `prove_goal` closes the task.
- **Two linked graphs.** An **asset graph** (shared source of truth: domains/IPs/services/endpoints) and a per-task **exploration graph** (goal/intent/fact/finding/hint nodes with lineage edges). Anchors tie findings to the assets that justify them, which also powers test-coverage tracking.
- **Evidence, not chat logs.** A recording MITM proxy (`traffic/`) and a browser extension capture real request/response pairs; every finding can carry the exact traffic that proves it (`evidence/`, `db/finding_traffic*.go`).
- **Autonomy with brakes.** Scope rules, argv-prefix allow/deny, human-in-the-loop approvals, token/turn budgets, a per-host noise governor, and prompt-injection framing on tool output.

**Key consequence for the expansion:** much of what the blueprint calls "the foundation to build" already exists in ARTEX (see §4). The expansion is mostly *adding capabilities onto an existing policy/evidence spine*, not building that spine from scratch.

---

## 2. How ARTEX actually runs tools (the real extension model)

This is the single most important thing to understand before expanding.

Workers do **not** get one structured tool per scanner. The executable surface is small:

- **`bash`** — runs real CLI tools (nmap, nuclei, httpx, sqlmap, …) inside the container.
- **`http_request`** / **`web_fetch`** (`agent/webfetch.go`) — HTTP with the recording proxy + egress governor in the path.
- **Browser** via a preinstalled **Playwright MCP** server.

Everything a worker "runs" goes through `bash`, and every outbound call is routed through the recording proxy, the egress noise governor, and the `intercept` approval/scope gate.

The **domain tools** (`agent/toolcatalog.go`, `agent/tools.go`) are not scanners — they are the structured write-back + read API into the graphs, bound per agent:

| Agent role | Default-bound domain tools |
| --- | --- |
| `goals` | `set_goals`, `set_constraints` |
| `planner` | planning/intent tools (+ `goal_met`, unbound by default) |
| `worker` | `list_findings`, `add_finding`, `record_fact`, `record_coverage`, `insert_assets`, `list_assets`, `ingest_bbot`, `ingest_scan_output`, `save_task_credential`, `list_task_credentials`, `search_all_worker_traces`, `get_worker_trace`, `node_detail`, `knowledge_lookup` |
| `mainagent` | human-interface tools: `graph_overview`, `steer_work`, `add_intent`, `add_hint`, scope/asset/finding tools |
| `auto` / `pentest` | finding/asset/scope/credential subsets |

**Therefore, the four real ways to add a capability to ARTEX are:**

1. **Add a CLI tool to the runtime image** (Dockerfile `tools` stage or runtime `apt`/`pip`/`npm` lines) so workers can invoke it through `bash`. This is how the ProjectDiscovery toolbox and bbot were added — pinned version + pinned SHA-256 per arch.
2. **Write a skill** (`skills/<name>/SKILL.md`) that teaches the agent *when and how* to use a capability, with boundaries. Skills are front-matter (`name`, `description`) + Markdown playbook, loaded from `SkillDir()`.
3. **Add a domain tool** — a Go `ToolSet` method, seeded into the DB tools table via `BuiltinToolSeeds()`, bindable per agent in the UI. Use this only for new *structured graph operations*, not for wrapping scanners.
4. **Add an MCP server** (`mcphttp/`) for a structured external integration.

For "test my own apps," paths **1 + 2** cover most of it; path 4 is how the exploit-intelligence library (NVD/KEV/EPSS) from the blueprint would plug in.

---

## 3. Verified tool inventory (from source, not the docs)

### 3.1 Bundled offensive binaries (Dockerfile `tools` stage — pinned + SHA-256 verified)

| Tool | Pinned version | Source |
| --- | --- | --- |
| nuclei | v3.11.1 | projectdiscovery |
| httpx | v1.12.0 | projectdiscovery |
| subfinder | v2.17.0 | projectdiscovery |
| katana | v1.8.0 | projectdiscovery |
| ffuf | v2.3.0 | ffuf/ffuf |
| dalfox | v3.2.4 | hahwul |
| sqlmap | 1.9.9 (commit-pinned) | sqlmapproject |
| nuclei-templates | v10.5.1 (commit-pinned, >10k templates baked at a fixed path) | projectdiscovery |
| bbot | 3.0.2 (own venv, `--install-all-deps`) | blacklanternsecurity |

### 3.2 Runtime-image staples (`apt`)

`ripgrep, curl, wget, vim, git, jq, unzip, xz-utils, dnsutils, iputils-ping, netcat-openbsd, telnet, whois, nmap, arp-scan, arping, fping, netdiscover, net-tools, nfs-common, python3-impacket, python3-paramiko, python3-scapy, rpcbind, sqlite3, xxd, hashcat, hydra, john, ncrack, openssh-client, ssh-audit, sshpass`

Plus Node 22 (Playwright), Python 3.12 + preinstalled packages (`requests, beautifulsoup4, lxml, urllib3, pyyaml, jinja2, colorama, tqdm`), and Playwright MCP/CLI with Chromium.

### 3.3 Skills present (`skills/`)

`api-recon, api-security, bbot-recon, codeaudit, edr-bypass-re, patch-diff, php2shell, playwright-cli, rea, scopesentry, third-party-code-review`

### 3.4 Gap vs. the blueprint's capability matrix

The blueprint (v3 §3) lists ~60 tools across 12+ domains. ARTEX today covers **network discovery, web recon, web vuln, credential auditing, protocol/automation, and browser** well.

**Added since baseline (whitebox / pre-release track, Phase 1):** **Trivy** (dependency/SCA, container-image, IaC misconfiguration, SBOM), **Gitleaks** (committed secrets) and **Semgrep** (SAST across ~30 languages, 2194 baked offline rules) are in the image (pinned) with `trivy-scan`, `gitleaks-scan` and `semgrep-scan` skills. See `docs/expansion/PHASE1_SCANNERS.md`.

**Not yet present** (candidates for later phases): OWASP ZAP, CodeQL/Bandit, Grype/Syft/OSV-Scanner, TruffleHog, Prowler/ScoutSuite/Checkov, BloodHound, MobSF, testssl.sh/SSLyze, garak/PyRIT/promptfoo, and the entire wireless / memory-forensics / kernel / malware / hardware set (those belong on separate workers, not the main image).

---

## 4. Blueprint components that ALREADY EXIST in ARTEX

This reframes the roadmap: several "Phase 1 foundation" items are built. Verify and reuse, don't rebuild.

| Blueprint concept | Already in ARTEX | Package |
| --- | --- | --- |
| Policy gateway (AI recommends, engine authorizes) | Approval gate: judge, argv grammar, target gate, scope/deny, risk scoring, `PreToolUse` hook | `intercept/`, `guard/` |
| Evidence store (raw req/resp, hashes, reproducible) | Persisted request/response snapshots linked to findings | `evidence/`, `traffic/`, `db/finding_traffic*.go` |
| Scope controls / target allowlists | Company scope, task scope, wildcard domains, deny gates | `db/company_scope.go`, `db/task_assets.go` |
| Outbound network restrictions / noise limits | Per-host token bucket, jitter, concurrency caps, backoff | `egress/` |
| Per-tool audit logs / signed task scopes | Per-step activity trace, named cancel causes | `db/exploration.go`, activity trace |
| Human approval for disruptive ops | Interception approvals + operator Q&A mid-run | `intercept/`, `sidequestion/` |
| MCP integrations | HTTP/SSE MCP client | `mcphttp/` |
| Prompt-injection resistance on tool output | Prompt-injection framing on tool output | engine/worker |
| Exploit-intelligence knowledge | Read-only `knowledge_lookup` over MITRE ATT&CK / OWASP WSTG / CWE, embedded, provenance-recorded | `agent` + `knowledge/` |
| Reporting deliverables | Markdown / CSV / JSON finding reports | `report/` |

**Not yet present** from the blueprint's foundation: the **CVE/KEV/EPSS exploit-intelligence index** (knowledge pack today is ATT&CK/WSTG/CWE only), the **release-security CI/staging workflow wrapper** (§10), and the explicit **three-mode (research/assessment/lab) switch** (§9) as a first-class control.

> **Update (Phase 1, in progress):** the §9 three-mode switch and the §10 release-security workflow are now implemented as a policy orchestration layer (`scripts/policy/`) that composes ARTEX's existing per-task guardrails — see [PHASE1_MODES_AND_WORKFLOW.md](PHASE1_MODES_AND_WORKFLOW.md). The CVE/KEV/EPSS index remains open.

---

## 5. Local runtime status on this Mac (blocker for build/run)

| Dependency | Status | Needed for |
| --- | --- | --- |
| **Docker** | **MISSING** — `/usr/local/bin/docker` is a dangling symlink to a removed `Docker.app` | Running ARTEX (the whole stack is a Linux container; all bundled offensive tools live only inside the image) |
| **Go toolchain** | **MISSING** — `go` not installed; repo needs Go 1.26.11 | Building the binary natively / running `go test` |
| Node | Present (v22.12.0) | Frontend build (repo pins the Node 22 line — OK) |
| Host `nmap` | Present (Homebrew) — unrelated to ARTEX's containerized copy | — |

**Implication:** nothing can be built, run, or tested here until at least one of these is installed. Options:

- **Reinstall Docker** (Docker Desktop, or OrbStack/colima) → `docker compose up -d --build`. This is the intended path and gives the full toolset immediately. *(Recommended.)*
- **Install Go 1.26.11** → can build the binary and run the Go test suite, but the offensive CLI tools still need a Linux environment, so this alone won't run real scans from macOS.

The offensive tools are **not** on the host and are not meant to be; they ship inside the Linux image. Expansion work (adding tools, skills) is editing the repo + rebuilding the image — it does not require installing scanners on the Mac.

---

## 6. Recommended next phases (revised against what exists)

Phase 0 is complete once this baseline is confirmed. Suggested ordering, narrowed toward the stated goal (test my own apps before release):

- **Phase 0.5 — Get it running.** Reinstall Docker, build the image, complete `/setup`, confirm the engine loop and a trivial scoped task against a throwaway target. Exit: a task runs end-to-end locally and produces a finding with evidence.
- **Phase 1 — App pre-release fit.** Describe the user's actual app stack (language, framework, cloud, auth). Add the missing release-testing tools via the Dockerfile (start with **Semgrep, Trivy, Gitleaks, OWASP ZAP**) + skills that run them. Map the §10 PR/staging/deep-audit workflow onto ARTEX tasks and scope modes. Exit: one of the user's apps gets a scoped, evidence-backed pre-release pass.
- **Phase 2+ — Broaden** per blueprint (cloud/identity/mobile, CVE/KEV/EPSS intelligence index, AI-security testing with garak/PyRIT/promptfoo, then the separate-worker domains: wireless, memory/kernel, malware, hardware).

The **AI router** work is explicitly out of scope for this session (handled in a separate session).

---

## 7. Open questions for the user

1. **Docker vs. Go first?** Reinstalling Docker is the fastest route to a running system. Install Go too if you want the native build + Go test loop.
2. **Which app first?** The Phase 1 tool choices depend on the stack (e.g., Bandit/Semgrep rules, container scanning, cloud posture) — name the first target app and its tech.
3. **Fork for push.** The clone points at `BaaRai/ARTEX` (read-only to you). Run `gh repo fork --remote --remote-name origin` to get a pushable fork before expansion branches accumulate.
4. **AGPL for customer delivery.** Internal pre-release testing is fine. If customers ever run a modified ARTEX (including over a network), AGPL requires offering them the modified source. Confirm the intended delivery model early.
