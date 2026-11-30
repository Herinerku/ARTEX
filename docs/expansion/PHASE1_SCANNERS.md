# ARTEX expansion — pre-release / whitebox scanner track

ARTEX already ships strong **black-box, running-app** teeth: nuclei (+ a baked
10k+ template set), sqlmap, dalfox, ffuf, katana, httpx, subfinder. What it
lacked was the **white-box, pre-deployment** side — scanning an application's
*source, dependencies, images and IaC* before it ships. This track adds that,
starting with two tools.

## What was added

| Tool | Domain | Offline? | Skill |
| --- | --- | --- | --- |
| **Trivy** `v0.76.2` | dependency/SCA (npm, pip, Go, Maven, Gradle, Cargo, Composer…), container-image CVEs, IaC misconfiguration (Terraform/CFN/K8s/Dockerfile), **SBOM** (SPDX/CycloneDX) | misconfig/secret/SBOM: yes; CVE/SCA needs a one-time DB fetch or a pre-seeded cache | `trivy-scan` |
| **Gitleaks** `v8.30.1` | committed secrets (keys, tokens, private keys) in a tree or full git history | fully offline (embedded rules) | `gitleaks-scan` |
| **Semgrep** `v1.187.0` | SAST — code-logic weaknesses (injection, SSRF, path traversal, insecure deserialization, weak crypto, command exec, hardcoded secrets) across ~30 languages | fully offline against the baked rule set (2194 rules) | `semgrep-scan` |

Trivy and Gitleaks are single static Go binaries, installed in the Dockerfile
`tools` stage via the same version-pinned, SHA-256-verified `fetch` path as
nuclei/httpx/ffuf/etc., for `amd64` and `arm64`. Semgrep installs into its own
Python venv in the runtime stage (the bbot pattern), with the community
`semgrep/semgrep-rules` set baked at `$SEMGREP_RULES` (`/opt/semgrep-rules`) —
pinned by commit and fetched by that exact SHA, since the repo ships no tags, and
mirrored on the nuclei-templates bake so scans run with `--config "$SEMGREP_RULES"`
and never reach the registry (`SEMGREP_SEND_METRICS=off`, version check disabled).
All land on `/usr/local/bin` and need no runtime network to the target.

## Why these first

They are **stack-agnostic** (auto-detect the language/ecosystem), **lightweight**
(static binaries, fast builds), and cover the three highest-value pre-release
classes — vulnerable dependencies, committed secrets, and IaC/container
misconfiguration — plus SBOM, which many release gates (and EO 14028) require.

## Integration model

Two tiers, both shipped:

1. **Skill-driven.** `trivy-scan` / `gitleaks-scan` / `semgrep-scan` teach the agent
   to run the tool, emit JSON, and raise findings through the normal finding tool —
   the same pattern as `bbot-recon` and `third-party-code-review`. Findings go
   through the standing quality gates (no unproven-reachability claims; secret
   values are redacted, never copied into a finding).
2. **Structured ingest (deterministic).** `agent/scan_ingest.go` has a per-format
   parser registry; `trivy-json`, `gitleaks-json` and `semgrep-json` readers join
   the existing `nmap-xml` / `nuclei-jsonl` / `httpx-jsonl` / `ffuf-json` ones. The
   agent writes the scanner's JSON to a file and calls `ingest_scan_output` with the
   format; each result becomes a deterministic `tool_output` **fact** (no LLM
   transcription) — "unverified" until the planner promotes it to a finding, exactly
   like a nuclei match. These source scanners yield facts only (no host/url asset).
   The same untrusted-data discipline as the network parsers applies: only a
   validated id and the severity enum reach a summary or notable item, every
   target-shaped field stays inside the one Go-quoted inert fact detail, and **secret
   values are never read** — the structs omit Trivy `Match`/`Code`, Gitleaks
   `Secret`/`Match`, and Semgrep's matched `lines`.

## Source provisioning — the URL-free channel

White-box tools read a **path**, not a URL. Getting authorized first-party source
into a task without naming a repo URL (which the seeder would register as a live
**target** — the reverted github.com incident) is its own capability, shipped as
two channels and the `source-audit` mode that drives them:

1. **Read-only host mount (preferred).** `docker-compose.yml` bind-mounts host
   `./source-in` → container `/srv/artex-source:ro`. The operator drops a tree at
   `./source-in/<name>/` and the agent reads it at `/srv/artex-source/<name>` via
   Bash. Key properties: it is **read-only** (source can never be modified); it is
   **outside `/app/data`**, so the file-tool sandbox never reaches it (only Bash,
   as the unprivileged executor, reads it); and it does **not** affect the
   agent-isolation self-test, which probes only `data`/`keys`/`config`/`skills`
   (`server/isolation_unix.go`). The source is present before the task exists, so
   the task seeds its first intent immediately.
2. **Staged archive (upload fallback)** — for hosted/remote operation with no host
   mount. `scripts/policy/cli.py source-audit --source <localdir|archive>` packs
   the path into a single `.tgz` and stages it via `POST /api/chat/upload?scope=
   staging` to `drafts/<id>/uploads/` **before** the task is created (the existing
   pre-task staging scope), so the archive is in place before any worker runs —
   no startup race. The task's intent names it by absolute path; the agent
   verifies it, extracts it into the work root, and scans.

Both run under **`source-audit` mode**: `target_gate` on, an **empty
allow-whitelist** (zero egress — Trivy runs `--skip-db-update --offline-scan`;
Gitleaks/Semgrep are offline by construction), `[targetless]` goal so the seeder
parses no target, and `modes.build_task_body` fails closed if any intercept rule
would leak into an offline mode. The `source-audit` skill orchestrates the three
scanners and the verify-before-report discipline; `source_name` is validated to a
single bare label so it can never escape the mount root or look like a host.

```bash
# mounted tree (preferred): host ./source-in/myapp  ->  /srv/artex-source/myapp
ARTEX_PASSWORD=... python3 scripts/policy/cli.py source-audit --source-name myapp --fail-on high
# local path via the upload fallback
ARTEX_PASSWORD=... python3 scripts/policy/cli.py source-audit --source ./myapp --fail-on high
```

## Operational notes

- **Source into scope.** White-box tools read a path/image/IaC tree, not a URL, so
  they apply only when the operator has placed authorized first-party material in
  the task work root (or named an image the task may pull). The skills enforce this,
  and the source-provisioning channels above are the supported way to do it.
- **Air-gap.** Gitleaks and Trivy's misconfig/secret/SBOM modes are fully offline.
  Trivy's CVE/SCA DB comes from ghcr.io on first use; under an egress allowlist,
  pre-seed the DB and scan with `--skip-db-update --offline-scan`.
- **Release workflow — whitebox runs CI-side, not in the task.** The §10 stages are
  black-box against the scoped hosts. An early attempt to drive the whitebox scanners
  from inside the `pr` stage by naming a source repo in the goal was reverted: ARTEX's
  seeder treats any URL in a goal as a **target**, so `--source https://github.com/...`
  seeded github.com as an out-of-scope asset and misdirected the run (a live PR-stage
  test caught it; the hard allow-whitelist still prevented any egress to github.com,
  which was never contacted). The correct model: run Semgrep/Gitleaks/Trivy **CI-side**
  against the repo checkout (where the source already lives) and feed the policy gate,
  or on source already placed locally in the task work root — the task never fetches a
  source repo. Providing source to an ARTEX task without naming an external URL is now
  shipped as the two source-provisioning channels above (read-only mount / staged
  archive) under `source-audit` mode — see **Source provisioning** above.
- **Local dev gotcha.** Skills are baked into the image (`COPY skills/ /app/skills/`)
  but the colima override mounts a named volume over `/app/skills`, which only
  initializes from the image when the volume is **empty**. After adding or changing
  a shipped skill, refresh it: `docker compose rm -sf artex && docker volume rm
  artex_artex-skills && docker compose up -d artex` (data/keys volumes are untouched;
  the isolation self-test still passes).

## Roadmap for this track

Shipped since this doc was written:

- **OWASP ZAP** (active DAST) — in-image behind `--build-arg WITH_ZAP=1` (the Java
  runtime is large, so it is off by default); format `zap-json`, skill `zap-scan`.
- **Cloud posture** (Prowler / ScoutSuite) — in-image behind `--build-arg WITH_CLOUD=1`;
  formats `prowler-json` / `scoutsuite-json`, skills `prowler-scan` / `scoutsuite-scan`,
  read-only credentials per scan via `cloud-audit` mode.
- **testssl.sh** (TLS/SSL configuration + known TLS CVEs) — closes the TLS coverage
  gap the first recon run flagged. Default-on (a tiny bash script, commit-pinned and
  SHA-fetched like the semgrep-rules bake); format `testssl-json`, skill `testssl-scan`.
  It is a TLS-layer tool, so it connects directly (not through the re-signing recording
  proxy) and its one `service` asset + per-weakness facts are evidenced by the handshake.
- **SSLyze** (TLS/SSL configuration, structured) — a faster, library-based second TLS
  engine with machine-readable certificate-chain detail. Default-on (a small pip
  package; `nassl`/`cryptography` wheels cover amd64 and arm64, so no build flag);
  format `sslyze-json`, skill `sslyze-scan`. Its `--json_out` is a single structured
  object (not a flat finding list), so the deterministic reader applies rules to derive
  the weaknesses — insecure protocols still offered, weak/anonymous ciphers, known CVEs
  (Heartbleed/CCS/ROBOT/CRIME/renegotiation), and untrusted / SHA-1 / mis-ordered
  certificate chains — each a `service` asset + per-weakness facts, evidenced by the
  handshake. Like testssl.sh it connects directly (not through the recording proxy); run
  both and reconcile when you want the cross-check.
- **CVE/KEV/EPSS intelligence index** — not a scanner but a signal-quality layer *over*
  the scanners. The CVE ids the scanners already emit (nuclei template ids, trivy
  `VulnerabilityID`, testssl/sslyze `cve`) are cross-referenced, at ingest time, against
  a committed offline snapshot of **CISA KEV** (known-exploited) and **FIRST EPSS**
  (exploit probability). Each CVE-bearing fact gets its KEV/EPSS standing folded into the
  fact detail, and the known-exploited / high-EPSS CVEs are raised into a new
  `notable.prioritized` list — turning "200 CVEs" into "the few that are actually
  exploited." A read-only `cve_intel` tool (planner + workers) resolves one CVE on demand.
  New package `cveintel/` (KEV embedded as JSON, EPSS as an embedded gzip snapshot),
  refreshed out-of-band by `scripts/cveintel/build.py`; no Dockerfile change (the snapshot
  is `go:embed`-compiled into the binary, so it is offline by construction). It is
  advisory — it prioritizes facts, it never promotes one to a finding; verify before
  reporting. See [`../../cveintel/README.md`](../../cveintel/README.md).

Still open:

- The TLS slice is double-covered (testssl.sh + SSLyze) and scanner CVE output is now
  prioritized by KEV/EPSS. No further scanner is queued for this track; new coverage is
  proposed as its own item when a gap appears.
