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

## Operational notes

- **Source into scope.** White-box tools read a path/image/IaC tree, not a URL, so
  they apply only when the operator has placed authorized first-party material in
  the task work root (or named an image the task may pull). The skills enforce this.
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
  source repo. Providing source to an ARTEX task without naming an external URL (a
  local mount) is the open follow-on.
- **Local dev gotcha.** Skills are baked into the image (`COPY skills/ /app/skills/`)
  but the colima override mounts a named volume over `/app/skills`, which only
  initializes from the image when the volume is **empty**. After adding or changing
  a shipped skill, refresh it: `docker compose rm -sf artex && docker volume rm
  artex_artex-skills && docker compose up -d artex` (data/keys volumes are untouched;
  the isolation self-test still passes).

## Roadmap for this track

- **OWASP ZAP** (active DAST) — heavier (Java); likely a separate scanner worker
  rather than the main image.
- Optional, stack-specific: cloud-posture (Prowler/ScoutSuite), testssl.sh/SSLyze
  for the TLS coverage gap the first recon run flagged.
