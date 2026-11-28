---
name: trivy-scan
description: "Invoke this skill for pre-release / white-box supply-chain analysis of first-party code or artifacts the operator provided or fetched into scope: vulnerable dependencies (SCA across npm, pip, Go, Maven, Gradle, Cargo, Composer and more), container-image CVEs, infrastructure-as-code misconfiguration (Terraform, CloudFormation, Kubernetes, Dockerfile), and SBOM generation (SPDX / CycloneDX). Runs trivy (pinned in the image). Use it alongside live testing when the engagement includes the application's source tree, images or IaC, not only a running URL."
---

# Trivy — dependency, image, IaC and SBOM scanning

`trivy` (Aqua Security, pinned by version + SHA-256 in the image) is the white-box,
pre-deployment counterpart to the live scanners. It reads a **filesystem path, a
container image, or an IaC tree** — not a target URL — so it only applies when the
operator has placed the application's source, a built image, or IaC inside the task
work root (or named an image the task is authorized to pull). The standing finding
quality gates and the adversarial gate in your system prompt apply to every finding
you raise from its output.

## Scope and authorization first

- Scan **only** first-party material the engagement authorizes: a repo the operator
  provided, an image the task is scoped to, IaC the operator handed you. Never scan
  an unrelated third party's package or image to "look something up".
- Trivy is read-only and makes no network requests to the *target*. It does fetch its
  own vulnerability database once (from ghcr.io) unless a pre-seeded DB is present —
  see **Offline / air-gap** below. That fetch is to Aqua's registry, not the target,
  but it is still egress: if the task runs under an egress allowlist that forbids it,
  use a pre-seeded DB and pass `--skip-db-update --offline-scan`.

## Source provisioning (how the tree gets here, URL-free)

The source never arrives as a repository URL — naming a repo URL in a task goal
makes ARTEX's seeder treat it as a live *target* and pollutes scope. Authorized
first-party source reaches a task through one of two URL-free channels:

- **Read-only mount (preferred).** The operator drops the tree at
  `/srv/artex-source/<name>` (host `./source-in/<name>`, bind-mounted `:ro`). Read
  it with Bash; you cannot modify it. It is outside the data dir, so your file
  tools do not reach it — point trivy at the absolute mount path and write the
  JSON into your work directory.
- **Staged archive (upload fallback).** The operator stages an archive your
  intent names by absolute path (e.g. `/app/data/drafts/<id>/uploads/<name>.tgz`).
  Verify it exists, extract it **into your work directory**, then scan the tree.

Both are driven by `source-audit` mode (`scripts/policy/cli.py source-audit`),
which runs offline with an empty allow-whitelist. If the named location is not
present, stop and ask the operator — never scan something else.

## Running it (write JSON, then ingest)

Always emit JSON to a file in the work root and parse that; never judge from the
human-readable table.

```bash
# dependency + secret + misconfig scan of a source tree
trivy fs --scanners vuln,secret,misconfig -f json -o trivy-fs.json <path>

# a built container image
trivy image --scanners vuln,secret -f json -o trivy-image.json <image:tag>

# IaC only (Terraform/CFN/K8s/Dockerfile)
trivy config -f json -o trivy-config.json <path>

# SBOM (attach to the engagement record; required for many release gates)
trivy fs --format cyclonedx -o sbom.cdx.json <path>
trivy fs --format spdx-json  -o sbom.spdx.json <path>
```

## Turning results into findings

For each result in the JSON (`.Results[].Vulnerabilities[]`, `.Results[].Misconfigurations[]`,
`.Results[].Secrets[]`), raise a finding through the normal finding tool, with:

- **Severity**: map Trivy `CRITICAL→critical`, `HIGH→high`, `MEDIUM→medium`,
  `LOW→low`. Treat `UNKNOWN` as low and say so.
- **Identity**: cite the real id — the `VulnerabilityID` (CVE/GHSA), the misconfig
  `ID` (e.g. `AVD-…`/Dockerfile check), or the secret `RuleID`. Put it in the finding
  so the knowledge pack and release gates can map it.
- **Evidence**: package name + installed version + fixed version for a CVE; file +
  line + check title for a misconfig. For a **secret**, cite the file and rule only —
  **do not print the secret value**; redact the match (the finding is evidence of a
  leak, not a place to copy the credential).
- **Reachability honesty**: a dependency CVE is a *potential*, not a proven, issue.
  Do not claim exploitability you have not shown. State it as "vulnerable dependency
  present (not proven reachable)" unless you can demonstrate a path. This keeps you
  inside the finding quality gates.

## Offline / air-gap

- `gitleaks`-style fully-offline operation is **not** automatic for Trivy: the vuln DB
  and Java DB come from a registry. For an air-gapped run, pre-seed the DB (operator
  provides `trivy --cache-dir` contents, or `trivy image --download-db-only` on a
  connected host) and then scan with `--skip-db-update --offline-scan`.
- `misconfig`, `config` and `secret` scanning and SBOM generation work **offline** —
  they need no DB. Prefer those when egress is forbidden and no DB is seeded, and say
  in the report that CVE/SCA coverage was skipped for lack of a database.

## Never

- Never scan material outside the authorized scope.
- Never copy a discovered secret's plaintext into a finding, fact, or log.
- Never present an unreachable dependency CVE as a confirmed exploit.
