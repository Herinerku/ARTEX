---
name: source-audit
description: "Invoke this skill to run a full white-box, pre-deployment audit of operator-provisioned first-party source in one task: locate the provisioned tree (a read-only mount at /srv/artex-source, or a staged archive named by absolute path), then run the three baked offline scanners against it — trivy (dependencies, IaC, SBOM), gitleaks (committed secrets) and semgrep (SAST) — writing each tool's JSON into the work directory and ingesting it with ingest_scan_output. There is no live target and no network egress. Use it as the source arm of a release-security pass when the engagement includes the application's source, not only a running URL."
---

# Source audit — offline white-box pass over provisioned source

This skill ties the three white-box scanners (`trivy-scan`, `gitleaks-scan`,
`semgrep-scan`) into one pre-deployment pass over **operator-provisioned
first-party source**. It runs under `source-audit` mode (driven by
`scripts/policy/cli.py source-audit`): `target_gate` on, an **empty
allow-whitelist**, so there is no live target and no network egress. Your task
constraints forbid any network request — honor them.

## 1. Locate the provisioned source (never a URL)

Source reaches the task through one URL-free channel; your intent names which and
where. Naming a repository URL would make ARTEX seed it as a live target — that is
exactly what this channel avoids.

- **Read-only mount (preferred).** The tree is at `/srv/artex-source/<name>`
  (host `./source-in/<name>`, bind-mounted `:ro`). You read it with Bash but
  cannot modify it, and it sits outside the data dir, so your file tools do not
  reach it.
- **Staged archive (upload fallback).** An archive is at the absolute path your
  intent names, e.g. `/app/data/drafts/<id>/uploads/<name>.tgz`.

First, **confirm the source is present**:

```bash
# mount channel
ls -la /srv/artex-source/<name>
# archive channel
ls -la /app/data/drafts/<id>/uploads/<name>.tgz
```

If it is not there, **stop and call `ask_operator`** with the one command the
operator should run to provision it — do not scan anything else, and do not try
to fetch it.

## 2. Stage a working copy in your work directory

Write all scanner output and any extracted tree **into your task work directory**
(relative paths land there), never `/tmp` and never the read-only mount.

```bash
# archive channel: extract into the work dir
mkdir -p src && tar -xzf /app/data/drafts/<id>/uploads/<name>.tgz -C src
SRC=src/<name>        # the extracted tree

# mount channel: scan in place from the absolute mount path (read-only)
SRC=/srv/artex-source/<name>
```

## 3. Run the three scanners offline (write JSON, then ingest)

Run each, emit JSON into the work dir, and hand it to `ingest_scan_output` with
the matching format — **do not read the raw output yourself**. Each result
becomes an unverified `tool_output` fact, not a finding.

```bash
# dependencies + IaC + secrets (trivy); OFFLINE — no DB fetch
trivy fs --scanners vuln,secret,misconfig --skip-db-update --offline-scan -f json -o trivy-fs.json "$SRC"
# committed secrets (gitleaks); history if a .git dir is present, else the tree
gitleaks git   --report-format json --report-path gitleaks.json "$SRC"   # when $SRC/.git exists
gitleaks dir   --report-format json --report-path gitleaks.json "$SRC"   # otherwise
# SAST (semgrep) against the baked offline rule set
semgrep scan --config "$SEMGREP_RULES" --json -o semgrep.json "$SRC"
```

Then ingest each:

- `ingest_scan_output` format `trivy-json`   path `trivy-fs.json`
- `ingest_scan_output` format `gitleaks-json` path `gitleaks.json`
- `ingest_scan_output` format `semgrep-json`  path `semgrep.json`

An SBOM is worth emitting for the engagement record (many release gates and
EO 14028 require one):

```bash
trivy fs --format cyclonedx -o sbom.cdx.json "$SRC"
```

## 4. Verify before you report

Each ingested result is **unverified**. Before raising a finding, open the cited
file/line in your work copy and confirm the issue is real and reachable, applying
the standing finding-quality and adversarial gates in your system prompt:

- A CVE/SCA hit is a finding only when the vulnerable code path is actually used;
  a matched version alone is a hardening note, not a confirmed finding.
- A secret is evidence of a leak — cite file and rule id, **never copy the secret
  value**. Note whether it is live or already rotated if you can tell from scope.
- A semgrep match is a hypothesis; confirm the sink is reachable with attacker-
  controlled input before calling it a vulnerability.

A clean result, recorded as a fact, is a valid and useful outcome.

## Never

- Never fetch a repository, dependency, image or vulnerability database over the
  network. This mode is offline; the task has no allow-list.
- Never scan anything other than the one provisioned location your intent names.
- Never write outside your work directory, and never attempt to modify the
  read-only mount.
- Never copy a secret value into a fact or finding.
