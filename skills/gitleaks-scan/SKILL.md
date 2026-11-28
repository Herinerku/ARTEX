---
name: gitleaks-scan
description: "Invoke this skill for pre-release secret scanning of a first-party source tree or git history the operator provided or fetched into scope: hardcoded API keys, tokens, private keys, cloud credentials and other committed secrets. Runs gitleaks (pinned in the image), which is fully offline (embedded rules, no database, no target egress). Use it on application source the engagement authorizes, as the secrets arm of a white-box pre-deployment pass."
---

# Gitleaks — committed-secret scanning

`gitleaks` (pinned by version + SHA-256 in the image) finds secrets committed to a
source tree or git history using embedded regex + entropy rules. It is **fully
offline**: no vulnerability database, no network to the target or anywhere else — so
it works under the strictest egress allowlist. It is the secrets arm of the white-box
pre-deployment pass (pair it with `trivy-scan` for dependencies/IaC). The standing
finding quality gates apply to everything you raise from it.

## Scope and authorization first

- Scan **only** first-party source the engagement authorizes — a repo the operator
  provided or fetched into the work root. Never point it at an unrelated repository.
- It is read-only. It does not reach the target or the network at all.

## Source provisioning (how the tree gets here, URL-free)

The source never arrives as a repository URL — naming a repo URL in a task goal
makes ARTEX's seeder treat it as a live *target* and pollutes scope. Authorized
first-party source reaches a task through one of two URL-free channels:

- **Read-only mount (preferred).** The operator drops the tree at
  `/srv/artex-source/<name>` (host `./source-in/<name>`, bind-mounted `:ro`). Read
  it with Bash; you cannot modify it. It is outside the data dir, so your file
  tools do not reach it — point gitleaks at the absolute mount path and write the
  JSON into your work directory.
- **Staged archive (upload fallback).** The operator stages an archive your
  intent names by absolute path (e.g. `/app/data/drafts/<id>/uploads/<name>.tgz`).
  Verify it exists, extract it **into your work directory** (the `.git` directory
  is included so `gitleaks git` can scan history), then scan the tree.

Both are driven by `source-audit` mode (`scripts/policy/cli.py source-audit`),
which runs offline with an empty allow-whitelist. If the named location is not
present, stop and ask the operator — never scan something else.

## Running it (write JSON, then ingest)

```bash
# scan a working tree (no git history)
gitleaks dir  --report-format json --report-path gitleaks.json --no-banner <path>

# scan full git history (catches secrets removed in a later commit)
gitleaks git  --report-format json --report-path gitleaks-history.json --no-banner <path>
```

`dir` (a.k.a. `detect --no-git`) scans files as they are; `git` walks history, which
is where secrets most often hide after a "remove the key" commit that never rotated it.
Prefer `git` when a `.git` directory is present.

## Turning results into findings

The JSON is an array of leaks. For each, raise a finding with:

- **Identity**: the `RuleID` (e.g. `aws-access-token`, `generic-api-key`,
  `private-key`) and the `Description`.
- **Location**: `File`, `StartLine`, and for history scans the `Commit`, `Author`,
  `Date`. These let the operator find and rotate the key.
- **Redaction (mandatory)**: cite the match only as its rule + location. **Never copy
  the secret value** (`Secret`/`Match`) into the finding, a fact, or a log — the
  finding proves a leak exists; it must not become a second copy of the credential.
- **Severity**: a live-looking credential (cloud key, private key, long-lived token)
  is high; a low-entropy or example/test value is low — and note when a hit looks like
  a placeholder or fixture rather than a real secret (gitleaks has false positives).
- **Action**: the real remediation is **rotate then remove** — a secret in git history
  is compromised even after deletion. Say so.

## Tuning

- Respect an in-repo `.gitleaks.toml` / `.gitleaksignore` if the operator maintains one.
- If a scan is dominated by test fixtures, note it and point the operator at an
  allowlist rather than silently dropping hits.

## Never

- Never scan a repository outside the authorized scope.
- Never write a discovered secret's plaintext into a finding, fact, output or log.
- Never report a fixture/placeholder as a confirmed live credential without saying so.
