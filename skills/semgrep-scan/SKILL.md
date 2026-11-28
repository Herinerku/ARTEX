---
name: semgrep-scan
description: "Invoke this skill for static application security testing (SAST) of a first-party source tree the operator provided or fetched into scope: code-logic weaknesses a running-app scan cannot see — injection, SSRF, path traversal, insecure deserialization, weak crypto, command execution, hardcoded secrets — across ~30 languages. Runs semgrep (pinned in the image) against a baked offline rule set, so it needs no registry access. It is the automated SAST counterpart to the manual codeaudit skill in the white-box pre-deployment pass."
---

# Semgrep — static analysis (SAST)

`semgrep` (pinned by version in its own venv in the image) finds code-logic
weaknesses by matching syntactic and dataflow (taint) patterns against source.
It reads a **source tree**, not a URL, so it applies only to first-party code the
engagement authorizes. The community rule set is **baked into the image** at
`$SEMGREP_RULES` (`/opt/semgrep-rules`), pinned by commit — scans run **offline**
and never touch the Semgrep registry. This is the automated complement to
`codeaudit` (manual white-box review): run Semgrep for breadth, then audit the
high-signal hits by hand. The standing finding quality gates apply throughout.

## Scope and authorization first

- Scan **only** first-party source the engagement authorizes (a repo the operator
  provided or fetched into the work root). Never scan unrelated third-party code.
- Semgrep is read-only and makes **no** network request — not to the target, not to
  the registry — when you pass a local `--config`. Always do so (below).

## Source provisioning (how the tree gets here, URL-free)

The source never arrives as a repository URL — naming a repo URL in a task goal
makes ARTEX's seeder treat it as a live *target* and pollutes scope. Authorized
first-party source reaches a task through one of two URL-free channels:

- **Read-only mount (preferred).** The operator drops the tree at
  `/srv/artex-source/<name>` (host `./source-in/<name>`, bind-mounted `:ro`). Read
  it with Bash; you cannot modify it. It is outside the data dir, so your file
  tools do not reach it — point semgrep at the absolute mount path and write the
  JSON into your work directory.
- **Staged archive (upload fallback).** The operator stages an archive your
  intent names by absolute path (e.g. `/app/data/drafts/<id>/uploads/<name>.tgz`).
  Verify it exists, extract it **into your work directory**, then scan the tree.

Both are driven by `source-audit` mode (`scripts/policy/cli.py source-audit`),
which runs offline with an empty allow-whitelist. If the named location is not
present, stop and ask the operator — never scan something else.

## Running it (offline, write JSON, then ingest)

Always scan against the baked rules and emit JSON; never judge from the pretty output.

```bash
# whole tree, all baked rules
semgrep scan --metrics=off --config "$SEMGREP_RULES" --json -o semgrep.json <path>

# faster: target the language subdir(s) that match the codebase
semgrep scan --metrics=off --config "$SEMGREP_RULES/python" \
             --config "$SEMGREP_RULES/javascript" --json -o semgrep.json <path>

# only the high-confidence rules when triaging a large result set
semgrep scan --metrics=off --config "$SEMGREP_RULES" --severity ERROR --json -o semgrep.json <path>
```

`--metrics=off` is mandatory (no telemetry). Use `--config "$SEMGREP_RULES"` or a
language subdir of it — never `--config auto`/`p/...`, which would try the registry
and fail offline.

## Turning results into findings

For each entry in `.results[]`, raise a finding with:

- **Identity**: the `check_id` (the rule), plus `extra.metadata.cwe` and
  `extra.metadata.owasp` when present — cite them so the knowledge pack and release
  gates can map the finding.
- **Severity**: map Semgrep `ERROR→high`, `WARNING→medium`, `INFO→low`. A **taint /
  dataflow** rule (source→sink proven by the engine) is stronger evidence than a
  single-pattern match — say which it is and weight confidence accordingly.
- **Location & evidence**: `path`, `start.line`–`end.line`, and the rule `message`.
  Quote the offending line(s), not the whole file.
- **Redaction**: if a rule flags a hardcoded secret, cite the rule + location only —
  **do not copy the secret value** into the finding or a log.
- **Reachability honesty**: Semgrep is pattern-based and has false positives. A
  single-pattern hit is a *lead*, not a proven vuln — confirm the user-controllable
  path to the sink (hand it to `codeaudit`) before claiming exploitability. Do not
  inflate a lint-style hit into a confirmed finding.

## Tuning

- Respect an in-repo `.semgrepignore` if the operator maintains one.
- If results are dominated by one noisy rule or by test fixtures, say so and narrow
  the `--config`/paths rather than silently dropping hits.

## Never

- Never scan source outside the authorized scope.
- Never use `--config auto`/registry packs (offline image; it will fail or leak egress).
- Never copy a discovered secret's plaintext into a finding, fact, output or log.
- Never present an unconfirmed single-pattern hit as a proven, exploitable vulnerability.
