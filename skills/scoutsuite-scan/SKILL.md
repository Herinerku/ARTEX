---
name: scoutsuite-scan
description: "Invoke this skill for multi-service cloud-security-posture assessment of an AWS account the operator authorized and supplied read-only credentials for, using ScoutSuite: it enumerates the account and flags risky configurations across IAM, S3, EC2, VPC, RDS, CloudTrail and more. Runs scout (pinned in the image, only when built with --build-arg WITH_CLOUD=1). It is an alternative/companion to prowler — read-only account configuration review, not URL testing. Prefer prowler for CIS/FSBP check coverage; use ScoutSuite for its broad per-service enumeration and flagged-item view."
---

# ScoutSuite — AWS cloud security posture

`scout` (OWASP/NCC ScoutSuite, pinned in its own venv in the image) enumerates an AWS
account read-only and flags risky configurations per service. It changes nothing. It is
a companion to `prowler` (prefer Prowler for standards-mapped checks; ScoutSuite adds
broad per-service enumeration). The standing finding quality gates apply to every
finding you raise.

## Availability

Only present when the image was built with `--build-arg WITH_CLOUD=1`:

```bash
command -v scout >/dev/null && scout --help >/dev/null && echo "scout present" || echo "scout not in this image"
```

If absent, do not install it — report that ScoutSuite is unavailable in this build.

## Authorization and credentials — read this before running

Identical discipline to prowler-scan:

- Scan **only** the AWS account the operator authorized; the account is defined by the
  credentials you were given.
- Credentials arrive per-task through the environment as short-lived **read-only** keys
  (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, usually `AWS_SESSION_TOKEN`). Use them
  as-is.
- **Never print, echo, log, or copy a credential value** anywhere — not a command you
  narrate, a fact, a finding, or a report. Use `aws sts get-caller-identity` to confirm
  the account (it prints no secret).
- ScoutSuite is read-only; **never** make a write API call to prove anything.
- Egress: ScoutSuite reaches AWS API endpoints only. Run it under a task posture that
  permits AWS API egress; it needs no target URL.

## Running it (generate the results file, then ingest)

```bash
# read-only enumeration of the authorized account; no browser, report into the work dir
scout aws --no-browser --report-dir . --result-format json
```

ScoutSuite writes `scoutsuite-report/scoutsuite-results/scoutsuite_results_aws-<id>.js`
(a `scoutsuite_results = {…}` JavaScript-wrapped JSON object; `--result-format json`
may instead write a plain `.json` — either works). Ingest it:

```bash
ingest_scan_output format=scoutsuite-json path=scoutsuite-report/scoutsuite-results/scoutsuite_results_aws-<id>.js
```

`ingest_scan_output` strips the wrapper and records one `tool_output` **fact per flagged
finding** (a rule with at least one flagged resource), with the provider + check id and
severity (`level`: danger→high, warning→medium) in the summary and the description,
rationale, flagged resource paths and remediation as inert quoted detail. No asset is
created. Each fact is an **unverified cloud-posture result**.

## Turning results into findings

- Confirm a flagged finding against the live configuration with a **read-only** API call
  before `report_finding`, and cite that output.
- **Severity**: map ScoutSuite `level` — `danger`→high, `warning`→medium.
- **Identity**: cite the ScoutSuite finding id (e.g. `aws:s3-bucket-no-logging`) and the
  flagged resource path(s).
- **Overlap with Prowler**: if both tools flag the same underlying issue on the same
  resource, it is **one** finding, not two — cite whichever has the cleaner evidence and
  note the corroboration. Do not inflate the count by running both.
- **Impact honesty**: state the concrete exposure and what an attacker gains; a
  low-yield deviation with no reachable impact is a hardening note.

## Never

- Never scan an unauthorized account, or one the credentials do not belong to.
- Never print or persist a credential value.
- Never make a write/change API call.
- Never present an unverified ScoutSuite finding as confirmed.
