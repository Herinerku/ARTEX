---
name: prowler-scan
description: "Invoke this skill for cloud-security-posture assessment of an AWS account the operator authorized and supplied read-only credentials for: misconfigurations, insecure defaults, missing encryption/logging/MFA, public exposure, and CIS / AWS Foundational Security Best Practices checks. Runs prowler (pinned in the image, only when built with --build-arg WITH_CLOUD=1). This is the account-configuration counterpart to the code scanners (trivy/gitleaks/semgrep) and the live scanners (nuclei/ZAP) — it reads the cloud account's configuration via read-only API calls, it does not test a URL."
---

# Prowler — AWS cloud security posture

`prowler` (pinned by version in its own venv in the image) assesses an AWS account's
*configuration* against hundreds of security checks (CIS, AWS FSBP, and more). It is
**read-only**: it calls describe/list/get APIs and changes nothing. It is the cloud
counterpart to the code and live scanners. The standing finding quality gates and the
adversarial gate in your system prompt apply to every finding you raise.

## Availability

Only present when the image was built with `--build-arg WITH_CLOUD=1`. Check first:

```bash
command -v prowler >/dev/null && prowler --version || echo "prowler not in this image"
```

If absent, do not try to install it — report that cloud posture scanning is
unavailable in this build.

## Authorization and credentials — read this before running

- Scan **only** an AWS account the operator explicitly authorized. The account is
  defined by the credentials you are given, not by a host allow-list.
- **Credentials arrive per-task through the environment** as short-lived, **read-only**
  keys (an AWS `SecurityAudit` / `ReadOnlyAccess` role): `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY`, and usually `AWS_SESSION_TOKEN`. The operator sets them; you
  use them as-is.
- **Never print, echo, log, or copy a credential value** into a command you narrate, a
  fact, a finding, or a report. Do not run `env`, `aws configure list`, or anything that
  dumps the key material. If you must confirm identity, `aws sts get-caller-identity`
  shows the account/ARN **without** the secret — use that.
- Prowler is read-only; **never** use these credentials to make a write/change/delete
  API call to "prove" an issue. The configuration state Prowler reports is the evidence.
- Egress: Prowler reaches AWS API endpoints (`*.amazonaws.com`). It does **not** touch
  arbitrary hosts. Run it under a task posture that permits AWS API egress (the
  credentials scope the account; a host allow-whitelist that excludes AWS endpoints
  would block the calls). It needs no inbound access and no target URL.

## Running it (write OCSF JSON, then ingest)

Emit the OCSF JSON report into your work directory and ingest it — never judge from the
console table.

```bash
# confirm which account the credentials belong to (no secret is printed)
aws sts get-caller-identity

# full read-only posture scan of the authorized account, OCSF JSON into the work dir
prowler aws --output-formats json-ocsf --output-directory . --output-filename prowler

# scope to specific checks/services/severities when the engagement is narrower:
#   prowler aws --service s3 iam --severity critical high --output-formats json-ocsf -o . --output-filename prowler
```

Prowler writes `prowler.ocsf.json` in the work directory. Ingest it:

```bash
ingest_scan_output format=prowler-json path=prowler.ocsf.json
```

`ingest_scan_output` records one `tool_output` **fact per failing check** (passing
checks are not recorded), with the check id (`metadata.event_code`) and severity in the
summary and the affected resources / account / remediation as inert quoted detail. No
asset is created — a cloud account is not a host/url. Each fact is an **unverified
cloud-posture result**, like a nuclei match.

## Turning results into findings

- An ingested check is a **hypothesis**. Before `report_finding`, confirm it against the
  live configuration with a **read-only** API call (e.g. the specific
  `aws s3api get-bucket-acl` / `get-bucket-policy-status` behind an "S3 bucket public"
  check) and cite that output as evidence.
- **Severity**: carry Prowler's severity (Critical/High/Medium/Low/Informational).
- **Identity**: cite the check id (`metadata.event_code`, e.g. `s3_bucket_public_access`)
  so the knowledge pack and release gates can map it; include the affected resource ARN.
- **Impact honesty**: a misconfiguration is a posture weakness — state the concrete
  exposure ("bucket X readable by any AWS principal", with the resource id) and what an
  attacker would gain. A theoretical CIS deviation with no reachable impact is a
  hardening note, not a high-severity finding (priority discipline).
- **De-duplicate**: one check failing across many resources is one finding with the
  resources as evidence, not one per resource — unless they are genuinely distinct
  exposures.

## Never

- Never scan an account you were not authorized for, or that the credentials do not
  belong to.
- Never print or persist a credential value anywhere.
- Never make a write/change API call — Prowler and your verification are read-only.
- Never present an unverified Prowler check as a confirmed finding.
