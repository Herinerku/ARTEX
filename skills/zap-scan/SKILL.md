---
name: zap-scan
description: "Invoke this skill for active DAST (dynamic analysis of a RUNNING, in-scope web application or API): spidering, passive analysis, and active injection testing with OWASP ZAP. Use it when the engagement has a live URL the operator authorized and you want ZAP's broad active scanner alongside nuclei/httpx/sqlmap — e.g. to sweep an app for XSS, injection, misconfiguration, missing security headers and more in one pass. Runs zap (pinned in the image, only when built with --build-arg WITH_ZAP=1). ZAP is the dynamic counterpart to the white-box scanners (trivy/gitleaks/semgrep), which read source — ZAP exercises the deployed app."
---

# OWASP ZAP — active DAST for a running app

`zap.sh` (OWASP ZAP, pinned by version + SHA-256 in the image) is an active
dynamic application security scanner: it spiders a running app, passively analyses
every response, and — when authorized — actively injects payloads to probe for
XSS, injection, path traversal, misconfiguration, missing headers and more. It is
the **dynamic** counterpart to the white-box scanners: it tests the *deployed app at
a URL*, not source. The standing finding quality gates and the adversarial gate in
your system prompt apply to every finding you raise from its output.

## Availability

ZAP is optional and only present when the image was built with
`--build-arg WITH_ZAP=1` (it is large, so it is off by default). Check first:

```bash
command -v zap.sh >/dev/null && zap.sh -version || echo "ZAP not in this image"
```

If it is not present, do not try to install it (that would need network and is not
how this platform adds tools) — fall back to nuclei/httpx/sqlmap/dalfox and note in
your output that ZAP was unavailable.

## Scope and intensity first — this is an ACTIVE scanner

- Scan **only** a host inside the task's authorized scope. ZAP's active scanner
  sends real attack payloads and state-changing requests: treat it like sqlmap or
  dalfox, not like a passive probe.
- **Match the mode.** In **assessment** mode (nondisruptive), run spider +
  **passive** analysis only — omit the `activeScan` job. The **active** scan
  (injection, fuzzing) is intrusive and belongs in **laboratory** mode or under an
  explicit operator authorization for active testing. If the operation constraints
  at the top of your system prompt forbid injection/fuzzing/state-change, do **not**
  run the active scan, even against a scoped host.
- One ZAP run per task by default — it is resource-heavy and your run has a
  step/time budget. Bound the scan with `maxDuration` so it lands inside the budget.

## Traffic, evidence and the recording proxy

Route ZAP's own traffic through ARTEX's recording proxy so the exchanges are
captured and your findings can bind evidence. The proxy is in your environment as
`$HTTP_PROXY` (host:port). ZAP does not validate the target's TLS certificate (it is
itself a MITM tool), so chaining through the re-signing recording proxy works without
importing a CA:

```bash
# derive the proxy host/port the platform set for this run
PH="$(printf '%s' "$HTTP_PROXY" | sed -E 's#^https?://##; s#/.*##; s#.*@##')"
PHOST="${PH%%:*}"; PPORT="${PH##*:}"
zap.sh -cmd -silent -dir "$PWD/zaphome" \
  -config network.connection.httpProxy.enabled=true \
  -config network.connection.httpProxy.host="$PHOST" \
  -config network.connection.httpProxy.port="$PPORT" \
  -autorun "$PWD/zap-plan.yaml"
```

If chaining makes the scan too slow under the active noise profile, you may run ZAP
direct — but then each promising alert is **not** yet in the evidence store, so you
must re-issue that request through the normal tools (`http_request`/`web_fetch`,
which go through the proxy) during verification to bind a `traffic_ref`.

`-dir "$PWD/zaphome"` keeps ZAP's home inside your work directory — never write to
`/tmp` or another absolute path.

## Running it (Automation Framework → traditional-json → ingest)

ZAP runs fully headless from an Automation Framework plan and emits a JSON report.
Write the plan and the report into your work directory, then ingest the report —
never read the raw report by hand.

Assessment (nondisruptive: spider + passive only):

```yaml
# zap-plan.yaml
env:
  contexts:
    - name: target
      urls: ["https://app.example.com"]
      includePaths: ["https://app\\.example\\.com.*"]
  parameters:
    failOnError: false
    progressToStdout: true
jobs:
  - type: spider
    parameters: { context: target, url: "https://app.example.com", maxDuration: 5 }
  - type: passiveScan-wait
    parameters: { maxDuration: 5 }
  - type: report
    parameters:
      template: traditional-json
      reportDir: "."
      reportFile: zap-report
      reportTitle: ZAP
```

Laboratory / authorized active testing adds, before the `report` job:

```yaml
  - type: activeScan            # INTRUSIVE: injection + fuzzing — authorized scope only
    parameters: { context: target, maxRuleDurationInMins: 2, maxScanDurationInMins: 20 }
```

Then ingest:

```bash
ingest_scan_output format=zap-json path=zap-report.json
```

`ingest_scan_output` records the scanned site as a service asset and one
`tool_output` **fact per alert** — it never reads the raw report into the model, and
alert attack/evidence strings stay as inert quoted data. Every alert is an
**unverified DAST result**, exactly like a nuclei match.

## Turning alerts into findings

- An ingested alert is a **hypothesis, not a finding**. Pull the fact, then
  **verify** it: re-issue the exact request (method, URL, param, the `attack` payload
  from the instance) through `http_request`/`web_fetch` and confirm the attacker
  outcome end to end — reflected script actually executing context, the injection
  actually returning data, etc. Only then `report_finding`, binding the captured
  request/response as the `traffic_ref`.
- **Severity**: map ZAP `riskcode` 3→high, 2→medium, 1→low, 0→info (and `confidence`
  is a separate axis — a high-risk / low-confidence alert is a lead, not a
  conclusion).
- **Identity**: cite the ZAP `pluginid` (and `alertRef`, `cweid`) so the knowledge
  pack and release gates can map it.
- **De-duplicate**: ZAP raises the same alert on many URLs. One underlying defect
  (same rule, same parameter class) is one finding with its instances as evidence,
  not one finding per URL — the adversarial gate's "do not merge distinct candidates"
  still means genuinely different entry points stay separate.
- **Reachability honesty**: a passive alert (missing header, information disclosure)
  is low-yield on its own — per the priority discipline, record it as a fact and only
  raise it as a finding when it chains into real impact.

## Never

- Never run the **active** scan against a host outside the authorized scope, or in
  assessment mode / under a no-injection constraint.
- Never present an unverified ZAP alert as a confirmed finding — verify with an
  executed request first.
- Never write ZAP's home or report outside your work directory.
