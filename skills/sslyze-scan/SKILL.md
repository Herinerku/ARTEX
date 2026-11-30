---
name: sslyze-scan
description: "Invoke this skill to assess the TLS/SSL configuration of in-scope host:port endpoints with SSLyze — a fast, library-based TLS scanner with structured, machine-readable output: supported protocols (SSLv2/3, TLS 1.0–1.3), accepted cipher suites and key exchange, the full certificate chain and its trust-store validation, and known TLS vulnerabilities (Heartbleed, CCS injection, ROBOT, CRIME, insecure renegotiation). Runs sslyze (pinned in the image, present by default). Use it for the transport-security slice of a web app, API or any TLS service — on its own, or as a second engine to cross-check testssl.sh, especially when you want structured certificate-chain detail."
---

# SSLyze — TLS/SSL configuration assessment (structured)

`sslyze` inspects the TLS/SSL posture of one or more **host:port** endpoints and emits a
single structured JSON report: which protocol versions and cipher suites each endpoint
offers, the certificate chain and whether it validates against the trust stores, and a
battery of known TLS vulnerabilities. It is the **transport-security** counterpart to the
HTTP scanners (nuclei/httpx/ZAP) — it analyses the handshake, not the application. It
overlaps with [testssl-scan](../testssl-scan/SKILL.md): SSLyze is faster and gives
machine-readable **certificate-chain** detail; testssl.sh covers a few extra named
checks. Running both and reconciling is reasonable. The standing finding quality gates
and the adversarial gate in your system prompt apply to every finding you raise.

## Availability

sslyze ships in the base image (a small pip package), so it is present by default —
no build flag. Confirm before use:

```bash
command -v sslyze >/dev/null && sslyze --help >/dev/null 2>&1 && echo "sslyze present" || echo "sslyze not in this image"
```

If it is somehow absent, do not try to install it (that needs network and is not how
this platform adds tools) — note in your output that it was unavailable.

## Scope and intensity first

- Scan **only** host:port endpoints inside the task's authorized scope. SSLyze opens
  many TLS connections and sends a few crafted handshakes (the vulnerability probes such
  as Heartbleed and CCS). These are low-impact and non-state-changing — safe in
  **assessment** mode against a scoped host — but they are still real connections to the
  target, so treat the host as you would for any other scan.
- Pass the endpoints explicitly (`host:443`), one or more. Keep a run inside the
  step/time budget: SSLyze is concurrent and fast, but a long cipher enumeration against
  many hosts adds up — scope the host list, and use `--slow_connection` only if a host
  rate-limits.

## Egress, recording and evidence — read this before you run it

SSLyze works at the **TLS layer**, below HTTP. It is NOT an HTTP client, so:

- **Do not route it through ARTEX's recording proxy.** That proxy re-signs TLS (it is a
  MITM): send SSLyze through it and you would analyse the *proxy's* TLS, not the
  target's — a false result. SSLyze must reach the target directly to read the target's
  real handshake and certificate chain.
- Because it connects directly, its traffic is **not captured** by the recording proxy,
  and it does **not** pass through the engagement's egress proxy / Veil chain — the
  connection leaves from the agent container. Keep that in mind for OPSEC: a TLS scan
  reveals the operator's origin IP to the target the way a direct `openssl s_client`
  would. If origin concealment matters for this engagement, note it and prefer tools
  that honour the engagement egress posture, or run SSLyze from an operator-controlled
  vantage.
- The **evidence** for a TLS finding is the handshake / certificate result itself, not an
  HTTP request/response. Verify by re-running SSLyze against the specific check, or with
  a targeted `openssl s_client` (see below) — you cannot bind an HTTP `traffic_ref` for
  these.

## Running it (--json_out → ingest)

Write the report into your work directory and ingest it — never read the raw JSON by
hand.

```bash
sslyze --json_out=tls.json app.example.com:443
```

```bash
ingest_scan_output format=sslyze-json path=tls.json
```

- `--json_out=tls.json` keeps the report inside your work directory — never write to
  `/tmp` or another absolute path.
- SSLyze may **exit non-zero while still writing a complete report** (e.g. when it flags
  a non-compliant configuration). Do not treat a non-zero exit as failure on its own:
  if `tls.json` was written and parses, ingest it. If no report was written, report that
  the scan did not complete.
- Several endpoints in one run are fine: `sslyze a.example.com:443 b.example.com:8443`.
  Each becomes its own service asset; an unreachable endpoint is skipped.

`ingest_scan_output` records each scanned endpoint as a **service asset**
(`https://host:port`) and derives one `tool_output` **fact per weakness** from the
structured result: an insecure protocol still offered (SSLv2/3, TLS 1.0/1.1), weak or
anonymous cipher suites, a known TLS vulnerability (Heartbleed, CCS injection, ROBOT,
CRIME, insecure renegotiation), or a certificate-chain problem (untrusted against the
trust stores, a SHA-1 signature, a mis-ordered chain). It never reads the raw report
into the model; cipher names, certificate validation errors and trust-store names stay
as inert quoted data in the fact detail. Every fact is an **unverified TLS result**,
like a nuclei match. States that are fine (TLS 1.2/1.3, a trusted chain) produce no fact.

## Turning results into findings

- An ingested result is a **hypothesis, not a finding**. Pull the fact, then **verify**
  the specific weakness against the live target before you `report_finding`:

  ```bash
  openssl s_client -connect app.example.com:443 -tls1_1 </dev/null 2>/dev/null | head
  openssl s_client -connect app.example.com:443 -cipher 'ECDHE-RSA-RC4-SHA' </dev/null 2>/dev/null | head
  ```

  A successful handshake on a protocol/cipher that should be disabled is the
  confirmation; for a certificate problem, inspect the chain (`openssl s_client
  -showcerts`) and cite the specific validation error from the fact detail.
- **Severity**: the ingest assigns a starting severity (e.g. SSLv2 critical, SSLv3 /
  anonymous-cipher / ROBOT high, weak ciphers / CRIME / SHA-1 medium, TLS 1.0/1.1 low).
  Treat it as a starting point and apply the reachability discipline: a theoretical
  cipher weakness no modern client negotiates is a fact to record, not a high finding.
  Weigh by real impact (an untrusted or expired certificate, or an exploitable
  Heartbleed, outranks a legacy cipher that is offered but never selected).
- **Identity**: cite the weakness id from the fact (and the `cve` in the detail when
  present) so the knowledge pack and release gates can map it.
- **De-duplicate**: the ingest already collapses many weak-cipher lines into one
  `weak_ciphers` fact (the specific ciphers are in the detail) and one `anonymous_ciphers`
  fact. Report one defect with those ciphers as evidence, not one finding per cipher —
  while keeping genuinely distinct issues (a protocol vs a certificate vs a named CVE)
  separate. If you also ran testssl.sh, reconcile the two rather than double-reporting.

## Never

- Never scan a host outside the authorized scope.
- Never route SSLyze through the recording/re-signing proxy — it would analyse the
  proxy's TLS, not the target's.
- Never present an unverified SSLyze result as a confirmed finding — reproduce the
  specific weakness against the live target first.
- Never write SSLyze's report outside your work directory.
