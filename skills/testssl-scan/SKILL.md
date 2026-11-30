---
name: testssl-scan
description: "Invoke this skill to assess the TLS/SSL configuration of an in-scope host:port — supported protocols (SSLv2/3, TLS 1.0–1.3), cipher strength and ordering, forward secrecy, certificate chain and expiry, and known TLS vulnerabilities (Heartbleed, CCS Injection, ROBOT, BEAST, SWEET32, LUCKY13, POODLE and more). Runs testssl.sh (pinned in the image, present by default). Use it for the transport-security slice of a web app, API or any TLS service (HTTPS, or STARTTLS on smtp/imap/pop3/ftp/xmpp/ldap/postgres/mysql), alongside the HTTP scanners that test the application layer."
---

# testssl.sh — TLS/SSL configuration assessment

`testssl.sh` (pinned by commit + SHA-fetched in the image) inspects the TLS/SSL
posture of **one host:port**: which protocols and ciphers it offers, forward
secrecy, the certificate chain and expiry, and a battery of known TLS
vulnerabilities. It is a pure bash script that bundles its own openssl, so it needs
no extra tooling. It is the **transport-security** counterpart to the HTTP scanners
(nuclei/httpx/ZAP) — it analyses the handshake, not the application. The standing
finding quality gates and the adversarial gate in your system prompt apply to every
finding you raise from its output.

## Availability

testssl.sh ships in the base image (it is tiny), so it is present by default —
no build flag. Confirm before use:

```bash
command -v testssl.sh >/dev/null && testssl.sh --version 2>&1 | head -1 || echo "testssl.sh not in this image"
```

If it is somehow absent, do not try to install it (that needs network and is not how
this platform adds tools) — note in your output that it was unavailable.

## Scope and intensity first

- Scan **only** a host inside the task's authorized scope. testssl opens many TLS
  connections and sends a few crafted handshakes (the vulnerability probes such as
  Heartbleed and CCS). These are low-impact and non-state-changing — safe in
  **assessment** mode against a scoped host — but they are still real connections to
  the target, so treat the host the same as for any other scan.
- One testssl run per host:port by default. Bound it so it lands inside the step/time
  budget: `--fast` (one cipher per key exchange, skips the slower enumerations),
  `--connect-timeout 10 --openssl-timeout 10`, and narrow the checks with flags like
  `-p` (protocols), `-S` (certificate), `-U` (all vulnerabilities) when you do not
  need the full sweep.

## Egress, recording and evidence — read this before you run it

testssl works at the **TLS layer**, below HTTP. It is NOT an HTTP client, so:

- **Do not route it through ARTEX's recording proxy.** That proxy re-signs TLS
  (it is a MITM): send testssl through it and you would analyse the *proxy's* TLS,
  not the target's — a false result. testssl must reach the target directly to read
  the target's real handshake.
- Because it connects directly, its traffic is **not captured** by the recording
  proxy, and it does **not** pass through the engagement's egress proxy / Veil chain
  — the connection leaves from the agent container. Keep that in mind for OPSEC: a
  TLS scan reveals the operator's origin IP to the target the way a direct `openssl
  s_client` would. If origin concealment matters for this engagement, note it and
  prefer tools that honour the engagement egress posture, or run testssl from an
  operator-controlled vantage.
- The **evidence** for a TLS finding is the handshake result itself (the offered
  protocol/cipher, the certificate), not an HTTP request/response. Verify by
  re-running testssl against the specific check, or with a targeted `openssl
  s_client` (see below) — you cannot bind an HTTP `traffic_ref` for these.

## Running it (flat --jsonfile → ingest)

Write the output into your work directory and ingest it — never read the raw JSON by
hand. Use the **flat** `--jsonfile` (a JSON array of per-finding objects); the
parser expects that, **not** the nested `--jsonfile-pretty`.

```bash
testssl.sh --quiet --color 0 --warnings batch \
  --fast --connect-timeout 10 --openssl-timeout 10 \
  --jsonfile tls.json \
  app.example.com:443
```

```bash
ingest_scan_output format=testssl-json path=tls.json
```

STARTTLS services (the port is plaintext until upgraded) — name the protocol:

```bash
testssl.sh --quiet --color 0 --warnings batch --starttls smtp \
  --jsonfile tls-smtp.json mail.example.com:587
```

`--jsonfile tls.json` keeps the report inside your work directory — never write to
`/tmp` or another absolute path. `--quiet --color 0 --warnings batch` keeps it
headless and non-interactive.

`ingest_scan_output` records the scanned endpoint as a **service asset**
(`https://host:port`) and one `tool_output` **fact per weakness** (severity LOW and
above; the many OK/INFO status lines are skipped). It never reads the raw report into
the model; the human finding text, CVE and CWE stay as inert quoted data in the fact
detail. Every fact is an **unverified TLS result**, like a nuclei match.

## Turning results into findings

- An ingested result is a **hypothesis, not a finding**. Pull the fact, then
  **verify** the specific weakness against the live target before you
  `report_finding`. For example, to confirm an offered weak protocol or cipher:

  ```bash
  openssl s_client -connect app.example.com:443 -tls1_1 </dev/null 2>/dev/null | head
  openssl s_client -connect app.example.com:443 -cipher 'DES-CBC3-SHA' </dev/null 2>/dev/null | head
  ```

  A successful handshake on a protocol/cipher that should be disabled is the
  confirmation; cite the testssl check `id` and the `cve`/`cwe` from the fact detail.
- **Severity**: testssl rates each line CRITICAL/HIGH/MEDIUM/LOW (OK/INFO are
  skipped at ingest). Treat the rating as a starting point and apply the reachability
  discipline: a theoretical cipher weakness with no practical exploitation path is a
  fact to record, not a high finding. Weigh it by real impact (e.g. an expired or
  mis-issued certificate, or an exploitable Heartbleed, outranks SWEET32 on a cipher
  a modern client never negotiates).
- **Identity**: cite the testssl `id` (and `cve`/`cwe` when present) so the knowledge
  pack and release gates can map it.
- **De-duplicate**: many testssl lines describe one underlying misconfiguration
  (e.g. several weak-cipher lines = one "weak cipher suites offered" defect). Report
  the defect once with the specific ciphers/protocols as evidence, not one finding
  per line — while keeping genuinely distinct issues (protocol vs certificate vs a
  named CVE) separate.

## Never

- Never scan a host outside the authorized scope.
- Never route testssl through the recording/re-signing proxy — it would analyse the
  proxy's TLS, not the target's.
- Never present an unverified testssl result as a confirmed finding — reproduce the
  specific weakness against the live target first.
- Never write testssl's report outside your work directory, and never use the nested
  `--jsonfile-pretty` for ingest (the parser reads the flat `--jsonfile`).
