# artex-policy — operational modes & release workflow

A thin orchestration layer that composes ARTEX's existing per-task guardrails
into the blueprint's three operational **modes** (research / assessment /
laboratory) and a staged **release-security workflow**. Stdlib Python only,
driven entirely through the REST API. Design rationale:
[`docs/expansion/PHASE1_MODES_AND_WORKFLOW.md`](../../docs/expansion/PHASE1_MODES_AND_WORKFLOW.md).

It never weakens posture: it sets `target_gate`, adds an exact-domain
allow-whitelist, and attaches deny-constraints. `modes.build_task_body` fails
closed if a body would disable a gate or leave a scoped mode unscoped.

## Layout

| File | Role |
| --- | --- |
| `api.py` | Bearer-auth REST client (`ArtexApi`), `mint_jwt`, `resolve_token` |
| `modes.json` / `modes.py` | mode presets + `build_task_body` (composes the `POST /api/tasks` body) |
| `gate.py` | turn a task's findings into a pass/fail decision |
| `bundle.py` | canonical manifest + content hashes + HMAC / external seal + verify (pure) |
| `runner.py` | `run_mode`, `run_release`, `run_source_audit`, `collect_bundle` |
| `cli.py` | `modes` / `run` / `source-audit` / `release` / `bundle` / `verify-bundle` |
| `workflows/release.json` | the §10 stages + per-stage gates + standards tags |
| `test_modes.py`, `test_gate.py`, `test_bundle.py`, `test_runner.py` | offline unit tests (no server) |

## Auth (no secrets in argv)

`resolve_token` tries, in order:

1. `ARTEX_TOKEN` — a pre-minted JWT.
2. `ARTEX_JWT_KEY` — path to the server's `jwt.key` (mints a 7-day token).
3. `ARTEX_JWT_KEY_DIR` — directory holding `jwt.key`.
4. `ARTEX_PASSWORD` — logs in as the `ARTEX` admin via `POST /api/auth/login`.

Base URL: `ARTEX_BASE` (default `http://localhost:8787`) or `--base`.

> Under the Docker deployment the signing key lives in the `keys` volume at
> `/app/keys/jwt.key`. Mint a token on the host with
> `ARTEX_JWT_KEY=$(docker compose cp artex:/app/keys/jwt.key - > jwt.key; echo jwt.key)`
> or simply set `ARTEX_PASSWORD` to your console password.

## Usage

```bash
# list modes
python3 scripts/policy/cli.py modes

# one assessment run (reproduces ONYX); gate fails the command on any high+ finding
ARTEX_PASSWORD=... python3 scripts/policy/cli.py run \
    --mode assessment --scope plts.ai,www.plts.ai \
    --goal "Produce a reconnaissance baseline of plts.ai and www.plts.ai: enumerate the public surface, technologies, headers and TLS. Success is a documented inventory touching no out-of-scope host." \
    --fail-on high --report-dir ./reports

# preview the task body without creating anything
python3 scripts/policy/cli.py run --mode assessment --scope plts.ai \
    --goal "Reconnaissance baseline of plts.ai: enumerate surface, technologies and headers; success is a documented inventory." --dry-run

# the staged release pipeline (black-box against the scoped hosts)
python3 scripts/policy/cli.py release --scope staging.plts.ai --dry-run   # show + validate
ARTEX_PASSWORD=... python3 scripts/policy/cli.py release --scope staging.plts.ai --report-dir ./reports

# white-box source audit (no live target, no egress) of operator-provisioned source
#   preferred: a read-only mount — host ./source-in/myapp -> /srv/artex-source/myapp
ARTEX_PASSWORD=... python3 scripts/policy/cli.py source-audit --source-name myapp --fail-on high
#   fallback: pack and stage a local path via the upload channel
ARTEX_PASSWORD=... python3 scripts/policy/cli.py source-audit --source ./myapp --fail-on high
python3 scripts/policy/cli.py source-audit --source-name myapp --dry-run   # show the body; create nothing

# signed evidence bundle for a completed task (defensible, tamper-evident deliverable)
export ARTEX_BUNDLE_KEY=...        # or ARTEX_JWT_KEY=/path/to/jwt.key — the HMAC sealing key
ARTEX_PASSWORD=... python3 scripts/policy/cli.py bundle --task 123 \
    --authorization "ticket PLTS-123, scoped by heru 2026-11-29" --tar
python3 scripts/policy/cli.py verify-bundle --bundle ./bundle-task-123.tgz   # offline; exit 2 on tampering
```

### Evidence bundle (signed, tamper-evident)

`bundle` wraps a completed task's output — report, findings, task record
(provenance), and by default the per-finding evidence zip with its recorded
request/response traffic — in a directory (and optionally a `.tgz`) with a
canonical `manifest.json` that lists every file's size and SHA-256, plus a
detached `signature.json`. `verify-bundle` re-hashes everything, recomputes the
manifest digest and checks the seal **offline**, exiting `2` on any tampering
(an edited artifact, a reformatted/edited manifest, an injected unlisted file,
or a wrong key). The manifest records the **operator** (JWT subject) and the
`--authorization` scope note, so the bundle carries its own provenance.

Two seals — the default needs zero setup, the opt-in is third-party-presentable:

- **HMAC-SHA256 (default)** keyed from `ARTEX_BUNDLE_KEY` or the deployment's
  `jwt.key`. This is a *symmetric integrity seal*: it proves the bundle was not
  altered by anyone lacking the key, **but a verifier holds the same secret and
  can therefore also forge it** — an internal tamper-evidence seal, not
  third-party chain-of-custody.
- **External asymmetric** via `--sign-cmd` (e.g. `openssl dgst -sha256 -sign
  priv.pem`): the operator holds the private key, verifiers hold only the public
  key. Verify with `--verify-cmd "openssl dgst -sha256 -verify pub.pem
  -signature {sig}"` (`{sig}` is the signature file; manifest bytes on stdin).

The sealing key is read from the environment, never from argv. Design:
[`docs/expansion/PHASE2_EVIDENCE_BUNDLE.md`](../../docs/expansion/PHASE2_EVIDENCE_BUNDLE.md).

### Source provisioning (white-box, URL-free)

`source-audit` scans first-party **source** the operator provisions — never a repo
URL (the seeder would treat a URL as a live target). Two channels, both offline:

- **Read-only mount (preferred).** Drop authorized source at `./source-in/<name>/`;
  it appears at `/srv/artex-source/<name>` (`:ro`, outside the data dir, so the
  agent reads it only via Bash and can never modify it). `--source-name <name>`.
- **Staged archive (fallback).** `--source <localdir|archive>` packs the path and
  stages it to `drafts/<id>/uploads/` **before** the task exists (no startup race),
  then the task extracts and scans it. Pass `--data-root` if the server's data dir
  is not `/app/data`.

The mode carries an **empty allow-whitelist** (zero egress): Trivy runs
`--skip-db-update --offline-scan`, so pre-seed its DB; Gitleaks/Semgrep are offline
by construction. See [`docs/expansion/PHASE1_SCANNERS.md`](../../docs/expansion/PHASE1_SCANNERS.md).

> **Whitebox stays out of the task goal.** The release stages are black-box against
> the scoped hosts. The seeder treats any URL in a goal as a target, so a source
> repo is never named in a stage — run the whitebox scanners (semgrep/gitleaks/trivy)
> CI-side against the checkout, or on source already placed locally in the work root.
> See `docs/expansion/PHASE1_SCANNERS.md`.

**Exit codes:** `0` pass (or advisory), `1` error, `2` a blocking gate failed —
so `run --fail-on` and `release` drop into CI as a gate.

## Tests

```bash
python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
```

## Notes / limits

- `target_gate` is **off** for assessment (the allow-whitelist scopes it and it
  runs autonomously, as ONYX did) and **on** for research/laboratory.
- Noise profile, budgets and tool-approval rules are process-global in ARTEX
  today, so modes recommend them but cannot pin them per-task — see the design
  doc's follow-ons.
- Scope hosts must be bare hostnames (`plts.ai`); schemes, paths, ports,
  wildcards, single labels and bare IPs are rejected.
- The goal must satisfy ARTEX's goal gate: **≥80 characters** and it must name a
  target (URL / host / IP / path), or carry the literal marker `[targetless]`
  for genuine target-less analysis. The CLI mirrors this check (`modes.check_goal`)
  and fails fast locally, so a too-short goal is a readable error rather than an
  opaque HTTP 400 from the server.
