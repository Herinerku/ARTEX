# ARTEX expansion — signed evidence bundle

ARTEX finds things and writes them up. What it lacked was a way to hand the
output to someone else — a reviewer, an auditor, a government or enterprise
security team — and have them **trust** it: proof of *who* produced it, *against
what*, and that nothing was edited after the fact. This track adds that as a
thin, stdlib-only capability in `scripts/policy/`, composed entirely on the REST
API — no engine, DB or skill change.

## What a bundle is

`scripts/policy/cli.py bundle --task <id>` assembles, for a completed task:

```
bundle-task-<id>/
  manifest.json            canonical, byte-exact, sorted-keys — the signed object
  signature.json           detached seal over manifest.json's exact bytes
  report.md                GET /api/report?task=<id>
  findings.json            GET /api/exploration/findings?task=<id>
  task.json                GET /api/tasks/<id>  (scope, gates, mode, timestamps)
  findings-evidence.zip    md-zip export: per-finding markdown + recorded
                           request/response traffic           (unless --no-traffic)
```

`manifest.json` lists every other file with its byte length and SHA-256, so the
manifest bytes bind the whole bundle. It also carries **provenance**:

- `task_id`, `status`, `goal`, task `created_at`/`finished_at`
- `operator` — the JWT subject the bundle was produced under (attribution)
- `authorization` — a free-text note the operator passes with `--authorization`
  ("ticket PLTS-123, scoped by heru 2026-11-29"): the scope/consent basis for the
  run, recorded inside the sealed object
- `producer` — the policy-layer version and the declared scanner versions
  (Trivy / Gitleaks / Semgrep), as run provenance

## Integrity model

The seal covers the **exact bytes** of `manifest.json`. Because every artifact's
SHA-256 is inside the manifest, one seal over the manifest binds the entire
bundle. `verify-bundle` re-checks, offline:

1. every listed artifact is present and its size + SHA-256 match;
2. there are no unlisted extra files (an injected payload is caught);
3. the signature's `manifest_sha256` matches the manifest bytes (a reformatted
   or edited manifest is caught);
4. the seal itself verifies.

Any failure exits non-zero (`2`), so it drops into CI as a gate.

## Signing — honest about what each seal proves

Sealing is pluggable. The default is chosen for zero-setup internal use; the
asymmetric path is there for third-party-presentable evidence.

| Mode | How | What it proves | Limit |
| --- | --- | --- | --- |
| **HMAC-SHA256** (default) | keyed from `ARTEX_BUNDLE_KEY`, else the deployment's `jwt.key` | the bundle was not altered by anyone lacking the key; attributable to a key holder | **symmetric** — a verifier holds the same secret and can therefore also forge. An *internal integrity seal*, not third-party chain-of-custody. |
| **external** (`--sign-cmd`) | manifest bytes piped to an asymmetric signer, e.g. `openssl dgst -sha256 -sign priv.pem` | a public-key signature: the operator holds the private key, verifiers hold only the public key | needs a signer + key management; ARTEX stays out of key custody. |

`signature.json` records the algorithm, the `manifest_sha256`, and — for HMAC —
a `key_id` (`sha256(key)[:12]`, which key, never the key). The key is resolved
from the environment, never from argv.

```bash
# HMAC seal (default): any key material in the env works; reuse jwt.key to tie
# the seal to the same deployment secret that mints tokens.
export ARTEX_BUNDLE_KEY=...                 # or ARTEX_JWT_KEY=/path/to/jwt.key
ARTEX_PASSWORD=... python3 scripts/policy/cli.py bundle --task 123 \
    --authorization "ticket PLTS-123, scoped by heru 2026-11-29" --tar
python3 scripts/policy/cli.py verify-bundle --bundle ./bundle-task-123.tgz

# Asymmetric seal for a verifier who must not be able to forge:
openssl genpkey -algorithm ed25519 -out priv.pem && openssl pkey -in priv.pem -pubout -out pub.pem
ARTEX_PASSWORD=... python3 scripts/policy/cli.py bundle --task 123 \
    --sign-cmd "openssl dgst -sha256 -sign priv.pem"
python3 scripts/policy/cli.py verify-bundle --bundle ./bundle-task-123 \
    --verify-cmd "openssl dgst -sha256 -verify pub.pem -signature {sig}"
```

In `--verify-cmd`, `{sig}` is replaced with a temp file holding the detached
signature, and the manifest bytes are fed on stdin (the openssl convention).

## Why CI-side, after the run

The authoritative report, findings and recorded traffic live on the server, and
the sealing key lives in the operator's environment (or the `keys` volume) — not
inside the sandbox an agent runs in. Producing the bundle from the policy layer,
after the task reaches a terminal state, keeps key custody with the operator and
needs no new engine surface. It is the natural capstone on the
[scanner track](PHASE1_SCANNERS.md) and the
[modes / release workflow](PHASE1_MODES_AND_WORKFLOW.md): a release gate can run
the workflow, then stamp a signed bundle per stage.

## Layout

| File | Role |
| --- | --- |
| `scripts/policy/bundle.py` | pure functions: canonical JSON, manifest build, HMAC + external sign, write, verify |
| `scripts/policy/runner.py` → `collect_bundle` | the ARTEX-aware caller: pulls artifacts, builds provenance, seals, writes |
| `scripts/policy/api.py` | `get_task`, `get_bytes`, `findings_evidence_zip` added for the pulls |
| `scripts/policy/cli.py` | `bundle` / `verify-bundle` subcommands |
| `scripts/policy/test_bundle.py` | offline tests: canonicalization, hashing, HMAC + external round-trip, every tamper class |

## Follow-ons (named, not built here)

- **Compliance mapping** — tag findings to OWASP ASVS / API Top 10 / NIST 800-53 /
  EO 14028 and stamp the mapping into the manifest. Wants a curated pack via
  `scripts/knowledge/build.py`; most useful once there is a bundle to stamp.
- **Agent-side bundling** — a skill that produces a bundle at end of task. Deferred
  because key custody belongs with the operator, not the sandbox.
- **Transparency log** — append each bundle's `manifest_sha256` to an external
  log (e.g. a Rekor-style ledger) for independent existence/time proofs.
