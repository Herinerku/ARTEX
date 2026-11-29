#!/usr/bin/env python3
"""Signed evidence bundle: a canonical, hashed, sealed wrapper around a run's output.

Stdlib only. Pure functions (no network) so the whole layer is unit-tested
offline, mirroring ``modes.py``. ``runner.collect_bundle`` is the ARTEX-aware
caller that pulls the artifacts and hands them here.

A bundle is a directory (optionally also a ``.tgz``)::

    bundle/
      manifest.json     the canonical, signed object (byte-exact, sorted keys)
      signature.json    the detached seal over manifest.json's exact bytes
      report.md         GET /api/report
      findings.json     GET /api/exploration/findings
      task.json         the task record (scope, gates, mode, timestamps)
      findings-evidence.zip   md-zip export + recorded traffic   (optional)

Integrity model
---------------
``manifest.json`` lists every other file with its size and SHA-256, so the
manifest bytes bind the whole bundle. The seal covers the manifest's exact
bytes; ``verify_bundle`` re-hashes every artifact, recomputes the manifest
digest, and checks the seal, so any post-hoc edit to any file is detected.

Signing is pluggable:

* **HMAC-SHA256** (default) keyed from ``ARTEX_BUNDLE_KEY`` or the deployment's
  ``jwt.key``. This is a *symmetric integrity seal*: it proves the bundle was
  not altered by anyone lacking the key and attributes it to a key holder, but
  a verifier can also forge it. Good for an internal tamper-evidence seal.
* **external** (``--sign-cmd``) pipes the manifest bytes to an asymmetric signer
  (openssl / minisign / cosign); the operator holds the private key and
  verifiers hold only the public key — the third-party-presentable path.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pathlib
import shlex
import subprocess
import tempfile

BUNDLE_SCHEMA = "artex-evidence-bundle/v1"
SIGNATURE_SCHEMA = "artex-evidence-signature/v1"

MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "signature.json"


class BundleError(RuntimeError):
    pass


# --------------------------------------------------------------- canonical form

def canonical_json(obj) -> bytes:
    """Deterministic, human-readable JSON bytes: sorted keys, 2-space indent, LF.

    The manifest is written with exactly these bytes and hashed byte-for-byte,
    so a seal breaks on any reformatting (which is itself a modification).
    """
    text = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------- manifest

def build_manifest(
    *,
    artifacts: dict[str, bytes],
    provenance: dict,
    producer: dict | None = None,
    created_at: str,
) -> dict:
    """Assemble the manifest dict.

    ``artifacts`` maps a bundle-relative POSIX path to its bytes; each becomes an
    entry ``{path, bytes, sha256}``. ``manifest.json`` / ``signature.json`` must
    not be members (the manifest cannot hash itself; the signature is the seal).
    """
    for reserved in (MANIFEST_NAME, SIGNATURE_NAME):
        if reserved in artifacts:
            raise BundleError(f"{reserved} cannot be a bundle artifact")
    entries = []
    for path in sorted(artifacts):
        data = artifacts[path]
        entries.append({"path": path, "bytes": len(data), "sha256": sha256_hex(data)})
    return {
        "schema": BUNDLE_SCHEMA,
        "created_at": created_at,
        "producer": producer or {},
        "provenance": provenance,
        "artifacts": entries,
    }


# ----------------------------------------------------------------------- keying

def resolve_bundle_key(*, env=None) -> tuple[bytes, str]:
    """Return (key_bytes, source) for HMAC sealing, without putting it in argv.

    Order: ARTEX_BUNDLE_KEY (its raw UTF-8 bytes) -> ARTEX_JWT_KEY (path) ->
    ARTEX_JWT_KEY_DIR/jwt.key. Reusing jwt.key makes the seal attributable to
    the same deployment secret that mints tokens.
    """
    env = os.environ if env is None else env
    raw = env.get("ARTEX_BUNDLE_KEY")
    if raw:
        return raw.encode("utf-8"), "ARTEX_BUNDLE_KEY"
    key_path = env.get("ARTEX_JWT_KEY")
    if not key_path:
        key_dir = env.get("ARTEX_JWT_KEY_DIR")
        if key_dir and os.path.exists(os.path.join(key_dir, "jwt.key")):
            key_path = os.path.join(key_dir, "jwt.key")
    if key_path and os.path.exists(key_path):
        return pathlib.Path(key_path).read_bytes().strip(), key_path
    raise BundleError(
        "no sealing key: set ARTEX_BUNDLE_KEY, or ARTEX_JWT_KEY (path to jwt.key), "
        "or ARTEX_JWT_KEY_DIR"
    )


def key_id(key: bytes) -> str:
    """A short, non-reversible identifier for a key (which key, not the key)."""
    return sha256_hex(key)[:12]


# ------------------------------------------------------------------- signing

def hmac_sign(manifest_bytes: bytes, key: bytes) -> dict:
    mac = hmac.new(key, manifest_bytes, hashlib.sha256).digest()
    return {
        "schema": SIGNATURE_SCHEMA,
        "alg": "HMAC-SHA256",
        "manifest_sha256": sha256_hex(manifest_bytes),
        "key_id": key_id(key),
        "value": base64.b64encode(mac).decode("ascii"),
    }


def external_sign(manifest_bytes: bytes, sign_cmd: str) -> dict:
    """Sign by piping the manifest bytes to an external asymmetric signer.

    ``sign_cmd`` reads the manifest on stdin and writes the raw signature to
    stdout, e.g. ``openssl dgst -sha256 -sign priv.pem``. The operator holds the
    private key; verifiers need only the public key.
    """
    argv = shlex.split(sign_cmd)
    if not argv:
        raise BundleError("empty --sign-cmd")
    try:
        proc = subprocess.run(argv, input=manifest_bytes, capture_output=True)
    except OSError as exc:
        raise BundleError(f"sign-cmd failed to start: {exc}") from exc
    if proc.returncode != 0:
        raise BundleError(
            f"sign-cmd exited {proc.returncode}: {proc.stderr.decode(errors='replace')[:300]}"
        )
    if not proc.stdout:
        raise BundleError("sign-cmd produced no signature on stdout")
    return {
        "schema": SIGNATURE_SCHEMA,
        "alg": "external",
        "manifest_sha256": sha256_hex(manifest_bytes),
        "signer": argv[0],
        "value": base64.b64encode(proc.stdout).decode("ascii"),
    }


def sign_manifest(manifest_bytes: bytes, *, sign_cmd: str | None = None, key: bytes | None = None,
                  env=None) -> dict:
    """Produce the signature dict: external when sign_cmd is given, else HMAC."""
    if sign_cmd:
        return external_sign(manifest_bytes, sign_cmd)
    if key is None:
        key, _ = resolve_bundle_key(env=env)
    return hmac_sign(manifest_bytes, key)


# -------------------------------------------------------------------- write out

def write_bundle(out_dir: str, artifacts: dict[str, bytes], manifest: dict, signature: dict) -> str:
    """Write the manifest, signature and every artifact into ``out_dir``.

    Returns the exact manifest bytes that were written (what the seal covers).
    Refuses to overwrite an existing non-empty directory.
    """
    if os.path.exists(out_dir) and os.listdir(out_dir):
        raise BundleError(f"refusing to write into non-empty directory: {out_dir}")
    os.makedirs(out_dir, exist_ok=True)
    manifest_bytes = canonical_json(manifest)
    for path, data in artifacts.items():
        dest = os.path.join(out_dir, path)
        _ensure_within(out_dir, dest)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as fh:
            fh.write(data)
    with open(os.path.join(out_dir, MANIFEST_NAME), "wb") as fh:
        fh.write(manifest_bytes)
    with open(os.path.join(out_dir, SIGNATURE_NAME), "wb") as fh:
        fh.write(canonical_json(signature))
    return manifest_bytes


def _ensure_within(root: str, path: str) -> None:
    root_abs = os.path.abspath(root)
    path_abs = os.path.abspath(path)
    if path_abs != root_abs and not path_abs.startswith(root_abs + os.sep):
        raise BundleError(f"artifact path escapes the bundle: {path}")


# ----------------------------------------------------------------------- verify

def verify_bundle(bundle_dir: str, *, key: bytes | None = None, verify_cmd: str | None = None,
                  env=None) -> dict:
    """Re-check a bundle end to end. Returns {ok: bool, problems: [str], ...}.

    Re-hashes every artifact the manifest lists, recomputes the manifest digest,
    and verifies the seal (HMAC when the signature is HMAC-SHA256, else the
    operator-supplied ``verify_cmd`` for an external/asymmetric signature).
    """
    problems: list[str] = []
    try:
        manifest_bytes = pathlib.Path(bundle_dir, MANIFEST_NAME).read_bytes()
    except OSError as exc:
        return {"ok": False, "problems": [f"cannot read {MANIFEST_NAME}: {exc}"]}
    try:
        sig = json.loads(pathlib.Path(bundle_dir, SIGNATURE_NAME).read_bytes())
    except OSError as exc:
        return {"ok": False, "problems": [f"cannot read {SIGNATURE_NAME}: {exc}"]}

    try:
        manifest = json.loads(manifest_bytes)
    except json.JSONDecodeError as exc:
        return {"ok": False, "problems": [f"{MANIFEST_NAME} is not valid JSON: {exc}"]}

    # 1) every listed artifact is present and unmodified
    listed = set()
    for entry in manifest.get("artifacts", []):
        path = entry.get("path", "")
        listed.add(path)
        dest = os.path.join(bundle_dir, path)
        try:
            _ensure_within(bundle_dir, dest)
            data = pathlib.Path(dest).read_bytes()
        except (OSError, BundleError) as exc:
            problems.append(f"artifact missing/unreadable: {path} ({exc})")
            continue
        if len(data) != entry.get("bytes"):
            problems.append(f"size mismatch: {path} ({len(data)} != {entry.get('bytes')})")
        actual = sha256_hex(data)
        if actual != entry.get("sha256"):
            problems.append(f"hash mismatch: {path}")

    # 2) no unlisted extra files (manifest/signature excepted)
    for name in _walk_rel(bundle_dir):
        if name in (MANIFEST_NAME, SIGNATURE_NAME):
            continue
        if name not in listed:
            problems.append(f"unlisted file in bundle: {name}")

    # 3) the seal covers the exact manifest bytes
    digest = sha256_hex(manifest_bytes)
    if sig.get("manifest_sha256") != digest:
        problems.append("signature manifest_sha256 does not match manifest.json")

    # 4) the seal itself
    alg = sig.get("alg")
    if alg == "HMAC-SHA256":
        try:
            if key is None:
                key, _ = resolve_bundle_key(env=env)
            expected = hmac.new(key, manifest_bytes, hashlib.sha256).digest()
            got = base64.b64decode(sig.get("value", ""))
            if not hmac.compare_digest(expected, got):
                problems.append("HMAC seal does not verify (wrong key or tampered bundle)")
            elif sig.get("key_id") and sig["key_id"] != key_id(key):
                problems.append("key_id mismatch (verifying with a different key than named)")
        except BundleError as exc:
            problems.append(f"cannot verify HMAC seal: {exc}")
    elif alg == "external":
        if not verify_cmd:
            problems.append("external signature: pass --verify-cmd to check it")
        else:
            ok, why = _external_verify(manifest_bytes, sig, verify_cmd)
            if not ok:
                problems.append(f"external seal does not verify: {why}")
    else:
        problems.append(f"unknown signature alg: {alg!r}")

    return {
        "ok": not problems,
        "problems": problems,
        "alg": alg,
        "manifest_sha256": digest,
        "artifacts": len(listed),
    }


def _external_verify(manifest_bytes: bytes, sig: dict, verify_cmd: str) -> tuple[bool, str]:
    """Run an external verifier; {sig} in the template is the signature file path.

    e.g. ``openssl dgst -sha256 -verify pub.pem -signature {sig}`` — manifest
    bytes are fed on stdin, exit 0 means valid.
    """
    try:
        value = base64.b64decode(sig.get("value", ""))
    except (ValueError, TypeError) as exc:
        return False, f"bad signature encoding: {exc}"
    with tempfile.TemporaryDirectory() as td:
        sig_path = os.path.join(td, "sig.bin")
        with open(sig_path, "wb") as fh:
            fh.write(value)
        argv = [tok.replace("{sig}", sig_path) for tok in shlex.split(verify_cmd)]
        if not argv:
            return False, "empty verify-cmd"
        try:
            proc = subprocess.run(argv, input=manifest_bytes, capture_output=True)
        except OSError as exc:
            return False, f"verify-cmd failed to start: {exc}"
        if proc.returncode != 0:
            return False, proc.stderr.decode(errors="replace")[:200] or f"exit {proc.returncode}"
    return True, ""


def _walk_rel(root: str):
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            yield os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
