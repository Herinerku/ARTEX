#!/usr/bin/env python3
"""Evidence-bundle tests; no server, no network.

Run: python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
"""
from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bundle  # noqa: E402

KEY = b"a-32-byte-test-key-0123456789abc"  # length is irrelevant to HMAC


def _artifacts():
    return {
        "report.md": b"# Report\nno criticals\n",
        "findings.json": bundle.canonical_json([{"id": 1, "severity": "low"}]),
        "task.json": bundle.canonical_json({"id": 42, "status": "done"}),
    }


def _make(out_dir, *, key=KEY, sign_cmd=None, authorization="ticket X"):
    arts = _artifacts()
    manifest = bundle.build_manifest(
        artifacts=arts,
        provenance={"task_id": 42, "operator": "ARTEX", "authorization": authorization},
        producer={"policy_layer": "artex-policy/1"},
        created_at="2026-11-29T00:00:00Z",
    )
    mbytes = bundle.canonical_json(manifest)
    sig = bundle.sign_manifest(mbytes, sign_cmd=sign_cmd, key=key)
    bundle.write_bundle(out_dir, arts, manifest, sig)
    return arts, manifest, sig


class Canonical(unittest.TestCase):
    def test_sorted_and_stable(self):
        a = bundle.canonical_json({"b": 1, "a": 2})
        b = bundle.canonical_json({"a": 2, "b": 1})
        self.assertEqual(a, b)
        self.assertTrue(a.endswith(b"\n"))
        self.assertLess(a.index(b'"a"'), a.index(b'"b"'))

    def test_utf8_not_escaped(self):
        self.assertIn("café".encode(), bundle.canonical_json({"x": "café"}))


class Manifest(unittest.TestCase):
    def test_entries_sorted_with_hashes(self):
        m = bundle.build_manifest(
            artifacts={"z.txt": b"zz", "a.txt": b"a"},
            provenance={}, created_at="t",
        )
        paths = [e["path"] for e in m["artifacts"]]
        self.assertEqual(paths, ["a.txt", "z.txt"])
        a = next(e for e in m["artifacts"] if e["path"] == "a.txt")
        self.assertEqual(a["bytes"], 1)
        self.assertEqual(a["sha256"], bundle.sha256_hex(b"a"))

    def test_reserved_names_rejected(self):
        for name in (bundle.MANIFEST_NAME, bundle.SIGNATURE_NAME):
            with self.assertRaises(bundle.BundleError):
                bundle.build_manifest(artifacts={name: b"x"}, provenance={}, created_at="t")


class Keying(unittest.TestCase):
    def test_env_key_preferred(self):
        k, src = bundle.resolve_bundle_key(env={"ARTEX_BUNDLE_KEY": "secret"})
        self.assertEqual(k, b"secret")
        self.assertEqual(src, "ARTEX_BUNDLE_KEY")

    def test_jwt_key_path(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "jwt.key")
            with open(p, "wb") as fh:
                fh.write(b"deployment-secret\n")
            k, _ = bundle.resolve_bundle_key(env={"ARTEX_JWT_KEY": p})
            self.assertEqual(k, b"deployment-secret")  # stripped
            k2, _ = bundle.resolve_bundle_key(env={"ARTEX_JWT_KEY_DIR": d})
            self.assertEqual(k2, b"deployment-secret")

    def test_no_key_errors(self):
        with self.assertRaises(bundle.BundleError):
            bundle.resolve_bundle_key(env={})

    def test_key_id_is_short_and_not_the_key(self):
        kid = bundle.key_id(KEY)
        self.assertEqual(len(kid), 12)
        self.assertNotIn(kid.encode(), KEY)


class HmacRoundTrip(unittest.TestCase):
    def test_sign_and_verify_ok(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            _make(out)
            res = bundle.verify_bundle(out, key=KEY)
            self.assertTrue(res["ok"], res["problems"])
            self.assertEqual(res["alg"], "HMAC-SHA256")
            self.assertEqual(res["artifacts"], 3)

    def test_manifest_records_authorization(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            _make(out, authorization="scoped by heru 2026-11-29")
            m = json.loads(open(os.path.join(out, "manifest.json")).read())
            self.assertEqual(m["provenance"]["authorization"], "scoped by heru 2026-11-29")

    def test_tampered_artifact_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            _make(out)
            with open(os.path.join(out, "report.md"), "ab") as fh:
                fh.write(b"EDITED")
            res = bundle.verify_bundle(out, key=KEY)
            self.assertFalse(res["ok"])
            self.assertTrue(any("hash mismatch" in p for p in res["problems"]))

    def test_tampered_manifest_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            _make(out)
            mp = os.path.join(out, "manifest.json")
            data = open(mp).read().replace("ARTEX", "MALLORY")
            with open(mp, "w") as fh:
                fh.write(data)
            res = bundle.verify_bundle(out, key=KEY)
            self.assertFalse(res["ok"])
            self.assertTrue(any("manifest_sha256" in p for p in res["problems"]))

    def test_wrong_key_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            _make(out)
            res = bundle.verify_bundle(out, key=b"the-wrong-key")
            self.assertFalse(res["ok"])
            self.assertTrue(any("HMAC seal does not verify" in p for p in res["problems"]))

    def test_unlisted_extra_file_flagged(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            _make(out)
            with open(os.path.join(out, "sneaked-in.txt"), "w") as fh:
                fh.write("surprise")
            res = bundle.verify_bundle(out, key=KEY)
            self.assertFalse(res["ok"])
            self.assertTrue(any("unlisted file" in p for p in res["problems"]))


class WriteGuards(unittest.TestCase):
    def test_refuses_non_empty_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            os.makedirs(out)
            with open(os.path.join(out, "x"), "w") as fh:
                fh.write("1")
            with self.assertRaises(bundle.BundleError):
                _make(out)

    def test_path_escape_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            arts = {"../escape.txt": b"x"}
            m = bundle.build_manifest(artifacts=arts, provenance={}, created_at="t")
            sig = bundle.sign_manifest(bundle.canonical_json(m), key=KEY)
            with self.assertRaises(bundle.BundleError):
                bundle.write_bundle(out, arts, m, sig)


# --- external (asymmetric-style) signer, exercised with a toy keyed script ----

_SIGNER = r"""
import hashlib, sys
SECRET = b"ext-secret"
data = sys.stdin.buffer.read()
sys.stdout.buffer.write(hashlib.sha256(SECRET + data).digest())
"""

_VERIFIER = r"""
import hashlib, sys
SECRET = b"ext-secret"
sig = open(sys.argv[1], "rb").read()
data = sys.stdin.buffer.read()
sys.exit(0 if sig == hashlib.sha256(SECRET + data).digest() else 1)
"""


class ExternalSeal(unittest.TestCase):
    def _scripts(self, d):
        sp = os.path.join(d, "sign.py")
        vp = os.path.join(d, "verify.py")
        with open(sp, "w") as fh:
            fh.write(_SIGNER)
        with open(vp, "w") as fh:
            fh.write(_VERIFIER)
        return sp, vp

    def test_external_sign_and_verify_ok(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, vp = self._scripts(d)
            out = os.path.join(d, "bundle")
            _, _, sig = _make(out, sign_cmd=f"{sys.executable} {sp}")
            self.assertEqual(sig["alg"], "external")
            res = bundle.verify_bundle(out, verify_cmd=f"{sys.executable} {vp} {{sig}}")
            self.assertTrue(res["ok"], res["problems"])

    def test_external_without_verify_cmd_is_unverified(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, _ = self._scripts(d)
            out = os.path.join(d, "bundle")
            _make(out, sign_cmd=f"{sys.executable} {sp}")
            res = bundle.verify_bundle(out)
            self.assertFalse(res["ok"])
            self.assertTrue(any("pass --verify-cmd" in p for p in res["problems"]))

    def test_external_tamper_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sp, vp = self._scripts(d)
            out = os.path.join(d, "bundle")
            _make(out, sign_cmd=f"{sys.executable} {sp}")
            with open(os.path.join(out, "report.md"), "ab") as fh:
                fh.write(b"EDITED")
            res = bundle.verify_bundle(out, verify_cmd=f"{sys.executable} {vp} {{sig}}")
            self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
