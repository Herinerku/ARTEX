#!/usr/bin/env python3
"""Workflow rendering tests; no server, no network.

Run: python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
"""
from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bundle  # noqa: E402
import modes  # noqa: E402
import runner  # noqa: E402

_WF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "workflows", "release.json")


class RenderGoal(unittest.TestCase):
    def test_substitutes_scope(self):
        g = runner.render_goal("safety pass over {scope}", {"scope": "plts.ai, www.plts.ai"})
        self.assertEqual(g, "safety pass over plts.ai, www.plts.ai")


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        self.wf = runner.load_workflow(_WF)
        self.ctx = {"scope": "plts.ai, www.plts.ai"}

    def test_every_stage_goal_renders_and_passes_the_goal_gate(self):
        for st in self.wf["stages"]:
            goal = runner.render_goal(st["goal"], self.ctx)
            self.assertNotIn("{", goal, f"stage {st['stage']} has an unrendered token")
            # must satisfy the server goal gate (>=80 chars, names a target)
            modes.check_goal(goal)

    def test_goals_name_no_external_url(self):
        # The seeder treats any URL in a goal as a target; goals must stay scoped to
        # the hosts, never naming a source repo or any external host (see the
        # github.com scope-seed incident). No http(s):// in any stage goal.
        for st in self.wf["stages"]:
            self.assertNotIn("http://", st["goal"], f"stage {st['stage']} names a URL")
            self.assertNotIn("https://", st["goal"], f"stage {st['stage']} names a URL")


class PackSource(unittest.TestCase):
    def test_directory_packs_to_tgz_with_tree(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "myapp")
            os.makedirs(os.path.join(src, "sub"))
            with open(os.path.join(src, "a.txt"), "w") as fh:
                fh.write("x")
            with open(os.path.join(src, "sub", "b.txt"), "w") as fh:
                fh.write("y")
            fname, data = runner._pack_source(src)
            self.assertEqual(fname, "myapp.tgz")
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
                names = tf.getnames()
            # tree preserved under the base dir name
            self.assertIn("myapp/a.txt", names)
            self.assertIn("myapp/sub/b.txt", names)

    def test_existing_archive_read_as_is(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bundle.tgz")
            with open(p, "wb") as fh:
                fh.write(b"\x1f\x8bPAYLOAD")
            fname, data = runner._pack_source(p)
            self.assertEqual(fname, "bundle.tgz")
            self.assertEqual(data, b"\x1f\x8bPAYLOAD")

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            runner._pack_source("/nonexistent/path/xyz")


class _FakeApi:
    """Offline stand-in for ArtexApi, enough for collect_bundle."""

    # A real HS256 token with payload {"sub":"ARTEX",...} so _token_subject works.
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJBUlRFWCIsImlhdCI6MH0."
        "sig"
    )

    def report_markdown(self, tid):
        return f"# Report for task {tid}\n"

    def findings(self, tid):
        return [{"id": 1, "severity": "medium", "title": "x"}]

    def get_task(self, tid):
        return {"id": tid, "status": "done", "goal": "[targetless] audit", "target_gate": True}

    def findings_evidence_zip(self, tid):
        return b"PK\x03\x04fake-zip"


class CollectBundle(unittest.TestCase):
    def setUp(self):
        os.environ["ARTEX_BUNDLE_KEY"] = "collect-test-key"

    def tearDown(self):
        os.environ.pop("ARTEX_BUNDLE_KEY", None)

    def test_produces_verifiable_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            res = runner.collect_bundle(
                _FakeApi(), 42, out_dir=out,
                authorization="ticket PLTS-9", sign_cmd=None,
                tar=True, now_utc="2026-11-29T00:00:00Z",
            )
            self.assertEqual(res["signature_alg"], "HMAC-SHA256")
            self.assertIn("findings-evidence.zip", res["artifacts"])
            self.assertTrue(os.path.exists(res["tar_path"]))
            # operator pulled from the JWT subject; authorization + tools recorded
            m = json.loads(open(os.path.join(out, "manifest.json")).read())
            self.assertEqual(m["provenance"]["operator"], "ARTEX")
            self.assertEqual(m["provenance"]["authorization"], "ticket PLTS-9")
            self.assertEqual(m["provenance"]["findings_count"], 1)
            self.assertEqual(m["producer"]["tools"], runner.SCANNER_VERSIONS)
            # the bundle verifies with the same env key that sealed it
            v = bundle.verify_bundle(out)
            self.assertTrue(v["ok"], v["problems"])

    def test_no_traffic_omits_zip(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bundle")
            res = runner.collect_bundle(_FakeApi(), 7, out_dir=out,
                                        with_traffic=False, now_utc="2026-11-29T00:00:00Z")
            self.assertNotIn("findings-evidence.zip", res["artifacts"])
            self.assertTrue(bundle.verify_bundle(out)["ok"])


if __name__ == "__main__":
    unittest.main()
