#!/usr/bin/env python3
"""Workflow rendering tests; no server, no network.

Run: python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import modes  # noqa: E402
import runner  # noqa: E402

_WF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "workflows", "release.json")


class RenderGoal(unittest.TestCase):
    def test_substitutes_scope_and_source(self):
        g = runner.render_goal("scan {scope}; source {source}", {"scope": "plts.ai", "source": "repo"})
        self.assertEqual(g, "scan plts.ai; source repo")


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        self.wf = runner.load_workflow(_WF)
        self.ctx = {"scope": "plts.ai, www.plts.ai", "source": "github.com/acme/app"}

    def test_every_stage_goal_renders_and_passes_the_goal_gate(self):
        for st in self.wf["stages"]:
            goal = runner.render_goal(st["goal"], self.ctx)
            self.assertNotIn("{", goal, f"stage {st['stage']} has an unrendered token")
            # must satisfy the server goal gate (>=80 chars, names a target)
            modes.check_goal(goal)

    def test_pr_stage_drives_the_whitebox_scanners(self):
        pr = next(s for s in self.wf["stages"] if s["stage"] == "pr")
        g = runner.render_goal(pr["goal"], self.ctx).lower()
        for needle in ("semgrep-scan", "gitleaks-scan", "trivy-scan", "ingest_scan_output",
                       "semgrep-json", "gitleaks-json", "trivy-json"):
            self.assertIn(needle, g, f"pr goal missing {needle!r}")

    def test_source_defaults_when_absent(self):
        # a run without --source must not leave {source} dangling
        pr = next(s for s in self.wf["stages"] if s["stage"] == "pr")
        g = runner.render_goal(pr["goal"], {"scope": "plts.ai", "source": "none given"})
        self.assertNotIn("{source}", g)
        modes.check_goal(g)


if __name__ == "__main__":
    unittest.main()
