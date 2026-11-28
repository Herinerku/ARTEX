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


if __name__ == "__main__":
    unittest.main()
