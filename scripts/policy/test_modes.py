#!/usr/bin/env python3
"""Mode body-builder tests; no server, no network.

Run: python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
"""
from __future__ import annotations

import unittest

import modes


class NormalizeHost(unittest.TestCase):
    def test_strips_scheme_path_port(self):
        self.assertEqual(modes.normalize_host("https://PLTS.ai:443/app"), "plts.ai")

    def test_rejects_wildcard_and_empty(self):
        for bad in ["*.plts.ai", "", "localhost", "plts", "10.0.0.1/8", "a b.com"]:
            with self.assertRaises(modes.ModeError):
                modes.normalize_host(bad)


class AssessmentBody(unittest.TestCase):
    def setUp(self):
        self.body, self.constraints = modes.build_task_body(
            "assessment", ["plts.ai", "www.plts.ai"], "recon baseline"
        )

    def test_target_gate_off_for_assessment(self):
        # ONYX ran autonomously with the allow-whitelist and target_gate off.
        self.assertFalse(self.body["target_gate"])

    def test_allow_whitelist_exact_domain_per_host(self):
        allows = [r for r in self.body["intercept_rules"] if r["action"] == "allow"]
        self.assertEqual({r["pattern"] for r in allows}, {"plts.ai", "www.plts.ai"})
        self.assertTrue(all(r["kind"] == "exact_domain" for r in allows))
        self.assertTrue(all(r["enabled"] for r in allows))

    def test_no_block_rule_and_no_gate_disabled(self):
        self.assertFalse(any(r["action"] == "block" for r in self.body["intercept_rules"]))

    def test_deny_constraints_present(self):
        self.assertTrue(self.constraints)
        self.assertTrue(any("nondisruptive" in c.lower() for c in self.constraints))

    def test_dedup_hosts(self):
        body, _ = modes.build_task_body("assessment", ["plts.ai", "plts.ai", "PLTS.ai"], "g")
        allows = [r for r in body["intercept_rules"] if r["action"] == "allow"]
        self.assertEqual(len(allows), 1)


class Guards(unittest.TestCase):
    def test_assessment_requires_scope(self):
        with self.assertRaises(modes.ModeError):
            modes.build_task_body("assessment", [], "g")

    def test_goal_required(self):
        with self.assertRaises(modes.ModeError):
            modes.build_task_body("assessment", ["plts.ai"], "   ")

    def test_unknown_mode(self):
        with self.assertRaises(modes.ModeError):
            modes.build_task_body("destroy", ["plts.ai"], "g")

    def test_research_target_gate_on_no_allowlist(self):
        body, cons = modes.build_task_body("research", [], "review the advisory")
        self.assertTrue(body["target_gate"])
        self.assertEqual(body["intercept_rules"], [])
        self.assertTrue(any("do not" in c.lower() or "not execute" in c.lower() for c in cons))

    def test_laboratory_gate_on_and_scoped(self):
        body, _ = modes.build_task_body("laboratory", ["lab.internal.test"], "reproduce")
        self.assertTrue(body["target_gate"])
        self.assertTrue(any(r["action"] == "allow" for r in body["intercept_rules"]))


if __name__ == "__main__":
    unittest.main()
