#!/usr/bin/env python3
"""Mode body-builder tests; no server, no network.

Run: python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
"""
from __future__ import annotations

import unittest

import modes

# A goal that satisfies the server's goal gate (>=80 chars, names a target),
# so these tests exercise mode/rule behavior rather than tripping the gate.
GOAL = (
    "Produce a reconnaissance baseline of plts.ai: enumerate the public "
    "surface, technologies and headers, and record a documented inventory."
)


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
            "assessment", ["plts.ai", "www.plts.ai"], GOAL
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
        body, _ = modes.build_task_body("assessment", ["plts.ai", "plts.ai", "PLTS.ai"], GOAL)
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
        # Research is target-less analysis, so its goal opts out via [targetless].
        body, cons = modes.build_task_body(
            "research", [], "Review the published advisory and assess exploitability. [targetless]"
        )
        self.assertTrue(body["target_gate"])
        self.assertEqual(body["intercept_rules"], [])
        self.assertTrue(any("do not" in c.lower() or "not execute" in c.lower() for c in cons))

    def test_laboratory_gate_on_and_scoped(self):
        body, _ = modes.build_task_body(
            "laboratory",
            ["lab.internal.test"],
            "Reproduce the authorization bypass against lab.internal.test and capture a minimal proof of concept.",
        )
        self.assertTrue(body["target_gate"])
        self.assertTrue(any(r["action"] == "allow" for r in body["intercept_rules"]))


class GoalGate(unittest.TestCase):
    def test_too_short_rejected(self):
        with self.assertRaises(modes.ModeError):
            modes.check_goal("recon baseline")

    def test_targetless_marker_bypasses_length(self):
        modes.check_goal("short [targetless]")  # no raise

    def test_no_target_rejected(self):
        long_no_target = "x" * 90  # >= 80 chars but names no URL/host/IP/path
        with self.assertRaises(modes.ModeError):
            modes.check_goal(long_no_target)

    def test_valid_goal_passes(self):
        modes.check_goal(GOAL)  # no raise

    def test_build_task_body_rejects_short_goal(self):
        with self.assertRaises(modes.ModeError):
            modes.build_task_body("assessment", ["plts.ai"], "recon baseline")


class SourceName(unittest.TestCase):
    def test_bare_labels_accepted(self):
        for n in ("myapp", "my_app", "my-app-2", "A1"):
            self.assertEqual(modes.validate_source_name(n), n)

    def test_host_shaped_and_escapes_rejected(self):
        for n in ("my.app", "a/b", "../etc", "", "  ", "x" * 65, "a b", "http://x"):
            with self.assertRaises(modes.ModeError):
                modes.validate_source_name(n)

    def test_mount_location_composes_under_root(self):
        loc = modes.mount_source_location("myapp")
        self.assertEqual(loc, "/srv/artex-source/myapp")

    def test_mount_location_rejects_bad_name(self):
        with self.assertRaises(modes.ModeError):
            modes.mount_source_location("../../etc/passwd")


class SourceAuditBody(unittest.TestCase):
    def _body(self, **kw):
        loc = modes.mount_source_location("myapp")
        goal = modes.source_audit_goal(loc, label="mounted source myapp")
        return modes.build_task_body("source-audit", [], goal, **kw)

    def test_goal_is_targetless_and_passes_the_gate(self):
        goal = modes.source_audit_goal("/srv/artex-source/myapp")
        self.assertIn("[targetless]", goal)
        modes.check_goal(goal)  # no raise

    def test_goal_names_no_external_url(self):
        # Regression guard against the github.com scope-seed incident: a source
        # audit must never put an http(s) URL in the goal.
        goal = modes.source_audit_goal("/app/data/drafts/abc/uploads/src.tgz")
        self.assertNotIn("http://", goal)
        self.assertNotIn("https://", goal)

    def test_body_is_offline_and_targetgated(self):
        body, constraints = self._body()
        self.assertTrue(body["target_gate"])
        self.assertEqual(body["intercept_rules"], [])  # empty allow-list: zero egress
        self.assertTrue(body["seed_first_intent"])
        self.assertTrue(constraints)

    def test_scope_is_ignored_no_rules_leak(self):
        # Even if a caller passes hosts, source-audit emits no allow rules.
        loc = modes.mount_source_location("myapp")
        goal = modes.source_audit_goal(loc)
        body, _ = modes.build_task_body("source-audit", ["evil.example.com"], goal)
        self.assertEqual(body["intercept_rules"], [])

    def test_offline_assert_rejects_injected_rule(self):
        # A hand-built offline mode with a stray allow rule must fail closed.
        fake = {"source-audit": {"label": "X", "summary": "s", "target_gate": True,
                                 "offline": True, "allowlist_from_scope": False}}
        body = {"target_gate": True,
                "intercept_rules": [{"action": "allow", "kind": "exact_domain", "pattern": "x.com"}]}
        with self.assertRaises(modes.ModeError):
            modes._assert_safe({"name": "source-audit", **fake["source-audit"]}, body)

    def test_seed_override_off(self):
        body, _ = self._body(seed_override=False)
        self.assertFalse(body["seed_first_intent"])


if __name__ == "__main__":
    unittest.main()
