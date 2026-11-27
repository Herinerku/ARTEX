#!/usr/bin/env python3
"""Stage-gate tests; pure functions over finding dicts.

Run: python3 -m unittest discover -s scripts/policy -p 'test_*.py' -v
"""
from __future__ import annotations

import unittest

import gate


def F(severity, status="pending", vulnclass="x", name="f"):
    return {"severity": severity, "status": status, "vulnclass": vulnclass, "name": name}


class Counts(unittest.TestCase):
    def test_counts(self):
        c = gate.counts_by_severity([F("low"), F("low"), F("high"), F("critical")])
        self.assertEqual(c, {"low": 2, "medium": 0, "high": 1, "critical": 1})


class Advisory(unittest.TestCase):
    def test_advisory_always_passes(self):
        r = gate.evaluate_gate([F("critical")], {"advisory": True})
        self.assertTrue(r["passed"])
        self.assertFalse(r["blocking"])

    def test_no_gate_is_advisory(self):
        r = gate.evaluate_gate([F("critical")], None)
        self.assertTrue(r["passed"])
        self.assertFalse(r["blocking"])


class Threshold(unittest.TestCase):
    def test_fail_on_high_trips_on_high_and_critical(self):
        r = gate.evaluate_gate([F("high")], {"fail_on_severity": "high"})
        self.assertFalse(r["passed"])
        self.assertTrue(r["blocking"])

    def test_fail_on_high_passes_on_low_medium(self):
        r = gate.evaluate_gate([F("low"), F("medium")], {"fail_on_severity": "high"})
        self.assertTrue(r["passed"])
        self.assertTrue(r["blocking"])  # a threshold gate is blocking even when it passes

    def test_fail_on_critical_ignores_high(self):
        r = gate.evaluate_gate([F("high")], {"fail_on_severity": "critical"})
        self.assertTrue(r["passed"])

    def test_invalid_threshold_raises(self):
        with self.assertRaises(ValueError):
            gate.evaluate_gate([F("low")], {"fail_on_severity": "sev-9"})


class DismissedAndClasses(unittest.TestCase):
    def test_dismissed_findings_do_not_trip(self):
        for st in ("false_positive", "ignored", "duplicate", "risk_accepted", "resolved", "fixed"):
            r = gate.evaluate_gate([F("critical", status=st)], {"fail_on_severity": "high"})
            self.assertTrue(r["passed"], st)

    def test_forbid_vulnclass(self):
        findings = [F("low", vulnclass="Public Source Map (CWE-540)")]
        r = gate.evaluate_gate(findings, {"forbid_vulnclass": ["source map"]})
        self.assertFalse(r["passed"])
        self.assertTrue(r["blocking"])

    def test_summarize_mentions_verdict(self):
        r = gate.evaluate_gate([F("low")], {"fail_on_severity": "high"})
        self.assertIn("PASS", gate.summarize(r))


if __name__ == "__main__":
    unittest.main()
