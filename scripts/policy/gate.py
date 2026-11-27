#!/usr/bin/env python3
"""Stage gates: turn a task's findings into a pass/fail decision.

Pure functions over the FindingDTO list (server/dto.go) so they are unit-tested
offline. A gate is advisory by default (never fails) unless ``fail_on_severity``
is set; an optional ``forbid_vulnclass`` list fails on any finding whose
vulnclass matches (case-insensitive substring).
"""
from __future__ import annotations

# Ordered low -> critical; ARTEX severities are critical|high|medium|low.
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

# Statuses that mean a finding is not a live problem and should not trip a gate.
_DISMISSED = {"false_positive", "ignored", "duplicate", "risk_accepted", "resolved", "fixed"}


def _rank(sev: str) -> int:
    return _RANK.get(str(sev or "").lower(), -1)


def counts_by_severity(findings) -> dict:
    out = {s: 0 for s in SEVERITY_ORDER}
    for f in findings or []:
        sev = str(f.get("severity", "")).lower()
        if sev in out:
            out[sev] += 1
    return out


def evaluate_gate(findings, gate: dict | None) -> dict:
    """Return a result dict: passed(bool), blocking(bool), reasons[list], counts.

    ``gate`` keys (all optional):
      - fail_on_severity: "low|medium|high|critical" - fail if any live finding
        is at or above this level. Absent/null => advisory (always passes).
      - forbid_vulnclass: [substrings] - fail if any live finding's vulnclass matches.
      - advisory: bool - force advisory regardless (never fails).
    """
    gate = gate or {}
    live = [f for f in (findings or []) if str(f.get("status", "")).lower() not in _DISMISSED]
    counts = counts_by_severity(live)
    reasons: list[str] = []

    advisory = bool(gate.get("advisory"))
    threshold = None if advisory else gate.get("fail_on_severity")

    if threshold:
        tr = _rank(threshold)
        if tr < 0:
            raise ValueError(f"gate fail_on_severity invalid: {threshold!r}")
        over = [f for f in live if _rank(f.get("severity")) >= tr]
        if over:
            names = ", ".join(sorted({(f.get("name") or f.get("vulnclass") or "finding") for f in over})[:5])
            reasons.append(f"{len(over)} finding(s) at/above '{threshold}': {names}")

    for needle in (gate.get("forbid_vulnclass") or []):
        hit = [f for f in live if needle.lower() in str(f.get("vulnclass", "")).lower()]
        if hit:
            reasons.append(f"{len(hit)} finding(s) match forbidden class '{needle}'")

    blocking = (not advisory) and bool(threshold or gate.get("forbid_vulnclass"))
    passed = not reasons
    return {
        "passed": passed,
        "blocking": blocking,
        "advisory": advisory or not blocking,
        "reasons": reasons,
        "counts": counts,
        "total_live": len(live),
    }


def summarize(result: dict) -> str:
    c = result["counts"]
    sev = " ".join(f"{s}:{c[s]}" for s in reversed(SEVERITY_ORDER) if c[s])
    sev = sev or "none"
    verdict = "PASS" if result["passed"] else ("FAIL" if result["blocking"] else "PASS (advisory)")
    line = f"{verdict}  [{result['total_live']} findings: {sev}]"
    if result["reasons"]:
        line += "\n  - " + "\n  - ".join(result["reasons"])
    return line
