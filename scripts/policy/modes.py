#!/usr/bin/env python3
"""Operational modes: load presets and compose ARTEX task bodies.

A "mode" (blueprint section 9) is a named posture built from ARTEX's existing
per-task controls. The hard scope control is the task-level exact_domain
allow-whitelist carried in ``intercept_rules`` (the same mechanism that kept the
ONYX run to 0 out-of-scope assets). This module only ever TIGHTENS posture:
``build_task_body`` asserts every invariant and refuses to emit a body that
would disable a gate.
"""
from __future__ import annotations

import json
import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODES_PATH = os.path.join(_HERE, "modes.json")

# A dotted hostname with an alphabetic TLD; rejects schemes, paths, ports,
# wildcards, single labels, bare IPs and empties so a scope entry can never
# widen into "everything" or silently mean an IP under exact_domain matching.
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$"
)

# Client-side mirror of the server's goal ambiguity gate (server/goal_gate.go):
# the server rejects a too-short or target-less goal with HTTP 400. Checking it
# here turns that opaque 400 into a readable local error before a task is
# created, so `run`/`release` fail fast in CI with an actionable message. Kept
# deliberately identical in thresholds and wording to the server so the two
# never disagree; the server remains the source of truth.
_GOAL_MIN_LEN = 80
_GOAL_TARGETLESS_RE = re.compile(r"\[targetless\]")
_GOAL_URL_RE = re.compile(r"(?i)\bhttps?://\S+")
_GOAL_DOMAIN_RE = re.compile(r"(?i)\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?\b")
_GOAL_IPV4_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b")
_GOAL_LOCALHOST_RE = re.compile(r"(?i)\blocalhost:[0-9]+\b")
_GOAL_PATH_RE = re.compile(r"(?i)(^|\s)/[a-z0-9_-]+(/[a-z0-9_.-]+)+")


class ModeError(ValueError):
    pass


def check_goal(goal: str) -> None:
    """Raise ModeError when a goal would be rejected by the server's goal gate.

    Mirrors server/goal_gate.go: explicit opt-out (literal ``[targetless]``),
    then an 80-char floor, then target presence (URL / domain / IPv4 /
    ``localhost:port`` / absolute path). The server still enforces this; this is
    a fail-fast convenience so the failure is readable locally.
    """
    g = (goal or "").strip()
    if _GOAL_TARGETLESS_RE.search(g):
        return
    if len(g) < _GOAL_MIN_LEN:
        raise ModeError(
            f"goal is too short to carry a testable objective (min {_GOAL_MIN_LEN} chars, "
            f"got {len(g)}): name the target and what counts as success; add the literal "
            "marker [targetless] only for genuinely target-less analysis tasks"
        )
    if (
        _GOAL_URL_RE.search(g)
        or _GOAL_DOMAIN_RE.search(g)
        or _GOAL_IPV4_RE.search(g)
        or _GOAL_LOCALHOST_RE.search(g)
        or _GOAL_PATH_RE.search(g)
    ):
        return
    raise ModeError(
        "goal names no target: include the URL/host/IP/path under test (or the literal "
        "marker [targetless] for target-less analysis tasks) so workers cannot be "
        "dispatched against an unrelated asset"
    )


def load_modes(path: str = _MODES_PATH) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    modes = doc.get("modes")
    if not isinstance(modes, dict) or not modes:
        raise ModeError(f"{path}: no modes defined")
    return modes


def normalize_host(host: str) -> str:
    h = (host or "").strip().lower()
    if h.startswith(("http://", "https://")):
        h = h.split("//", 1)[1]
    h = h.split("/", 1)[0].split(":", 1)[0]
    if not _HOST_RE.match(h):
        raise ModeError(
            f"invalid scope host {host!r}: pass a bare hostname like plts.ai "
            "(no scheme, path, port or wildcard)"
        )
    return h


def get_mode(name: str, modes: dict | None = None) -> dict:
    modes = modes if modes is not None else load_modes()
    key = (name or "").strip().lower()
    if key not in modes:
        raise ModeError(f"unknown mode {name!r}; choose one of: {', '.join(sorted(modes))}")
    return {"name": key, **modes[key]}


def build_task_body(
    mode: str,
    scope_hosts,
    goal: str,
    *,
    name: str | None = None,
    description: str | None = None,
    llm_profile_ids=None,
    llm_rotate: bool | None = None,
    credentials=None,
    timeout_seconds: int | None = None,
    modes: dict | None = None,
):
    """Return ``(body, constraints)`` for POST /api/tasks.

    ``body`` is the fully-configured create payload (the task auto-starts);
    ``constraints`` is the list of deny-constraint strings to attach afterward
    via POST /api/tasks/{id}/constraints.
    """
    m = get_mode(mode, modes)
    normalized = [normalize_host(h) for h in (scope_hosts or []) if str(h).strip()]
    # de-dup, preserve order
    seen: set = set()
    hosts = []
    for h in normalized:
        if h not in seen:
            seen.add(h)
            hosts.append(h)

    if m.get("require_scope") and not hosts:
        raise ModeError(f"mode {m['name']!r} requires at least one scope host")

    if not goal or not goal.strip():
        raise ModeError("a goal is required")
    check_goal(goal)

    rules = []
    if m.get("allowlist_from_scope"):
        kind = m.get("allow_rule_kind", "exact_domain")
        for h in hosts:
            rules.append({
                "enabled": True,
                "action": "allow",
                "kind": kind,
                "pattern": h,
                "note": f"policy mode:{m['name']} scope",
            })

    timeout = int(timeout_seconds if timeout_seconds is not None else m.get("default_timeout_seconds", 1800))
    body = {
        "name": name or f"{m['label']} - {hosts[0] if hosts else 'intel'}",
        "goal": goal.strip(),
        "description": (description or _default_description(m, hosts, goal)).strip(),
        "target_gate": bool(m.get("target_gate", False)),
        "seed_first_intent": bool(m.get("seed_first_intent", False)),
        "timeout_seconds": timeout,
        "intercept_rules": rules,
    }
    if llm_profile_ids:
        body["llm_profile_ids"] = [int(x) for x in llm_profile_ids]
    if llm_rotate is not None:
        body["llm_rotate"] = bool(llm_rotate)
    if credentials:
        body["credentials"] = list(credentials)

    _assert_safe(m, body)
    return body, list(m.get("constraints", []))


def _default_description(m: dict, hosts, goal: str) -> str:
    scope = ", ".join(hosts) if hosts else "no live target (intel/passive only)"
    return (
        f"{m['label']} mode ({m['summary']}). SCOPE: {scope} ONLY - do not touch any "
        f"other host or third party. Goal: {goal.strip()}"
    )


def _assert_safe(m: dict, body: dict) -> None:
    """Fail closed: a mode must never emit a body that weakens a gate."""
    # target_gate must match the preset (never silently off when the mode wants it on)
    if bool(body["target_gate"]) != bool(m.get("target_gate", False)):
        raise ModeError("internal: target_gate does not match the mode preset")
    for r in body.get("intercept_rules", []):
        if r.get("action") not in ("allow", "block"):
            raise ModeError(f"internal: bad rule action {r.get('action')!r}")
        if r.get("action") == "allow" and not _HOST_RE.match(str(r.get("pattern", ""))):
            raise ModeError(f"internal: allow rule pattern is not a bare host: {r.get('pattern')!r}")
    # A scoped mode must carry a non-empty allow-whitelist, or it is unscoped.
    if m.get("allowlist_from_scope") and not any(
        r.get("action") == "allow" for r in body.get("intercept_rules", [])
    ):
        raise ModeError(f"mode {m['name']!r} produced no allow-whitelist; refusing an unscoped task")
