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


class ModeError(ValueError):
    pass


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
