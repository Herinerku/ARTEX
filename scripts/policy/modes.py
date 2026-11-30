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

# Default container path of the read-only source-provisioning mount
# (docker-compose.yml: ./source-in -> /srv/artex-source:ro).
SOURCE_MOUNT_ROOT = "/srv/artex-source"

# A source name is one bare path label: letters/digits/_/- only. No dots (so it
# can never be read as a hostname by the seeder's parseTarget), no slashes or ".."
# (so it can never escape the mount root), bounded length.
_SOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ModeError(ValueError):
    pass


def validate_source_name(name: str) -> str:
    """Return the validated single-label source name, or raise ModeError.

    A name is a bare directory label under the read-only mount root. Dots,
    slashes, ``..`` and anything host-shaped are refused so the value can never
    widen into a path escape or be mistaken for a network target.
    """
    n = (name or "").strip()
    if not _SOURCE_NAME_RE.match(n):
        raise ModeError(
            f"invalid source name {name!r}: use one bare label matching "
            "[A-Za-z0-9_-] (no dots, slashes or '..') so it cannot escape the "
            "mount root or look like a host"
        )
    return n


def mount_source_location(name: str, mount_root: str = SOURCE_MOUNT_ROOT) -> str:
    """Absolute container path of a mounted source tree: <mount_root>/<name>."""
    return mount_root.rstrip("/") + "/" + validate_source_name(name)


def source_audit_goal(location: str, *, label: str | None = None) -> str:
    """Compose the [targetless] goal/seed text for a source-audit task.

    ``location`` is the on-disk path the scanners read (a mounted tree under the
    source mount, or an uploaded archive in the task work root). The goal is
    marked ``[targetless]`` so the server goal gate passes and the seeder parses
    no target from it; the location is a filesystem path, never a URL.
    """
    loc = (location or "").strip()
    if not loc:
        raise ModeError("a source location is required for a source audit")
    what = label or loc
    return (
        "[targetless] White-box pre-deployment source audit of the "
        f"operator-provisioned first-party material at {loc} ({what}). Run the "
        "white-box scanners offline — trivy (--skip-db-update --offline-scan), "
        "gitleaks and semgrep — against that single location only, write each "
        "tool's JSON into the work directory, and ingest it with "
        "ingest_scan_output. Make no network request to any host; there is no "
        "live target. Success is a documented set of verified supply-chain, "
        "secret and static-analysis findings (or a clean result) covering that "
        "source, with no out-of-scope path touched."
    )


# Cloud providers the cloud-audit mode supports today. AWS only; Azure/GCP are a
# later addition (the scanners support them, but the skills and credential model
# are written for AWS).
_CLOUD_PROVIDERS = {"aws"}

# An account label is descriptive only (it names the account in the goal text). It
# must not look like a host — no dots or slashes — so it can never be mistaken for a
# network target even if the [targetless] marker were ever stripped downstream.
_CLOUD_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9 _:-]{0,64}$")


def validate_cloud_provider(provider: str) -> str:
    p = (provider or "aws").strip().lower()
    if p not in _CLOUD_PROVIDERS:
        raise ModeError(
            f"unsupported cloud provider {provider!r}: only "
            f"{', '.join(sorted(_CLOUD_PROVIDERS))} is supported today"
        )
    return p


def cloud_audit_goal(provider: str = "aws", *, account: str | None = None) -> str:
    """Compose the [targetless] goal for a cloud-audit task.

    The account is defined by the read-only credentials the operator places in the
    task environment, not by a host, so the goal is marked ``[targetless]``: the
    server goal gate passes and the seeder parses no network target from it. The
    optional ``account`` label is descriptive only and is validated to a non-host
    shape so it can never read as a target.
    """
    p = validate_cloud_provider(provider)
    acct = (account or "").strip()
    if not _CLOUD_ACCOUNT_RE.match(acct):
        raise ModeError(
            f"invalid account label {account!r}: use letters, digits, space, '_', ':' "
            "or '-' only (no dots or slashes) so it cannot look like a host"
        )
    who = f" (account {acct})" if acct else ""
    return (
        "[targetless] Read-only cloud security-posture audit of the authorized "
        f"{p.upper()} account{who} using the read-only credentials provided in the "
        "task environment. Run prowler (prowler aws --output-formats json-ocsf -o . "
        "--output-filename prowler) and/or scout (scout aws --no-browser --report-dir "
        "."
        "), write each tool's JSON into the work directory, and ingest it with "
        "ingest_scan_output (prowler-json / scoutsuite-json). Make only read-only "
        "describe/list/get API calls and reach only AWS API endpoints — no write or "
        "state-changing call, and no other host. Confirm the account with "
        "aws sts get-caller-identity; never print, log, or persist a credential value. "
        "Success is a documented set of verified, read-only posture findings (or a "
        "clean result) for that one account, every finding confirmed by a read-only "
        "check."
    )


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
    seed_override: bool | None = None,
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
        "seed_first_intent": bool(m.get("seed_first_intent", False) if seed_override is None else seed_override),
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
    # An offline mode (source-audit) must carry NO intercept rules at all: it
    # reaches no network host, so there is nothing to allow and a stray rule
    # would quietly open egress.
    if m.get("offline") and body.get("intercept_rules"):
        raise ModeError(f"mode {m['name']!r} is offline; it must emit no intercept rules (got {len(body['intercept_rules'])})")
