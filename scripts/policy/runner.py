#!/usr/bin/env python3
"""Orchestration: run one mode-configured task, or a staged release workflow.

Composes api + modes + gate. Everything here talks to a live ARTEX; the pure
logic it depends on (modes.build_task_body, gate.evaluate_gate) is unit-tested
separately without a server.
"""
from __future__ import annotations

import json
import os
import time

import gate as gate_mod
import modes as modes_mod
from api import ArtexApi


def _log(msg: str) -> None:
    print(f"[policy] {msg}", flush=True)


def run_mode(
    api: ArtexApi,
    *,
    mode: str,
    scope_hosts,
    goal: str,
    name: str | None = None,
    description: str | None = None,
    llm_profile_ids=None,
    llm_rotate: bool | None = None,
    credentials=None,
    timeout_seconds: int | None = None,
    gate_cfg: dict | None = None,
    report_dir: str | None = None,
    poll_s: int = 20,
) -> dict:
    """Create a mode task, wait for it, pull findings, apply the gate.

    Returns a result dict with task_id, status, findings, gate result and the
    report path (if written). Raises on API failure.
    """
    body, constraints = modes_mod.build_task_body(
        mode, scope_hosts, goal,
        name=name, description=description,
        llm_profile_ids=llm_profile_ids, llm_rotate=llm_rotate,
        credentials=credentials, timeout_seconds=timeout_seconds,
    )
    m = modes_mod.get_mode(mode)
    _log(f"mode={m['label']} target_gate={body['target_gate']} "
         f"allow={[r['pattern'] for r in body['intercept_rules'] if r['action'] == 'allow']} "
         f"timeout={body['timeout_seconds']}s")

    tid = api.create_task(body)
    _log(f"created task #{tid} (auto-started)")
    for c in constraints:
        api.add_constraint(tid, c, "deny")
    if constraints:
        _log(f"applied {len(constraints)} deny-constraint(s)")

    budget = int(body["timeout_seconds"]) + 300  # grace over the task's own wall clock
    status = api.wait_terminal(tid, budget, poll_s=poll_s, on_status=lambda s: _log(f"task #{tid} status: {s}"))

    findings = api.findings(tid)
    result = gate_mod.evaluate_gate(findings, gate_cfg)
    _log("gate: " + gate_mod.summarize(result).replace("\n", "\n       "))

    report_path = None
    if report_dir:
        os.makedirs(report_dir, exist_ok=True)
        report_path = os.path.join(report_dir, f"task-{tid}.md")
        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write(api.report_markdown(tid))
        _log(f"report -> {report_path}")

    return {
        "task_id": tid,
        "status": status,
        "mode": m["name"],
        "findings": findings,
        "gate": result,
        "report_path": report_path,
    }


def load_workflow(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        wf = json.load(fh)
    if not isinstance(wf.get("stages"), list) or not wf["stages"]:
        raise ValueError(f"{path}: workflow has no stages")
    return wf


def render_goal(template: str, ctx: dict) -> str:
    out = template
    for k, v in ctx.items():
        out = out.replace("{" + k + "}", str(v))
    return out


def describe_workflow(wf: dict, ctx: dict) -> str:
    lines = [f"workflow: {wf.get('name', 'release')}  ({len(wf['stages'])} stages)"]
    for i, st in enumerate(wf["stages"], 1):
        g = st.get("gate", {})
        gate_desc = "advisory" if (g.get("advisory") or not g.get("fail_on_severity")) else f"fail>= {g['fail_on_severity']}"
        refs = st.get("standards", {})
        ref_s = (" standards=" + ",".join(v for vs in refs.values() for v in vs)) if refs else ""
        lines.append(
            f"  {i}. {st['stage']}  mode={st['mode']}  timeout={st.get('timeout_seconds', '-')}s  gate=[{gate_desc}]{ref_s}"
        )
    return "\n".join(lines)


def run_release(
    api: ArtexApi,
    wf: dict,
    *,
    scope_hosts,
    ctx: dict | None = None,
    llm_profile_ids=None,
    report_dir: str | None = None,
    stop_on_fail: bool = True,
) -> dict:
    """Run a workflow's stages in order; aggregate the gate results.

    A blocking stage failure stops the run (unless stop_on_fail is False). The
    aggregate ``passed`` is False if any blocking stage failed.
    """
    ctx = dict(ctx or {})
    ctx.setdefault("scope", ", ".join(scope_hosts or []))
    ctx.setdefault("source", "none given")
    stages_out = []
    overall_passed = True

    for st in wf["stages"]:
        goal = render_goal(st["goal"], ctx)
        _log(f"=== stage: {st['stage']} (mode={st['mode']}) ===")
        res = run_mode(
            api,
            mode=st["mode"],
            scope_hosts=scope_hosts,
            goal=goal,
            name=f"{wf.get('name', 'release')}:{st['stage']}:{ctx.get('scope', '')}",
            llm_profile_ids=llm_profile_ids,
            timeout_seconds=st.get("timeout_seconds"),
            gate_cfg=st.get("gate"),
            report_dir=report_dir,
        )
        res["stage"] = st["stage"]
        stages_out.append(res)
        if res["gate"]["blocking"] and not res["gate"]["passed"]:
            overall_passed = False
            _log(f"stage {st['stage']}: BLOCKING gate failed")
            if stop_on_fail:
                break

    return {"workflow": wf.get("name", "release"), "passed": overall_passed, "stages": stages_out}
