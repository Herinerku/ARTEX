#!/usr/bin/env python3
"""Orchestration: run one mode-configured task, or a staged release workflow.

Composes api + modes + gate. Everything here talks to a live ARTEX; the pure
logic it depends on (modes.build_task_body, gate.evaluate_gate) is unit-tested
separately without a server.
"""
from __future__ import annotations

import base64
import io
import json
import os
import secrets
import tarfile
import time

import bundle as bundle_mod
import gate as gate_mod
import modes as modes_mod
from api import ApiError, ArtexApi

# Policy-layer version, and the scanner versions baked into the ARTEX image
# (see docs/expansion/PHASE1_SCANNERS.md). Declared here as run provenance;
# update alongside the Dockerfile pins.
POLICY_VERSION = "artex-policy/1"
SCANNER_VERSIONS = {
    "trivy": "v0.76.2",
    "gitleaks": "v8.30.1",
    "semgrep": "v1.187.0",
}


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


def _pack_source(path: str) -> tuple[str, bytes]:
    """Turn a local source path into (filename, bytes) for upload.

    A directory is packed into a single ``<base>.tgz`` (so the server's filename
    flattening is irrelevant and one file carries the whole tree, ``.git``
    included for secret-history scans). An existing file (an archive the operator
    already built) is read as-is.
    """
    if os.path.isdir(path):
        base = os.path.basename(os.path.normpath(path)) or "source"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            tf.add(path, arcname=base)
        return f"{base}.tgz", buf.getvalue()
    if os.path.isfile(path):
        with open(path, "rb") as fh:
            return os.path.basename(path), fh.read()
    raise FileNotFoundError(f"source path not found: {path}")


def run_source_audit(
    api: ArtexApi,
    *,
    source_name: str | None = None,
    source_path: str | None = None,
    mount_root: str = modes_mod.SOURCE_MOUNT_ROOT,
    data_root: str = "/app/data",
    name: str | None = None,
    llm_profile_ids=None,
    timeout_seconds: int | None = None,
    gate_cfg: dict | None = None,
    report_dir: str | None = None,
    poll_s: int = 20,
) -> dict:
    """White-box source audit: scan operator-provisioned first-party source.

    Exactly one channel:
      - ``source_name``: a bare label under the read-only mount
        (``<mount_root>/<name>``) — present before the task exists, so the task
        seeds immediately.
      - ``source_path``: a local directory or archive. It is packed and staged
        (POST /api/chat/upload?scope=staging) to ``drafts/<id>/uploads/`` BEFORE
        the task is created, so the source is in place before any worker runs —
        no startup race. Referenced by absolute path under ``data_root``.

    No live target, no egress (``source-audit`` mode carries an empty
    allow-whitelist). Returns the ``run_mode`` result plus a ``source`` record.
    """
    if bool(source_name) == bool(source_path):
        raise ValueError("provide exactly one of source_name (mounted) or source_path (upload)")

    staged = None
    if source_name:
        loc = modes_mod.mount_source_location(source_name, mount_root)
        label = f"mounted source {modes_mod.validate_source_name(source_name)}"
        _log(f"source: mounted tree {loc}")
    else:
        fname, data = _pack_source(source_path)
        draft = "srcaudit-" + secrets.token_hex(8)
        att = api.upload_file("staging", draft, fname, data)
        staged_name = (att.get("Name") if isinstance(att, dict) else None) or fname
        loc = f"{data_root.rstrip('/')}/drafts/{draft}/uploads/{staged_name}"
        label = f"uploaded archive {staged_name}"
        staged = {"draft": draft, "name": staged_name, "bytes": len(data)}
        _log(f"source: staged {len(data)} bytes -> {loc}")

    goal = modes_mod.source_audit_goal(loc, label=label)
    res = run_mode(
        api,
        mode="source-audit",
        scope_hosts=[],
        goal=goal,
        name=name or f"Source audit - {label}",
        llm_profile_ids=llm_profile_ids,
        timeout_seconds=timeout_seconds,
        gate_cfg=gate_cfg,
        report_dir=report_dir,
        poll_s=poll_s,
    )
    res["source"] = {"location": loc, "staged": staged}
    return res


def run_cloud_audit(
    api: ArtexApi,
    *,
    provider: str = "aws",
    account: str | None = None,
    name: str | None = None,
    llm_profile_ids=None,
    timeout_seconds: int | None = None,
    gate_cfg: dict | None = None,
    report_dir: str | None = None,
    poll_s: int = 20,
) -> dict:
    """Read-only cloud security-posture audit (Prowler / ScoutSuite).

    The account under review is defined by the READ-ONLY credentials the operator
    has placed in the ARTEX agent environment (e.g. an AWS SecurityAudit role's
    AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN) — this runner
    never handles or forwards a credential value. The ``cloud-audit`` mode runs with
    target_gate off and no host allow-list; the credential and the deny-constraints
    are the account boundary (see the mode's _scope_note). No live URL target.
    """
    prov = modes_mod.validate_cloud_provider(provider)
    goal = modes_mod.cloud_audit_goal(prov, account=account)
    label = f"{prov.upper()} account" + (f" {account.strip()}" if account and account.strip() else "")
    _log(f"cloud audit: {label} (credentials read from the agent environment, not forwarded here)")
    res = run_mode(
        api,
        mode="cloud-audit",
        scope_hosts=[],
        goal=goal,
        name=name or f"Cloud audit - {label}",
        llm_profile_ids=llm_profile_ids,
        timeout_seconds=timeout_seconds,
        gate_cfg=gate_cfg,
        report_dir=report_dir,
        poll_s=poll_s,
    )
    res["cloud"] = {"provider": prov, "account": (account or "").strip() or None}
    return res


def _token_subject(token: str) -> str | None:
    """Best-effort JWT subject (sub) for attribution — decode only, no verify."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        return str(claims.get("sub", "")) or None
    except Exception:  # noqa: BLE001 - attribution is advisory
        return None


def collect_bundle(
    api: ArtexApi,
    task_id: int,
    *,
    out_dir: str,
    with_traffic: bool = True,
    authorization: str | None = None,
    sign_cmd: str | None = None,
    producer_tools: dict | None = None,
    tar: bool = False,
    now_utc: str | None = None,
) -> dict:
    """Assemble a signed evidence bundle for a completed task.

    Pulls the report, findings, task record and (optionally) the per-finding
    evidence zip with its recorded traffic, hashes them into a canonical
    manifest, seals it (external asymmetric when ``sign_cmd`` is given, else
    HMAC from ARTEX_BUNDLE_KEY / jwt.key), and writes the bundle to ``out_dir``.
    """
    tid = int(task_id)
    _log(f"collecting evidence for task #{tid}")
    report_md = api.report_markdown(tid)
    findings = api.findings(tid)
    task = api.get_task(tid)

    artifacts: dict[str, bytes] = {
        "report.md": report_md.encode("utf-8"),
        "findings.json": bundle_mod.canonical_json(findings),
        "task.json": bundle_mod.canonical_json(task),
    }
    if with_traffic:
        try:
            artifacts["findings-evidence.zip"] = api.findings_evidence_zip(tid)
            _log(f"included findings-evidence.zip ({len(artifacts['findings-evidence.zip'])} bytes)")
        except ApiError as exc:
            _log(f"warning: evidence zip unavailable, omitting it: {exc}")

    provenance = {
        "task_id": tid,
        "operator": _token_subject(api.token) or "unknown",
        "authorization": authorization or "",
        "findings_count": len(findings),
    }
    for k in ("status", "goal", "created_at", "finished_at", "updated_at"):
        if isinstance(task, dict) and task.get(k) is not None:
            provenance[k] = task[k]

    created_at = now_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    manifest = bundle_mod.build_manifest(
        artifacts=artifacts,
        provenance=provenance,
        producer={"policy_layer": POLICY_VERSION, "tools": producer_tools or SCANNER_VERSIONS},
        created_at=created_at,
    )
    manifest_bytes = bundle_mod.canonical_json(manifest)
    signature = bundle_mod.sign_manifest(manifest_bytes, sign_cmd=sign_cmd)
    bundle_mod.write_bundle(out_dir, artifacts, manifest, signature)
    _log(f"bundle -> {out_dir}  (seal={signature['alg']})")

    tar_path = None
    if tar:
        tar_path = out_dir.rstrip("/") + ".tgz"
        base = os.path.basename(out_dir.rstrip("/")) or "bundle"
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(out_dir, arcname=base)
        _log(f"archive -> {tar_path}")

    return {
        "task_id": tid,
        "bundle_dir": out_dir,
        "tar_path": tar_path,
        "signature_alg": signature["alg"],
        "manifest_sha256": signature["manifest_sha256"],
        "artifacts": [e["path"] for e in manifest["artifacts"]],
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
