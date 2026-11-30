#!/usr/bin/env python3
"""artex-policy: run ARTEX in a named operational mode, or a release workflow.

Composes ARTEX's existing per-task guardrails (target_gate, exact_domain
allow-whitelist, deny constraints) into the three blueprint modes (research /
assessment / laboratory) and the staged release-security workflow.

Auth (no secrets in argv): set one of ARTEX_TOKEN, ARTEX_JWT_KEY (path to
jwt.key), ARTEX_JWT_KEY_DIR, or ARTEX_PASSWORD. Base URL: ARTEX_BASE
(default http://localhost:8787) or --base.

Examples:
  # Reproduce the ONYX recon run as a repeatable, gated operation:
  python3 scripts/policy/cli.py run --mode assessment \\
      --scope plts.ai,www.plts.ai --goal "recon baseline of the app"

  # Dry-run the release pipeline (no tasks created):
  python3 scripts/policy/cli.py release --scope staging.example.com --dry-run
"""
from __future__ import annotations

import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import api as api_mod       # noqa: E402
import bundle as bundle_mod  # noqa: E402
import modes as modes_mod   # noqa: E402
import runner as runner_mod  # noqa: E402

DEFAULT_WORKFLOW = os.path.join(_HERE, "workflows", "release.json")


def _split(csv: str):
    return [x.strip() for x in (csv or "").split(",") if x.strip()]


def _profiles(arg: str):
    return [int(x) for x in _split(arg)] or None


def _client(args) -> api_mod.ArtexApi:
    base = args.base or api_mod.DEFAULT_BASE
    token = api_mod.resolve_token(base)
    return api_mod.ArtexApi(base, token)


def cmd_modes(args) -> int:
    modes = modes_mod.load_modes()
    for name, m in modes.items():
        print(f"{name:12} target_gate={str(m.get('target_gate', False)):5} "
              f"scope={'required' if m.get('require_scope') else 'optional':8} "
              f"noise~{m.get('recommended_noise_profile', '-')}  {m.get('summary', '')}")
    return 0


def cmd_run(args) -> int:
    if args.dry_run:
        body, constraints = modes_mod.build_task_body(
            args.mode, _split(args.scope), args.goal,
            llm_profile_ids=_profiles(args.llm_profiles),
            timeout_seconds=args.timeout,
        )
        print(json.dumps({"POST /api/tasks": body, "constraints": constraints}, indent=2))
        return 0

    gate_cfg = {"fail_on_severity": args.fail_on} if args.fail_on else None
    res = runner_mod.run_mode(
        _client(args),
        mode=args.mode,
        scope_hosts=_split(args.scope),
        goal=args.goal,
        llm_profile_ids=_profiles(args.llm_profiles),
        timeout_seconds=args.timeout,
        gate_cfg=gate_cfg,
        report_dir=args.report_dir,
    )
    print(json.dumps({k: res[k] for k in ("task_id", "status", "mode", "gate", "report_path")}, indent=2))
    g = res["gate"]
    return 0 if (g["passed"] or not g["blocking"]) else 2


def cmd_source_audit(args) -> int:
    if bool(args.source_name) == bool(args.source):
        print("error: provide exactly one of --source-name (mounted) or --source (local path to upload)",
              file=sys.stderr)
        return 1

    if args.dry_run:
        if args.source_name:
            loc = modes_mod.mount_source_location(args.source_name, args.mount_root)
            label = f"mounted source {modes_mod.validate_source_name(args.source_name)}"
        else:
            # Show the goal without packing/uploading or creating anything.
            loc = f"{args.data_root.rstrip('/')}/drafts/<staged>/uploads/<archive>"
            label = f"uploaded archive from {args.source}"
        goal = modes_mod.source_audit_goal(loc, label=label)
        body, constraints = modes_mod.build_task_body(
            "source-audit", [], goal,
            llm_profile_ids=_profiles(args.llm_profiles), timeout_seconds=args.timeout,
        )
        print(json.dumps({"POST /api/tasks": body, "constraints": constraints}, indent=2))
        return 0

    gate_cfg = {"fail_on_severity": args.fail_on} if args.fail_on else None
    res = runner_mod.run_source_audit(
        _client(args),
        source_name=args.source_name or None,
        source_path=args.source or None,
        mount_root=args.mount_root,
        data_root=args.data_root,
        llm_profile_ids=_profiles(args.llm_profiles),
        timeout_seconds=args.timeout,
        gate_cfg=gate_cfg,
        report_dir=args.report_dir,
    )
    print(json.dumps({k: res[k] for k in ("task_id", "status", "mode", "gate", "report_path", "source")}, indent=2))
    g = res["gate"]
    return 0 if (g["passed"] or not g["blocking"]) else 2


def cmd_cloud_audit(args) -> int:
    if args.dry_run:
        goal = modes_mod.cloud_audit_goal(args.provider, account=args.account)
        body, constraints = modes_mod.build_task_body(
            "cloud-audit", [], goal,
            llm_profile_ids=_profiles(args.llm_profiles), timeout_seconds=args.timeout,
        )
        print(json.dumps({"POST /api/tasks": body, "constraints": constraints}, indent=2))
        return 0

    gate_cfg = {"fail_on_severity": args.fail_on} if args.fail_on else None
    res = runner_mod.run_cloud_audit(
        _client(args),
        provider=args.provider,
        account=args.account or None,
        llm_profile_ids=_profiles(args.llm_profiles),
        timeout_seconds=args.timeout,
        gate_cfg=gate_cfg,
        report_dir=args.report_dir,
    )
    print(json.dumps({k: res[k] for k in ("task_id", "status", "mode", "gate", "report_path", "cloud")}, indent=2))
    g = res["gate"]
    return 0 if (g["passed"] or not g["blocking"]) else 2


def cmd_bundle(args) -> int:
    out = args.out or f"./bundle-task-{args.task}"
    res = runner_mod.collect_bundle(
        _client(args),
        args.task,
        out_dir=out,
        with_traffic=not args.no_traffic,
        authorization=args.authorization,
        sign_cmd=args.sign_cmd or None,
        tar=args.tar,
    )
    print(json.dumps(res, indent=2))
    return 0


def cmd_verify_bundle(args) -> int:
    target = args.bundle
    tmp = None
    try:
        if os.path.isfile(target):
            import tarfile
            import tempfile
            tmp = tempfile.mkdtemp(prefix="artex-verify-")
            with tarfile.open(target, "r:*") as tf:
                try:
                    tf.extractall(tmp, filter="data")  # py3.12+ safe extraction
                except TypeError:
                    tf.extractall(tmp)
            entries = [os.path.join(tmp, e) for e in os.listdir(tmp)]
            dirs = [e for e in entries if os.path.isdir(e)]
            target = dirs[0] if len(dirs) == 1 else tmp
        res = bundle_mod.verify_bundle(target, verify_cmd=args.verify_cmd or None)
    finally:
        if tmp:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)
    print(json.dumps(res, indent=2))
    if res["ok"]:
        print("OK: bundle intact and seal verified.", file=sys.stderr)
    else:
        print("FAIL: " + "; ".join(res["problems"]), file=sys.stderr)
    return 0 if res["ok"] else 2


def cmd_release(args) -> int:
    wf = runner_mod.load_workflow(args.workflow)
    ctx = {"scope": ", ".join(_split(args.scope))}
    if args.dry_run:
        print(runner_mod.describe_workflow(wf, ctx))
        # also validate each stage body builds
        for st in wf["stages"]:
            modes_mod.build_task_body(st["mode"], _split(args.scope), runner_mod.render_goal(st["goal"], ctx),
                                      timeout_seconds=st.get("timeout_seconds"))
        print("\nall stages validate.")
        return 0

    res = runner_mod.run_release(
        _client(args), wf,
        scope_hosts=_split(args.scope),
        ctx=ctx,
        llm_profile_ids=_profiles(args.llm_profiles),
        report_dir=args.report_dir,
    )
    summary = {
        "workflow": res["workflow"],
        "passed": res["passed"],
        "stages": [{"stage": s["stage"], "task_id": s["task_id"],
                    "gate_passed": s["gate"]["passed"], "blocking": s["gate"]["blocking"]}
                   for s in res["stages"]],
    }
    print(json.dumps(summary, indent=2))
    return 0 if res["passed"] else 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="artex-policy", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base", default=None, help="ARTEX base URL (default $ARTEX_BASE or http://localhost:8787)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("modes", help="list the available operational modes").set_defaults(func=cmd_modes)

    r = sub.add_parser("run", help="run one mode-configured task")
    r.add_argument("--mode", required=True, help="research | assessment | laboratory")
    r.add_argument("--scope", default="", help="comma-separated hosts, e.g. plts.ai,www.plts.ai")
    r.add_argument("--goal", required=True, help="the task goal")
    r.add_argument("--llm-profiles", default="", dest="llm_profiles", help="comma-separated LLM profile ids")
    r.add_argument("--timeout", type=int, default=None, help="override the mode's default timeout (seconds)")
    r.add_argument("--fail-on", default=None, dest="fail_on",
                   help="gate: fail if any finding is at/above this severity (low|medium|high|critical)")
    r.add_argument("--report-dir", default=None, dest="report_dir", help="write the ARTEX markdown report here")
    r.add_argument("--dry-run", action="store_true", help="print the task body + constraints; create nothing")
    r.set_defaults(func=cmd_run)

    sa = sub.add_parser("source-audit", help="white-box scan of operator-provisioned source (no live target, no egress)")
    sa.add_argument("--source-name", default=None, dest="source_name",
                    help="bare label of a dir under the read-only mount, e.g. myapp => /srv/artex-source/myapp")
    sa.add_argument("--source", default=None,
                    help="local path (a directory or an archive) to pack and stage via the upload channel")
    sa.add_argument("--mount-root", default=modes_mod.SOURCE_MOUNT_ROOT, dest="mount_root",
                    help=f"container path of the source mount (default {modes_mod.SOURCE_MOUNT_ROOT})")
    sa.add_argument("--data-root", default="/app/data", dest="data_root",
                    help="server data dir, for the staged-archive path (default /app/data)")
    sa.add_argument("--llm-profiles", default="", dest="llm_profiles", help="comma-separated LLM profile ids")
    sa.add_argument("--timeout", type=int, default=None, help="override the mode's default timeout (seconds)")
    sa.add_argument("--fail-on", default=None, dest="fail_on",
                    help="gate: fail if any finding is at/above this severity (low|medium|high|critical)")
    sa.add_argument("--report-dir", default=None, dest="report_dir", help="write the ARTEX markdown report here")
    sa.add_argument("--dry-run", action="store_true", help="print the task body + constraints; create/upload nothing")
    sa.set_defaults(func=cmd_source_audit)

    ca = sub.add_parser("cloud-audit",
                        help="read-only AWS cloud posture scan (Prowler/ScoutSuite); read-only credentials "
                             "must already be in the ARTEX agent environment — they are never passed here")
    ca.add_argument("--provider", default="aws", help="cloud provider (aws only today)")
    ca.add_argument("--account", default=None,
                    help="descriptive account label for the goal text (optional; the account is defined by "
                         "the credentials in the agent environment, not by this flag)")
    ca.add_argument("--llm-profiles", default="", dest="llm_profiles", help="comma-separated LLM profile ids")
    ca.add_argument("--timeout", type=int, default=None, help="override the mode's default timeout (seconds)")
    ca.add_argument("--fail-on", default=None, dest="fail_on",
                    help="gate: fail if any finding is at/above this severity (low|medium|high|critical)")
    ca.add_argument("--report-dir", default=None, dest="report_dir", help="write the ARTEX markdown report here")
    ca.add_argument("--dry-run", action="store_true", help="print the task body + constraints; create nothing")
    ca.set_defaults(func=cmd_cloud_audit)

    b = sub.add_parser("bundle", help="assemble a signed evidence bundle for a completed task")
    b.add_argument("--task", type=int, required=True, help="the completed task id")
    b.add_argument("--out", default=None, help="bundle directory (default ./bundle-task-<id>)")
    b.add_argument("--no-traffic", action="store_true", dest="no_traffic",
                   help="omit the per-finding evidence zip (recorded request/response traffic)")
    b.add_argument("--authorization", default=None,
                   help="scope-provenance note recorded in the manifest (ticket, who scoped it, when)")
    b.add_argument("--sign-cmd", default=None, dest="sign_cmd",
                   help="external asymmetric signer reading the manifest on stdin, e.g. "
                        "'openssl dgst -sha256 -sign priv.pem' (default: HMAC-SHA256 from "
                        "ARTEX_BUNDLE_KEY / jwt.key)")
    b.add_argument("--tar", action="store_true", help="also emit <out>.tgz")
    b.set_defaults(func=cmd_bundle)

    vb = sub.add_parser("verify-bundle", help="re-hash and verify a bundle's seal (offline)")
    vb.add_argument("--bundle", required=True, help="bundle directory or .tgz")
    vb.add_argument("--verify-cmd", default=None, dest="verify_cmd",
                    help="external verifier for an asymmetric seal; {sig} is the signature file, "
                         "manifest bytes on stdin, e.g. "
                         "'openssl dgst -sha256 -verify pub.pem -signature {sig}'")
    vb.set_defaults(func=cmd_verify_bundle)

    rel = sub.add_parser("release", help="run the staged release-security workflow")
    rel.add_argument("--scope", default="", help="comma-separated hosts for every stage")
    rel.add_argument("--workflow", default=DEFAULT_WORKFLOW, help="workflow json (default workflows/release.json)")
    rel.add_argument("--llm-profiles", default="", dest="llm_profiles", help="comma-separated LLM profile ids")
    rel.add_argument("--report-dir", default=None, dest="report_dir", help="write per-stage markdown reports here")
    rel.add_argument("--dry-run", action="store_true", help="print the ordered stages and validate; create nothing")
    rel.set_defaults(func=cmd_release)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (modes_mod.ModeError, api_mod.ApiError, bundle_mod.BundleError,
            ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
