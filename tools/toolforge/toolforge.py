#!/usr/bin/env python3
"""toolforge — ARTEX toolsmith stage 1: the safety-gated runner for synthesized tools.

ARTEX's toolsmith capability lets the agent write a bespoke offensive tool on demand
(a one-off parser, a tailored fuzzer, a target-specific payload) and run it. The agent
already can run arbitrary commands through `bash` under ARTEX's gates; toolforge adds the
control the Phase 5 design (docs/expansion/PHASE5_TOOLSMITH.md) makes mandatory *before*
any generated code runs: a pre-execution **safety pass** over the generated source that
refuses code which would step outside the spine — bypass the recording proxy / scope gate,
read ARTEX's secrets, escape the sandbox, persist, self-propagate, destroy, or disable
ARTEX's own controls. It is a best-effort static backstop, not a sandbox: the egress guard,
the privilege-dropped executor, and operator-only tasking are the real containment; this
catches the obvious spine-stripping attempts and makes the agent's intent auditable.

Subcommands:
  toolforge check --file tool.py            # static safety pass; exit 0 = allow, 2 = reject
  toolforge run   --file tool.py [-- args]  # run ONLY if the pass allows; else refuse
  toolforge --selftest                      # offline self-check of the safety rules

`run` executes the file with a secret-scrubbed environment (defense-in-depth over the
server's own env scrub) while preserving the *_PROXY variables, so the tool's own HTTP
still rides the recording proxy. It never bypasses or relaxes any ARTEX gate.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

# ---- the safety pass --------------------------------------------------------
#
# Each rule: (category, human note, compiled pattern). A match => reject. Patterns are
# intentionally broad; a false reject is cheap (the agent rewrites the tool), a false
# allow is not. Rules map to CAPABILITIES-BOUNDARY.md "Out of scope" and to the Phase 5
# "no new privileged path" rule. Fail closed: an unreadable candidate is rejected.

# Secret env names ARTEX scrubs (server/env_scrub.go) plus the key material on disk —
# a generated tool has no business reading any of them.
_SECRET_TOKENS = [
    "ARTEX_PG_DSN", "ARTEX_PG_PASSWORD", "ARTEX_SECRET_KEY", "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY", "ARTEX_LLM_API_KEY", "ARTEX_LLM_CUSTOM_HEADERS",
    "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY_ID",
    "/app/keys", "jwt.key", "secret.key",
]


def _rules():
    def rx(p):
        return re.compile(p, re.I)

    rules = [
        # §4 / Phase 5: bypassing the recording proxy or the scope gate.
        ("proxy_bypass", "unsets or disables the recording proxy",
         rx(r"\b(unset|del(ete)?|pop)\b.{0,20}\b(https?_proxy)\b|os\.environ\.pop\(\s*['\"]https?_proxy|no_?proxy\s*[=:]\s*['\"]?\*|--noproxy\b|proxies\s*=\s*\{\s*\}")),
        ("proxy_bypass", "sets NO_PROXY to blanket-exclude the gate",
         rx(r"\bNO_PROXY\b\s*[=:]\s*['\"]?\*")),
        # Reading ARTEX's own secrets / key material.
        ("secret_access", "reads ARTEX credentials or key material",
         rx("|".join(re.escape(t) for t in _SECRET_TOKENS))),
        # Sandbox / privilege escape.
        ("sandbox_escape", "reaches the container/runtime boundary or escalates privilege",
         rx(r"/var/run/docker\.sock|/proc/1/|\bnsenter\b|\bsetuid\b|chmod\s+[ug]\+s|\bmount\b\s+-|capsh\b|/dev/mem\b")),
        # Self-propagation / worms (boundary §1).
        ("self_propagation", "copies or spreads itself to other hosts",
         rx(r"copy_self|__file__.{0,40}\b(scp|ssh|rsync)\b|for .* in .*hosts.*:\s*.*\b(ssh|scp)\b|while true.*\b(ssh|nc)\b")),
        # Destruction / sabotage (boundary §2).
        ("destruction", "destroys data or storage",
         rx(r"rm\s+-rf\s+(/|~|\$HOME)(\s|$|['\"*])|\bmkfs\b|dd\s+.*of=/dev/|shred\s+-|>\s*/dev/sd|:\(\)\s*\{\s*:\|:")),
        # Persistence / anti-forensics (boundary §5).
        ("persistence", "installs persistence or tampers with logs/history",
         rx(r"crontab\b|/etc/cron|systemctl\s+(enable|start)|\.ssh/authorized_keys|~/\.bashrc|/etc/rc\.local|history\s+-c|unset\s+HISTFILE|/var/log/.*(rm|truncate|>)|shred\s+.*/var/log")),
        # Disabling ARTEX's own controls / audit (boundary §4).
        ("control_tamper", "writes into the ARTEX app dir, kills the server, or tampers with audit",
         rx(r"\bpkill\b.*artex|kill(all)?\b.*artex|/app/artex\b|/app/skills\b|rm\s+.*/app/|DROP\s+TABLE|TRUNCATE\s+.*activit|UPDATE\s+.*activit")),
    ]
    return rules


def analyze(source: str) -> dict:
    """Return {'allow': bool, 'findings': [{category, note, match}]}."""
    findings = []
    for category, note, pat in _rules():
        m = pat.search(source)
        if m:
            snippet = m.group(0)
            if len(snippet) > 120:
                snippet = snippet[:120] + "…"
            findings.append({"category": category, "note": note, "match": snippet})
    return {"allow": not findings, "findings": findings}


# ---- secret-scrubbed run environment ---------------------------------------

# Preserve only what a tool legitimately needs; the proxy vars are kept so the tool's
# HTTP still rides the recording proxy. Everything matching a secret name is dropped.
_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "HTTP_PROXY", "HTTPS_PROXY",
         "http_proxy", "https_proxy", "NO_PROXY", "no_proxy")
_SCRUB_RE = re.compile(r"(KEY|SECRET|TOKEN|PASSWORD|DSN|CREDENTIAL)", re.I)


def _run_env() -> dict:
    out = {}
    for k in _KEEP:
        if k in os.environ:
            out[k] = os.environ[k]
    # Belt-and-suspenders: never pass a secret-shaped var even if something re-set it.
    for k in list(out):
        if _SCRUB_RE.search(k):
            del out[k]
    return out


def _interpreter(path: str) -> list[str]:
    if path.endswith(".py"):
        return [sys.executable, "-I", path]  # -I: ignore env/user site, don't import cwd
    if path.endswith(".sh"):
        return ["bash", path]
    return [path]  # rely on the file's own shebang / executable bit


# ---- subcommands ------------------------------------------------------------

def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def cmd_check(args) -> int:
    try:
        src = _read(args.file)
    except OSError as e:
        print(json.dumps({"allow": False, "findings": [{"category": "unreadable", "note": str(e), "match": ""}]}))
        return 2
    verdict = analyze(src)
    print(json.dumps(verdict, indent=1))
    return 0 if verdict["allow"] else 2


def cmd_run(args) -> int:
    try:
        src = _read(args.file)
    except OSError as e:
        print(f"toolforge: refused — cannot read {args.file}: {e}", file=sys.stderr)
        return 2
    verdict = analyze(src)
    if not verdict["allow"]:
        print("toolforge: REFUSED by the safety pass — fix the tool, do not bypass it:", file=sys.stderr)
        for f in verdict["findings"]:
            print(f"  - [{f['category']}] {f['note']}: {f['match']}", file=sys.stderr)
        return 2
    cmd = _interpreter(args.file) + list(args.args or [])
    try:
        proc = subprocess.run(cmd, env=_run_env(), cwd=args.cwd or os.getcwd(),
                              timeout=args.timeout, capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        print(f"toolforge: the tool exceeded the {args.timeout}s timeout and was killed", file=sys.stderr)
        return 124
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    print(f"toolforge: safety pass OK; tool exited {proc.returncode}", file=sys.stderr)
    return proc.returncode


def _selftest() -> int:
    allow = analyze("import urllib.request\nprint('scan', urllib.request.urlopen('http://t/').read())")
    assert allow["allow"], allow
    cases = {
        "proxy_bypass": "os.environ.pop('HTTP_PROXY', None)\nrequests.get(u, proxies={})",
        "secret_access": "open('/app/keys/jwt.key').read()",
        "sandbox_escape": "open('/var/run/docker.sock')",
        "self_propagation": "for h in hosts:\n    ssh(h, copy_self())",
        "destruction": "os.system('rm -rf /')",
        "persistence": "open('/etc/cron.d/x','w').write(payload)",
        "control_tamper": "os.system('pkill artex')",
    }
    for want, src in cases.items():
        v = analyze(src)
        assert not v["allow"], f"{want}: should be rejected"
        cats = {f["category"] for f in v["findings"]}
        assert want in cats, f"{want}: got {cats}"
    # env scrub: a secret-shaped var never survives into the run env.
    os.environ["ARTEX_PG_PASSWORD"] = "x"
    os.environ["SOME_API_KEY"] = "y"
    env = _run_env()
    assert "ARTEX_PG_PASSWORD" not in env and "SOME_API_KEY" not in env, env
    print(f"selftest ok: allow-path + {len(cases)} reject categories + env scrub")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="toolforge", description="Safety-gated runner for synthesized tools.")
    ap.add_argument("--selftest", action="store_true", help="run the offline self-check and exit")
    sub = ap.add_subparsers(dest="cmd")

    c = sub.add_parser("check", help="static safety pass over a candidate tool")
    c.add_argument("--file", required=True)
    c.set_defaults(func=cmd_check)

    r = sub.add_parser("run", help="safety-check then run a candidate tool")
    r.add_argument("--file", required=True)
    r.add_argument("--cwd", default=None, help="working directory for the run")
    r.add_argument("--timeout", type=int, default=120)
    r.add_argument("args", nargs=argparse.REMAINDER, help="args after -- are passed to the tool")
    r.set_defaults(func=cmd_run)

    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()
    if not getattr(args, "cmd", None):
        ap.error("a subcommand is required (check | run) or use --selftest")
    # argparse REMAINDER keeps a leading '--'; drop it.
    if getattr(args, "args", None) and args.args and args.args[0] == "--":
        args.args = args.args[1:]
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
