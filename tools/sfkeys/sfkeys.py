#!/usr/bin/env python3
"""sfkeys — inject SpiderFoot per-module API keys from the deployment secret store
into a run-scoped SpiderFoot config database, without the keys ever touching the
command line (and so never the ARTEX activity trace).

SpiderFoot CLI scans overlay saved config at scan time
(`sf.py`: configUnserialize(dbh.configGet(), sfConfig)), and the DB location is
controlled by $SPIDERFOOT_DATA. So the keyed-scan flow is:

    export SPIDERFOOT_DATA="$RUNDIR/sf-data"
    sfkeys --apply --data "$SPIDERFOOT_DATA"      # seeds keys from SFKEY_* env
    spiderfoot -s <target> -m <modules> -o json   # reads the same DB

Secret-store convention: one environment variable per module option, named
    SFKEY_<module>__<opt>          e.g. SFKEY_sfp_shodan__api_key
The part after SFKEY_ is split on the first "__" into <module> and <opt>, both
lower-cased, to form SpiderFoot's config key "<module>:<opt>" (module must start
with "sfp_"). Values come only from the environment; this tool never accepts a
key on the command line, never prints a key value, and never logs one.

The SpiderFoot API-key sources still reach their providers through the recording
proxy and the dial-time scope gate, like any other egress — this only supplies
the credential, it does not change where SpiderFoot connects.
"""

import argparse
import os
import sys

ENV_PREFIX = "SFKEY_"


def env_to_config(environ):
    """Pure mapping: {env name: value} -> ({"module:opt": value}, [(env, reason)]).

    Never returns or logs values except as the mapped config value; callers that
    print must print keys only.
    """
    config = {}
    skipped = []
    for name in sorted(environ):
        if not name.startswith(ENV_PREFIX):
            continue
        body = name[len(ENV_PREFIX):]
        if "__" not in body:
            skipped.append((name, "no '__' module/opt separator"))
            continue
        module, opt = body.split("__", 1)
        module = module.lower()
        opt = opt.lower()
        if not module.startswith("sfp_"):
            skipped.append((name, "module does not start with 'sfp_'"))
            continue
        if not opt:
            skipped.append((name, "empty option name"))
            continue
        if environ[name] == "":
            skipped.append((name, "empty value"))
            continue
        config[f"{module}:{opt}"] = environ[name]
    return config, skipped


def cmd_list(environ):
    """Print the config keys that WOULD be set and their source env var. No values."""
    config, skipped = env_to_config(environ)
    # Reverse-map config key -> source env name for display (keys only).
    for name in sorted(environ):
        if not name.startswith(ENV_PREFIX):
            continue
    for key in sorted(config):
        src = ENV_PREFIX + key.replace(":", "__")
        print(f"set   {key}   (from {src})")
    for name, reason in skipped:
        print(f"skip  {name}   ({reason})")
    print(f"total: {len(config)} key(s) would be set, {len(skipped)} skipped")
    return 0


def cmd_apply(environ, data_dir):
    """Seed the config keys into $data_dir/spiderfoot.db via SpiderFoot's own API."""
    config, skipped = env_to_config(environ)
    if not config:
        print("sfkeys: no SFKEY_* keys to apply", file=sys.stderr)
        return 0
    os.makedirs(data_dir, exist_ok=True)
    # Make the baked SpiderFoot importable without relying on PYTHONPATH (so the
    # tool can still run under python -I); SPIDERFOOT_HOME overrides the default.
    sf_home = os.environ.get("SPIDERFOOT_HOME", "/opt/spiderfoot")
    if sf_home not in sys.path:
        sys.path.insert(0, sf_home)
    try:
        from spiderfoot import SpiderFootDb  # only needed for the live write
    except Exception as e:  # pragma: no cover - depends on the baked image
        print(f"sfkeys: SpiderFoot not importable: {e}", file=sys.stderr)
        return 2
    db = SpiderFootDb({"__database": f"{data_dir}/spiderfoot.db"}, init=True)
    db.configSet(config)
    # Print keys only, never values.
    for key in sorted(config):
        print(f"applied {key}")
    print(f"sfkeys: applied {len(config)} key(s) to {data_dir}/spiderfoot.db")
    return 0


def selftest():
    env = {
        "SFKEY_sfp_shodan__api_key": "AAA",
        "SFKEY_SFP_VIRUSTOTAL__API_KEY": "BBB",  # upper-cased input is accepted
        "SFKEY_sfp_hunter__api_key": "",         # empty value -> skip
        "SFKEY_bad__api_key": "CCC",             # not sfp_ -> skip
        "SFKEY_sfp_noopt": "DDD",                # no '__' -> skip
        "PATH": "/usr/bin",                      # unrelated -> ignored
    }
    config, skipped = env_to_config(env)
    assert config == {
        "sfp_shodan:api_key": "AAA",
        "sfp_virustotal:api_key": "BBB",
    }, config
    assert len(skipped) == 3, skipped
    # No value must appear in the list output.
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        cmd_list(env)
    out = buf.getvalue()
    for secret in ("AAA", "BBB", "CCC", "DDD"):
        assert secret not in out, f"secret {secret!r} leaked into --list output"
    assert "sfp_shodan:api_key" in out and "sfp_virustotal:api_key" in out, out
    print("sfkeys selftest OK")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Inject SpiderFoot API keys from SFKEY_* env into a run-scoped config DB.")
    p.add_argument("--selftest", action="store_true", help="Run internal self-tests and exit.")
    p.add_argument("--list", action="store_true", help="Show which keys would be set (keys only, no values).")
    p.add_argument("--apply", action="store_true", help="Seed the keys into the SpiderFoot config DB.")
    p.add_argument("--data", metavar="DIR", help="SpiderFoot data dir ($SPIDERFOOT_DATA); the DB is <DIR>/spiderfoot.db.")
    args = p.parse_args(argv)

    if args.selftest:
        return selftest()
    if args.list:
        return cmd_list(os.environ)
    if args.apply:
        data = args.data or os.environ.get("SPIDERFOOT_DATA")
        if not data:
            print("sfkeys: --apply needs --data DIR or $SPIDERFOOT_DATA", file=sys.stderr)
            return 2
        return cmd_apply(os.environ, data)
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
