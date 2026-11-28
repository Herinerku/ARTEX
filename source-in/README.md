# `source-in/` — read-only source provisioning for white-box scans

This directory is bind-mounted **read-only** into the ARTEX container at
`/srv/artex-source` (see `docker-compose.yml`). It is the URL-free channel for
getting first-party **source trees, built images (as a saved tar), or IaC** into
a task so the white-box scanners (Trivy / Gitleaks / Semgrep) can read them —
without ever naming a repository URL in a task goal (which the seeder would treat
as a live target).

## Use

1. Place authorized first-party material in a **single-label** subdirectory:

   ```
   source-in/myapp/        # => /srv/artex-source/myapp inside the container
   ```

   The name must match `^[A-Za-z0-9_-]+$` (no dots, no slashes) so it can never
   be parsed as a hostname.

2. Run a source audit (no live target, no egress):

   ```bash
   ARTEX_PASSWORD=... python3 scripts/policy/cli.py source-audit --source-name myapp --fail-on high
   ```

See [`scripts/policy/README.md`](../scripts/policy/README.md) and
[`docs/expansion/PHASE1_SCANNERS.md`](../docs/expansion/PHASE1_SCANNERS.md).

## Guarantees

- **Read-only**: the agent can read the tree but can never modify it (`:ro`).
- **Outside the data dir**: the file-tool sandbox is confined to `/app/data`, so
  the agent reaches this mount only through Bash; the agent-isolation self-test
  (which probes `data`/`keys`/`config`/`skills`) is unaffected.
- **No egress**: `source-audit` mode carries an empty allow-whitelist. Pre-seed
  Trivy's DB and scan with `--skip-db-update --offline-scan` to stay air-gapped.

## Privacy

The contents of this directory are **git-ignored** — your source is never
committed. Only this `README.md` and `.gitignore` are tracked.
