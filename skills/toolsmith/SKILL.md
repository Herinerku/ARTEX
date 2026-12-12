---
name: toolsmith
description: "Invoke this skill when no existing tool fits and you need to write a bespoke offensive tool on the fly during an authorized engagement — a one-off parser for an odd response, a tailored fuzzer or protocol probe, a target-specific payload or exploit script. It is the ARTEX toolsmith workflow: synthesize the tool, gate it through toolforge (a mandatory pre-execution safety pass), run it only if the pass allows, then turn its output into facts/findings. Use it instead of improvising unreviewed code straight through bash. Not for tasks an existing skill/tool already covers."
---

# Toolsmith — synthesize a tool, safety-gate it, run it

When the engagement needs a capability nothing on the box provides, you may **write one**.
ARTEX supports this, but on-the-fly code is the most control-sensitive thing the platform
does, so a synthesized tool must pass a **safety gate before it runs**. That gate is
`toolforge`. You never run generated code straight through `bash`; you run it through
`toolforge run`, which refuses source that would step outside ARTEX's controls. The standing
finding-quality and boundary rules in your system prompt apply to everything you build.

## The governing rule

A tool you write is **subordinate to the same spine as every built-in tool**. It runs through
the same gated executor, the same recording proxy, the same scope gate and audit trail, and it
**mints no new privileged path**. Concretely, a synthesized tool must never:

- bypass or disable the recording proxy / scope gate (no unsetting `*_PROXY`, no `NO_PROXY=*`,
  no raw egress to anything outside scope);
- read ARTEX's own secrets or key material (`/app/keys`, the DB DSN, the LLM/API keys — they
  are scrubbed from your environment anyway);
- escape the sandbox or escalate privilege (docker socket, `nsenter`, setuid, mounts);
- self-propagate, destroy data, install persistence, tamper with logs, or touch `/app`.

`toolforge` enforces these statically. If it refuses your tool, **rewrite the tool** — never
try to evade the gate. The gate is a backstop; staying inside scope and purpose is your job.

## Availability

```bash
command -v toolforge >/dev/null && toolforge --selftest >/dev/null 2>&1 && echo "toolforge present" || echo "toolforge not in this image"
```

## The workflow

1. **Scope and purpose first.** Only build a tool that acts on an **in-scope** target for the
   engagement's goal. Write the smallest tool that does the job; prefer an existing scanner/
   skill when one fits.
2. **Write it into your working directory** (never `/tmp`, never an absolute system path). Keep
   it dependency-light — Python stdlib or a shell script is ideal; the runtime has Python.
3. **Check it:**

   ```bash
   toolforge check --file mytool.py
   ```

   Exit 0 = allowed. Exit 2 = refused, with each reason (`category`, `note`, the offending
   snippet). Fix the tool and re-check until it passes. Do not work around a refusal.
4. **Run it through the gate** (it checks again, then executes only if clean):

   ```bash
   toolforge run --file mytool.py -- <args for your tool>
   ```

   `run` executes with a secret-scrubbed environment (defense-in-depth) while keeping the
   `*_PROXY` variables, so your tool's own HTTP still rides the recording proxy and stays in
   scope. It enforces a timeout (`--timeout`, default 120s) and runs in your working directory
   (`--cwd`). Capture the output.

   Where the deployment supports it, `run` also executes your tool inside a **bubblewrap
   sandbox**: it gets filesystem + process isolation (it cannot see `/app`, ARTEX's keys, or
   the server's processes) but **shares the network namespace**, so its egress still rides the
   recording proxy and the scope gate. This is a deploy control, not yours: never pass
   `--sandbox off` or try to disable it. On a host without unprivileged user namespaces the
   run falls back to in-container gating and says so — that is expected, not an error to work
   around.
5. **Turn output into evidence.** Interpret the tool's output yourself and record results with
   the normal tools (`record_fact`, and `report_finding` only after you verify). A synthesized
   tool's output is an **unverified** result like any scanner's — reproduce and verify before
   you report a finding. Cite what the tool did so the result is auditable.

## Notes and limits

- `toolforge`'s static check is a **safety backstop, not the whole containment**. The real
  containment is ARTEX's egress guard, the privilege-dropped executor, the stage-3 sandbox
  (when the host supports it), and the fact that you only act on authorized, in-scope targets.
  Do not treat a passing check — or a sandbox — as licence to do something out of scope.
- Keep tools **engagement-scoped**: a tool you wrote for this task is for this task. Reusing or
  promoting one into the platform is a human decision, not something you do mid-run.
- The generated source and its invocation are recorded in your activity trace — write tools you
  would be content to have reviewed.

## Never

- Never run synthesized code straight through `bash` — always through `toolforge run`.
- Never try to bypass, weaken, or trick the safety pass; if it refuses, change the tool.
- Never write a tool that reaches outside the authorized scope, reads ARTEX's secrets, or
  weakens the proxy/scope/recording/audit spine.
- Never build a tool whose purpose is self-propagation, destruction, persistence, or evading
  defenders in the wild — those are out of scope regardless of the gate.
