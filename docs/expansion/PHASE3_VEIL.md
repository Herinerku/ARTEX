# ARTEX expansion — Veil: engagement-scoped operator egress anonymity

**Status:** Ghost and Phantom (Tor→Nym) implemented; Anchor (control-plane onion)
implemented; device-masking deferred.
**Builds on:** [PHASE1_MODES_AND_WORKFLOW.md](PHASE1_MODES_AND_WORKFLOW.md), and the
capability boundary in [`CAPABILITIES-BOUNDARY.md`](../../CAPABILITIES-BOUNDARY.md).

## Why

A red-team engagement legitimately conceals the operator's **origin IP from the
target**, so the target cannot trivially trace or block the tester and so detection
is exercised realistically. Veil adds that as a first-class, engagement-scoped egress
posture on top of ARTEX's existing spine.

This is the trimmed, in-scope subset of the "ONYX / Veil" proposal. Two parts of that
proposal were **removed** as out of scope (ruled against `CAPABILITIES-BOUNDARY.md`):

- **Chameleon** — residential-proxy consumer-identity spoofing to defeat third-party
  anti-fraud / bot / WAF controls for account creation. Deception infrastructure (#7)
  / in-the-wild evasion (#5). There is **no `chameleon` profile** in the type system.
- **General-untraceability goals** — concealing from "observers," "OPSEC of ONYX
  itself," self-healing toward operator unattributability. Conflicts with the
  **accountable / overseen** pillars. Veil's health monitor restores a *failed* chain
  for availability only; nothing pursues operator unattributability.

## The one guarantee (safe by construction)

**Veil conceals the origin from the TARGET only. It never routes around or weakens
ARTEX's scope gate, recording/evidence, or operator-side audit.**

This is structural, not a promise. ARTEX already forwards **every captured target
request** through a global egress upstream (`traffic.SetUpstreamProxy`, which accepts
`socks5://`). Veil plugs in there, so the traffic order is:

```
worker → recording proxy (records + audits) → target gate (scope; name-only pin) → Veil chain (Tor) → target
```

Veil sits **downstream** of scope and evidence. Every exchange is still recorded; the
scope gate still evaluates the hostname (name-only, because a proxy is in the path —
already ARTEX's behavior). Only the target's view of the origin IP changes. A Go test
pins that enabling Veil changes neither the gate nor the recording path.

## Profiles

| Profile | Chain | Use | Status |
| --- | --- | --- | --- |
| **off** | — | direct egress / operator's own global proxy | — |
| **ghost** | Tor (single hop) | low-latency operator OPSEC; origin = a Tor exit IP | **implemented** |
| **phantom** | Tor → Nym | traffic-analysis resistance on the operator→guard leg | **implemented** (needs `WITH_VEIL=1` **and** `WITH_NYM=1`) |

There is no consumer-identity / residential-proxy profile, by design.

### What Phantom actually does (and does not)

The chain is `{Tor, Nym}`: the agent connects to **Tor** (entry), and Tor is
configured (`Socks5Proxy`) to reach the Tor network **through** the Nym hop. So the
wire is:

```
operator → Nym mixnet → Nym Exit Gateway → Tor guard → Tor circuit → Tor exit → target
```

- The **target still sees a Tor exit IP**, exactly like Ghost — Phantom does *not* give
  a new exit identity. What it adds is on the **operator side**: a local/network
  observer sees only Nym mixnet traffic (not "this host speaks Tor"), the Tor guard
  sees a Nym Exit Gateway rather than the operator, and the mixnet's timing padding
  resists the end-to-end correlation that plain Tor is weak against.
- Nym's Exit Gateway enforces a **deny-list exit policy** (a reduced policy modeled on
  Tor's), so the Nym hop must be allowed to reach the **Tor guard port** — common
  guards on 443 work; an exotic ORPort may be denied. This is a coverage/latency cost
  to weigh against the operator-side gain.
- Latency and failure surface are higher than Ghost (mixnet + full Tor circuit, two
  subprocesses, a gateway dependency). The Tor-bootstrap deadline is widened to 180s
  when it dials through an upstream hop.
- An optional operator-chosen exit is set via `ARTEX_VEIL_NYM_PROVIDER` (a Nym Exit
  Gateway / network-requester address); empty lets the client auto-select. A
  config-driven provider store is a follow-on.

## Architecture (`veil/` package)

A chain of local SOCKS5 hops; the agent connects to the entry hop, which forwards to
the internet. For Ghost that is one Tor hop.

- `profile.go` — code-defined, validated profiles (`off`/`ghost`/`phantom`); the
  capability boundary is in the types (`ParseProfile` refuses `chameleon`).
- `chain.go` — ordered hops behind a `Hop` interface. Multi-hop chains start from the
  **terminal** hop back to the entry, pointing each non-terminal hop's egress at the
  next hop's SOCKS address (`upstreamSetter`). `Build` never silently shortens a chain:
  an unavailable hop makes the factory fail, and a non-terminal hop that cannot route
  through an upstream is rejected.
- `tor.go` — `TorHop`: writes a minimal `torrc`, launches `tor` as a server-managed
  subprocess, waits for `Bootstrapped 100%`, exposes its SOCKS5. `SetUpstreamSOCKS`
  adds a `Socks5Proxy` line so Tor dials through the Nym hop (Phantom). Pure helpers
  (`torrc`, `torBootstrapLine`) are unit-tested without a live Tor.
- `nym.go` — `NymHop`: `init`s once then runs `nym-socks5-client`, exposing a local
  SOCKS5 listener that packetizes to the Nym mixnet. A **terminal** hop (no upstream).
  The readiness matcher (`nymReadyLine`) is unit-tested without a live client; a missed
  readiness signal fails visibly (timeout), never leaks around Nym.
- `health.go` — `Monitor`: availability visibility only (no untraceability self-heal).
- `manager.go` — lifecycle: `SetProfile` tears down and brings up a profile's chain
  and returns the entry `socks5://host:port` the server applies as the egress
  upstream; `Status` surfaces hop health with **no destination metadata**.

The package imports nothing from `server`/`traffic` — the server applies the entry
URL as the upstream.

## Packaging

`tor` + `obfs4proxy` install into the image behind `--build-arg WITH_VEIL=1` (default
off, same pattern as `WITH_ZAP` / `WITH_CLOUD`), via apt like the other network
staples. Without the build flag, selecting a non-off profile fails with a clear
"build with --build-arg WITH_VEIL=1" message.

Phantom's **Nym client** is behind a **separate** `--build-arg WITH_NYM=1`, because
Nym publishes **no aarch64 release binary**, so `nym-socks5-client` is compiled **from
source** (pinned to a release commit and asserted, like the testssl/semgrep-rules
bakes) in a dedicated Rust builder stage. That is a heavy build, so it is isolated:
with `WITH_NYM=0` the builder alias resolves to a no-op placeholder and a default image
pulls **no** Rust toolchain and runs **no** cargo build. It builds for the runtime's
`TARGETARCH` natively (a cross-arch build emulates under QEMU). Selecting `phantom`
without the Nym binary fails with a clear "build with --build-arg WITH_NYM=1" message
(the `ghost` profile is unaffected). Bump `NYM_COMMIT`/`NYM_TAG` together, and the
Rust base to satisfy the crate MSRV.

## Honest limit

The egress upstream is **instance-wide** (like `noise_profile` and run budgets — see
PHASE1's "Honest limits"), so Veil is an **engagement-level** posture: one engagement's
egress per instance. Per-task Veil (resolved from the task's scope) is a native-engine
follow-on.

## Server integration

A `veil_profile` setting (`off`/`ghost`/`phantom`) drives `veil.Manager`, and the
server applies the manager's entry URL as the egress upstream (reusing the
`global_proxy` plumbing; mutually exclusive with a manually set global proxy). The
entry is always the Tor SOCKS port for both Ghost and Phantom (Phantom's Nym hop is
internal to the chain), so the fail-closed upstream and status surface are unchanged;
`phantom` additionally requires `NymAvailable()` (the `WITH_NYM` binary) or it is
refused / not applied at startup. `VeilStatus` surfaces hop health (now including
`nym_available`) with no destination metadata. Bringing the chain up (≈ bootstrap
time, longer for Phantom) runs off the request path; until it is listening, egress
fails closed rather than leaking the origin.

## Deferred (named follow-ons)

- **Device masking:** TCP-stack / TLS-JA3 / MAC coherence for agent containers (the
  proposal's §7) — environment-dependent, substantial.
- Config-driven Nym provider + profile store; obfs4 bridge configuration.
- **Per-task Veil** — resolving egress from each task's scope. Deliberately **not**
  pursued: instance-wide egress gives one hardened, monitored, attributable chain per
  authorized engagement, whereas per-task egress multiplies the concurrent-circuit
  correlation/leak surface and the config surface where a task can silently fall open
  to direct egress, and it cuts against per-engagement authorization (the clean
  isolation boundary for differently-scoped engagements is one instance each). It is a
  sharp-edged option most engagements should not want, not a roadmap goal.

## Verification

- `go test ./veil/` — profile validation (incl. `chameleon` refusal), single- and
  multi-hop chain assembly, the Phantom wiring + terminal-first start order, the
  non-chainable-hop and missing-Tor / missing-Nym (`WITH_NYM`) guardrails, and
  `torrc` (incl. the `Socks5Proxy` upstream) / Tor-bootstrap / Nym-readiness parsing.
- `docker compose build --build-arg WITH_VEIL=1 artex` — the pinned Tor/obfs4 install.
  **Phantom:** add `--build-arg WITH_NYM=1` to compile `nym-socks5-client` from the
  pinned source (a long Rust build; validated by the operator / CI, not the Go unit
  run above). A default build (no `WITH_NYM`) must pull no Rust toolchain.
- Live smoke (operator): `WITH_VEIL=1` + `veil_profile=ghost`, a scoped task against a
  controlled target → the target logs a Tor **exit** IP, not the host IP, the exchange
  is still recorded, and the task touches 0 out-of-scope assets. For `phantom`
  (`WITH_NYM=1`), the target still logs a **Tor exit** (Nym carries the operator→guard
  leg), the exchange is still recorded, and scope is unchanged.
