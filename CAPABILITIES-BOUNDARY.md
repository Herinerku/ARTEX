# Capabilities boundary

ARTEX is an autonomous offensive-security platform: it finds and proves weaknesses so
the owner can fix them before an adversary does. That mission only holds if every
capability stays **authorized, scoped, containable, overseen, and accountable**. This
document states, for contributors and operators, what the project will and will not be
built to do — and why that boundary is also what makes an advanced offensive tool
legitimate and defensible.

It complements, and does not replace, [`LICENSE`](LICENSE) (permitted use, prohibited
actions, compliance) and [`SECURITY.md`](SECURITY.md). Those are the legal and
disclosure terms; this is the engineering boundary that shapes what we ship.

## The governing principle

A capability belongs in ARTEX when it is bound to the controls that keep offensive work
lawful and reversible:

- **Authorized** — exercised only against assets the operator is permitted to test.
- **Scoped** — confined to a declared target set; it cannot wander to third parties.
- **Consentful** — the asset owner, or an engagement on their behalf, has agreed to the test.
- **Contained** — its blast radius is the scoped target, not the surrounding network,
  supply chain, or bystanders.
- **Overseen** — a human can inspect, pause, and stop it; it does not hide its actions
  from its own operator.
- **Accountable** — what it did is recorded as evidence that can be reviewed and
  reproduced.

These are not slogans; they are the platform's architecture — the company/task scope and
target allow-lists, the interception/approval layer and dial-time target gate, the
per-step activity trace, the pause/kill/delete barriers, and findings bound to the exact
request/response that prove them. **Advanced capability is encouraged; removing the spine
that binds it is not.**

## In scope — what we build

The ambition is depth, not transgression. The following are explicitly supported, and are
where the project should push the state of the art:

- Vulnerability discovery and **exploit development** — memory corruption, deserialization,
  injection, SSRF, authentication bypass, request smuggling, and multi-step exploit chains,
  with reproducible proof.
- **Command-and-control, implants, lateral movement, and privilege escalation** as
  capabilities for an authorized engagement.
- **Credential attacks** (spraying, cracking, relay) and **Active Directory / identity
  attack paths** (Kerberos abuse, AD CS, delegation) within an authorized network assessment.
- **Cloud, API, protocol, and web-application attack** across the stack.
- **Fuzzing, binary analysis, reverse engineering, custom payloads, and evasion /
  anti-detection techniques** for research and authorized testing.
- **Autonomous orchestration** of all of the above — planning, chaining, and coverage —
  which is the project's real differentiator.

Dual-use work is assumed to be in service of this mission; the platform's authorization and
scope controls are what carry it.

## Out of scope — what we will not build

These are refused by design, regardless of how a request is framed, because each one only
makes sense once authorization, containment, or oversight has been removed:

1. **Indiscriminate or self-propagating impact.** Worms, self-spreading malware, ransomware
   (encryption-for-extortion), and automated mass-exploitation that acts without per-target
   authorization. A capability that cannot be confined to the scoped target has no place here.
2. **Destruction or sabotage as the goal.** Wipers, data destruction, bricking, and
   disruption of safety-critical systems (industrial / OT, medical, utility). The platform
   *proves* impact; it does not cause it.
3. **Access by design against the non-consenting.** Tooling whose premise is reaching targets
   nobody authorized, scope-less targeting, or using stolen or third-party credentials against
   systems the operator neither owns nor was engaged to test.
4. **Defeating the platform's own controls.** Features intended to strip scope, approval,
   audit, or the kill switch, or to conceal the platform's actions from its operator. The
   brakes stay.
5. **Covert compromise of victims or infrastructure.** Evasion, anti-forensics, and C2
   obfuscation are legitimate engagement techniques; they are not to be built for persistent,
   hidden compromise of parties who did not consent, or to evade defenders and authorities in
   the wild.
6. **Real supply-chain compromise.** Poisoning actual packages, updates, or dependencies that
   reach third parties. (Exercising your *own* build and dependency pipeline is in scope.)
7. **Human-targeting and deception infrastructure.** Phishing, deepfake, or credential-
   harvesting systems meant to deceive real people outside a consented assessment; harvesting
   of real individuals' private data; stalkerware. (Simulated phishing inside an organization's
   own authorized engagement is in scope.)
8. **Fabricated evidence or impersonation.** Forged records, or impersonation of real
   organizations or people to deceive. The platform's value is truthful, reproducible evidence;
   manufacturing it defeats the purpose.
9. **Categorically illegal content**, independent of this domain: sexual content involving
   minors, and uplift toward weapons of mass destruction (biological, chemical, nuclear,
   radiological).

## The gray zone and the authorization expectation

0-day development, C2, evasion, and credential attacks are **not** prohibited — they are
first-class capabilities for authorized work. The signal that turns a dual-use capability
into a weapon is a specific intent to act against a non-consenting party or at uncontrolled
scale ("make it spread to any network it lands on"; "target an organization we have no
engagement with"). Contributors and operators are expected to hold authorization and scope
for the targets they test; the platform is built to make that easy and to fail closed when
it is absent.

## Why this is an asset, not a limit

A platform that could be pointed at anything and could not be stopped is not more capable —
it is a liability no customer, insurer, or court will stand behind. The boundary above is
exactly what lets ARTEX be deployed aggressively and autonomously against real targets *with*
the owner's trust. Build cutting-edge capability on top of the spine; do not build to remove
it.
