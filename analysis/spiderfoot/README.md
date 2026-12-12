# SpiderFoot — on-demand operator web console

The ARTEX runtime already bakes the SpiderFoot collector for **headless, scope-bound,
ingested** scans (skill: `spiderfoot`, format `spiderfoot-json`). This note covers the
other, optional use: running SpiderFoot's **own web UI** on demand for an operator who
wants the interactive console — manual scans, the correlation browser, and SpiderFoot's
native per-module API-key settings screen.

It is baked into the ARTEX image, so there is no separate container. Run it bound to
localhost, from inside the ARTEX runtime container (its egress then still rides the
recording proxy and the scope gate):

```bash
# inside the ARTEX runtime container, on demand:
spiderfoot -l 127.0.0.1:5001
# then browse to http://127.0.0.1:5001 (tunnel/forward the port to your workstation)
```

Caveats — the same gates as the skill apply, and the UI does not enforce them for you:

- **Scope.** The console will happily seed a scan against any target you type. Only scan
  entities inside the authorized scope; out-of-scope collection is not acceptable just
  because the UI makes it easy.
- **PII on by default / TOR off.** The people/PII modules are enabled as elsewhere; leave
  the TOR/dark-web modules off unless the deployment can gate that egress.
- **Keys.** The UI's Settings screen persists API keys to SpiderFoot's own database. For
  the headless, ARTEX-ingested path, prefer the `sfkeys` helper + `SFKEY_*` secret-store
  env vars (see the skill) so keys stay out of the activity trace.
- **Results.** UI scans stay in SpiderFoot; they are not automatically ARTEX facts. Export
  a UI scan to JSON and ingest it with `ingest_scan_output(format="spiderfoot-json", ...)`
  if you want it recorded as facts under the usual untrusted-data discipline.

This is an operator convenience, not part of the automated agent flow. The headless
collector + `spiderfoot-json` ingest remains the primary, spine-bound integration.
