# CVE intelligence snapshot

A dated, embedded snapshot of two **volatile** exploit-intelligence feeds, used to
turn a scanner's raw CVE output into *prioritized* facts — "the few that are
actually exploited," not "200 undifferentiated CVEs":

- **kev** — CISA **Known Exploited Vulnerabilities** catalog: CVEs with evidence of
  active, in-the-wild exploitation, each with the date CISA added it and a flag for
  known ransomware-campaign use.
- **epss** — FIRST.org **Exploit Prediction Scoring System**: a daily probability
  (0–1) that a CVE will be exploited in the next 30 days, plus its percentile rank.

A CVE that is **in KEV** (known-exploited) or has a **high EPSS** score deserves
attention ahead of a high-CVSS CVE that nothing is exploiting. This pack supplies
that signal offline.

## Why this is separate from `knowledge/`

The taxonomy pack in [`../knowledge`](../knowledge) embeds *stable* identifier sets
(ATT&CK, WSTG, CWE). Its README explicitly excludes daily-changing feeds like KEV
and EPSS. This pack is that excluded, refreshable layer: committed as a snapshot so
the binary stays offline, regenerated out-of-band rather than treated as permanent.

## It is advisory, never a verdict

The intelligence **prioritizes** facts the scanners already produced. It never
promotes a fact to a finding on its own — the planner still verifies. Severity
(from the scanner) and priority (KEV/EPSS) are kept as separate dimensions.

## Sources and licenses

The data files are generated from the official sources and keep their own terms.
They are not covered by the repository's AGPL-3.0 license.

| source | license | source URL |
|---|---|---|
| kev  | U.S. Government work / public domain (CISA) | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| epss | Free to use with attribution to FIRST.org (EPSS) | https://www.first.org/epss/ |

See [NOTICE](NOTICE) for attribution. Exact URLs, licenses, retrieval date,
model/catalog version, SHA-256 and entry counts are in `data/sources.json`.

## Files

- `data/kev.json` — reduced KEV: `{id, date_added, ransomware}` per CVE (verbose
  prose fields dropped).
- `data/epss.csv.gz` — gzip of a normalized `cve,epss,percentile` CSV.
- `data/sources.json` — provenance for each feed.
- `../scripts/cveintel/build.py` — the generator.

## Rebuilding (refreshing the snapshot)

```sh
python3 scripts/cveintel/build.py
```

The script fetches both feeds, rewrites `kev.json`, `epss.csv.gz` and
`sources.json`, and stamps the retrieval date and feed versions. The result is a
new snapshot version; review the diff before committing. KEV grows over time and
EPSS is re-scored daily, so a refreshed snapshot will differ. For an air-gapped
build host, fetch the two source files on a connected machine and point the script
at them (or drop them in place) — the binary itself never fetches at runtime.

## How it is used

- **Ingest-time prioritization.** When a scanner fact carries a CVE id (nuclei
  template, trivy vulnerability, testssl/sslyze CVE), the ingest annotates the
  fact's detail with its KEV/EPSS standing and raises the known-exploited /
  high-EPSS ones into a `prioritized` notable list.
- **`cve_intel` tool.** A read-only tool (planner + workers) resolves a CVE id to
  its KEV/EPSS standing while triaging. It reads the embedded snapshot, never the
  network.
