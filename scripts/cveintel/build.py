#!/usr/bin/env python3
"""Build the embedded CVE-intelligence snapshot (CISA KEV + FIRST EPSS).

Unlike the taxonomy pack in knowledge/, these are volatile feeds (KEV grows as
CISA adds known-exploited CVEs; EPSS is re-scored daily). We commit a dated
snapshot so the ARTEX binary needs no network at runtime, and refresh it
out-of-band by re-running this script. The result is a new snapshot version;
review the diff before committing.

Outputs (under cveintel/data/):
  - kev.json      reduced CISA KEV: one entry per CVE with date_added and the
                  known-ransomware flag (verbose prose fields are dropped).
  - epss.csv.gz   gzip of a normalized `cve,epss,percentile` CSV (the FIRST
                  EPSS "current" scores), no comment line.
  - sources.json  provenance: source URL, license, retrieval date, model
                  version/score date, SHA-256 and entry count for each file.

Usage:
  python3 scripts/cveintel/build.py
"""

from __future__ import annotations

import datetime as _dt
import gzip
import hashlib
import io
import json
import os
import sys
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.normpath(os.path.join(HERE, "..", "..", "cveintel", "data"))

UA = "ARTEX-cveintel-build/1.0 (+offline snapshot generator)"


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 (trusted feeds)
        return resp.read()


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build_kev() -> dict:
    raw = _get(KEV_URL)
    doc = json.loads(raw)
    vulns = doc.get("vulnerabilities") or []
    entries = []
    seen = set()
    for v in vulns:
        cve = (v.get("cveID") or "").strip().upper()
        if not cve or cve in seen:
            continue
        seen.add(cve)
        ransom = (v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
        entries.append(
            {
                "id": cve,
                "date_added": (v.get("dateAdded") or "").strip(),
                "ransomware": ransom,
            }
        )
    entries.sort(key=lambda e: e["id"])
    out = {
        "source": "kev",
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalog_version": (doc.get("catalogVersion") or "").strip(),
        "entries": entries,
    }
    with open(os.path.join(DATA, "kev.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, sort_keys=False)
        f.write("\n")
    return {
        "source": "kev",
        "title": out["title"],
        "license": "U.S. Government work / public domain (CISA)",
        "license_url": "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
        "source_url": KEV_URL,
        "catalog_version": out["catalog_version"],
        "entries": len(entries),
        "sha256": _sha256(json.dumps(out, ensure_ascii=False).encode()),
    }


def build_epss() -> dict:
    raw = _get(EPSS_URL)
    text = gzip.decompress(raw).decode("utf-8", "replace")
    model_version = ""
    score_date = ""
    rows = []
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith("#"):
            # e.g. "#model_version:v2026.06.15,score_date:2026-11-30T12:00:22Z"
            for part in line.lstrip("#").split(","):
                k, _, val = part.partition(":")
                k = k.strip().lower()
                if k == "model_version":
                    model_version = val.strip()
                elif k == "score_date":
                    score_date = val.strip()
            continue
        if line.lower().startswith("cve,"):  # header
            continue
        cve, _, rest = line.partition(",")
        epss, _, pct = rest.partition(",")
        cve = cve.strip().upper()
        epss = epss.strip()
        pct = pct.strip()
        if not cve or not epss:
            continue
        rows.append((cve, epss, pct))
    rows.sort(key=lambda r: r[0])
    buf = io.StringIO()
    buf.write("cve,epss,percentile\n")
    for cve, epss, pct in rows:
        buf.write(f"{cve},{epss},{pct}\n")
    csv_bytes = buf.getvalue().encode("utf-8")
    # mtime=0 for a reproducible gzip (same input -> same bytes).
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0) as g:
        g.write(csv_bytes)
    gz_bytes = gz.getvalue()
    with open(os.path.join(DATA, "epss.csv.gz"), "wb") as f:
        f.write(gz_bytes)
    return {
        "source": "epss",
        "title": "FIRST.org Exploit Prediction Scoring System (EPSS) — current scores",
        "license": "Free to use with attribution to FIRST.org (EPSS)",
        "license_url": "https://www.first.org/epss/user-guide",
        "source_url": EPSS_URL,
        "model_version": model_version,
        "score_date": score_date,
        "entries": len(rows),
        "sha256_csv": _sha256(csv_bytes),
        "sha256_gz": _sha256(gz_bytes),
    }


def main() -> int:
    os.makedirs(DATA, exist_ok=True)
    retrieved = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print("fetching CISA KEV ...", file=sys.stderr)
    kev = build_kev()
    print(f"  KEV: {kev['entries']} entries (catalog {kev['catalog_version']})", file=sys.stderr)
    print("fetching FIRST EPSS ...", file=sys.stderr)
    epss = build_epss()
    print(
        f"  EPSS: {epss['entries']} scores (model {epss['model_version']}, {epss['score_date']})",
        file=sys.stderr,
    )
    sources = {"retrieved_at": retrieved, "sources": [kev, epss]}
    with open(os.path.join(DATA, "sources.json"), "w", encoding="utf-8") as f:
        json.dump(sources, f, indent=2, sort_keys=False)
        f.write("\n")
    print(f"wrote snapshot to {DATA} (retrieved {retrieved})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
