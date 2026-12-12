# syntax=docker/dockerfile:1
#
# Multi-stage build: `docker compose up -d --build` (or `docker build .`) produces
# the complete image from source. No prebuilt binary in the build context is needed,
# so a fresh `git clone` builds — dist/ is git-ignored and is no longer required.
#
#   frontend (web) -> Go binary with embedded UI (build) -> runtime image
#
# The Go binary is produced by build.sh with the same flags the release workflow's
# binaries job uses, so the image binary and the published release binary come from
# one source.

# WITH_NYM selects the Nym builder stage below (0 = a no-op placeholder that pulls no
# Rust toolchain). Declared here, before the first FROM, so it can drive the
# `FROM nymbuild-${WITH_NYM}` alias; the runtime stage re-declares it to gate install.
ARG WITH_NYM=0

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS web
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

# ------------------------------------------------------------- Go binary ---
# Pinned to the exact Go release go.mod requires. The official image sets
# GOTOOLCHAIN=local, so a floating 1.26 tag that lags go.mod fails the build;
# bump this together with the go line in go.mod. The binary is CGO-free, so this
# stage runs on the build platform and cross-compiles to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (ARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN ARTEX_SKIP_FRONTEND=1 \
    ARTEX_SKIP_NPM_CI=1 \
    ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"

# ------------------------------------------------------- third-party tools ---
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries, staged
# on the build platform and copied into /usr/local/bin of the runtime image so hunt
# workers can run them directly through their Bash tool. Versions pinned per tool;
# upgrade deliberately.
#
# Every archive is verified against a SHA-256 written down here, per asset and per
# architecture, not against the *_checksums.txt of its own GitHub release. Checking
# against that file catches a corrupted or swapped download and a moved tag, but the
# digest and the artifact it describes come from the same publisher and the same
# release: a replacement asset and a replacement checksums file agree with each
# other and the build passes. Pinning the digest here moves that decision out of the
# build, so a swapped asset fails unless the diff that swaps it also changes the
# digest a reviewer reads.
#
# Cost: a version bump is now three edits (the version ARG and the two digests), and
# a publisher re-uploading an asset under the same tag breaks the build until the
# digest is bumped on purpose. That is the trade: the build stops trusting the
# channel it downloads from.
#
# sqlmap has no release binaries: it is a shallow clone of a pinned tag, checked
# against the expected commit, which is the same idea.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS tools
ARG TARGETARCH
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=v1.12.0
ARG HTTPX_SHA256_AMD64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_ARM64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG SUBFINDER_VERSION=v2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG KATANA_VERSION=v1.8.0
ARG KATANA_SHA256_AMD64=cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2
ARG KATANA_SHA256_ARM64=80e269210727a855511ffac8dfb01297b2344742acec71a35e8ba4a67a90f0f2
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
ARG DALFOX_VERSION=v3.2.4
ARG DALFOX_SHA256_AMD64=c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2
ARG DALFOX_SHA256_ARM64=fd56b0b7da2d06868cd73b504f41d21314629feffcd5bdc97718db1c9dd2fa70
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
# Pre-release / whitebox scanners. Trivy: dependency (SCA), container-image, IaC
# misconfiguration and SBOM (SPDX/CycloneDX). Gitleaks: committed secrets. Both
# are single static Go binaries, pinned by version and SHA-256 like the tools
# above. Asset arch labels differ per project (Trivy: 64bit/ARM64; Gitleaks:
# x64/arm64), so each carries its own *_ARCH mapping in the case block below.
ARG TRIVY_VERSION=v0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
ARG GITLEAKS_VERSION=v8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; FFUF_ARCH=amd64; DALFOX_ARCH=x86_64; \
             TRIVY_ARCH=64bit; GITLEAKS_ARCH=x64; \
             NUCLEI_SUM="$NUCLEI_SHA256_AMD64"; HTTPX_SUM="$HTTPX_SHA256_AMD64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_AMD64"; KATANA_SUM="$KATANA_SHA256_AMD64"; \
             FFUF_SUM="$FFUF_SHA256_AMD64"; DALFOX_SUM="$DALFOX_SHA256_AMD64"; \
             TRIVY_SUM="$TRIVY_SHA256_AMD64"; GITLEAKS_SUM="$GITLEAKS_SHA256_AMD64" ;; \
      arm64) PD_ARCH=arm64; FFUF_ARCH=arm64; DALFOX_ARCH=aarch64; \
             TRIVY_ARCH=ARM64; GITLEAKS_ARCH=arm64; \
             NUCLEI_SUM="$NUCLEI_SHA256_ARM64"; HTTPX_SUM="$HTTPX_SHA256_ARM64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_ARM64"; KATANA_SUM="$KATANA_SHA256_ARM64"; \
             FFUF_SUM="$FFUF_SHA256_ARM64"; DALFOX_SUM="$DALFOX_SHA256_ARM64"; \
             TRIVY_SUM="$TRIVY_SHA256_ARM64"; GITLEAKS_SUM="$GITLEAKS_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    fetch() { base="$1"; asset="$2"; want="$3"; name="$4"; \
      rm -rf /tmp/t; mkdir -p /tmp/t/x; \
      curl -fsSL "$base/$asset" -o "/tmp/t/$asset"; \
      if [ -z "$want" ]; then echo "no pinned digest for $asset" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$asset" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
      case "$asset" in *.zip) unzip -q "/tmp/t/$asset" -d /tmp/t/x ;; *) tar -xzf "/tmp/t/$asset" -C /tmp/t/x ;; esac; \
      find /tmp/t/x -type f -name "$name" -exec install -m 0755 {} /out/ \; ; \
      [ -x "/out/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    gh="https://github.com"; \
    fetch "$gh/projectdiscovery/nuclei/releases/download/$NUCLEI_VERSION" \
      "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" "$NUCLEI_SUM" nuclei; \
    fetch "$gh/projectdiscovery/httpx/releases/download/$HTTPX_VERSION" \
      "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" "$HTTPX_SUM" httpx; \
    fetch "$gh/projectdiscovery/subfinder/releases/download/$SUBFINDER_VERSION" \
      "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" "$SUBFINDER_SUM" subfinder; \
    fetch "$gh/projectdiscovery/katana/releases/download/$KATANA_VERSION" \
      "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" "$KATANA_SUM" katana; \
    fetch "$gh/ffuf/ffuf/releases/download/$FFUF_VERSION" \
      "ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" "$FFUF_SUM" ffuf; \
    fetch "$gh/hahwul/dalfox/releases/download/$DALFOX_VERSION" \
      "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" "$DALFOX_SUM" dalfox; \
    fetch "$gh/aquasecurity/trivy/releases/download/$TRIVY_VERSION" \
      "trivy_${TRIVY_VERSION#v}_Linux-${TRIVY_ARCH}.tar.gz" "$TRIVY_SUM" trivy; \
    fetch "$gh/gitleaks/gitleaks/releases/download/$GITLEAKS_VERSION" \
      "gitleaks_${GITLEAKS_VERSION#v}_linux_${GITLEAKS_ARCH}.tar.gz" "$GITLEAKS_SUM" gitleaks; \
    git clone --quiet --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    commit="$(git -C /opt/sqlmap rev-parse HEAD)"; \
    if [ "$commit" != "$SQLMAP_COMMIT" ]; then echo "sqlmap commit mismatch: want $SQLMAP_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/sqlmap/.git

# -------------------------------------------------------- nuclei templates ---
# nuclei ships no templates in the binary: on first run it clones
# projectdiscovery/nuclei-templates into $HOME/nuclei-templates. Where the process
# cannot reach github.com that install fails softly — it logs "nuclei-templates are
# not installed, installing...", then "no templates found in path", and exits 0, so a
# scan starts with an empty template set and looks like a broken tool. That is the
# normal case behind an egress allowlist, and the case for every agent-run scan: the
# executor's HOME is /app/data/exec-home, not the root-owned home the image is
# built with. Bake the set at a fixed path instead, and point nuclei at it with
# NUCLEI_TEMPLATES_DIR in the runtime stage, so the lookup does not depend on HOME or
# on which user the process runs as. Tag and commit are both pinned and asserted: a
# moved tag fails the build rather than silently changing the template set.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.1
ARG NUCLEI_TEMPLATES_COMMIT=79fb682760ab3d5b0e22afbb44709353cbebf023
RUN set -eux; \
    git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates; \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)"; \
    if [ "$commit" != "$NUCLEI_TEMPLATES_COMMIT" ]; then echo "nuclei-templates commit mismatch: want $NUCLEI_TEMPLATES_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/nuclei-templates/.git; \
    count="$(find /opt/nuclei-templates -name '*.yaml' | wc -l)"; \
    echo "baked nuclei templates: $count"; \
    test "$count" -gt 10000

# ------------------------------------------------------- semgrep rules ---
# Semgrep ships no rules in the package: `--config auto`/`p/...` fetch them from
# the registry at scan time, which fails behind an egress allowlist and for the
# executor's HOME, exactly like nuclei-templates. Bake the community rule set
# (semgrep/semgrep-rules, LGPL-2.1 — standalone data, not linked code) at a fixed
# path and point scans at it with --config. The repo has no release tags (rolling
# develop), so the set is pinned by commit and fetched by that exact SHA, then the
# checkout is asserted — a moved develop cannot silently change the baked rules.
ARG SEMGREP_RULES_COMMIT=a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
RUN set -eux; \
    mkdir -p /opt/semgrep-rules; cd /opt/semgrep-rules; \
    git init -q; \
    git remote add origin https://github.com/semgrep/semgrep-rules; \
    git fetch -q --depth 1 origin "$SEMGREP_RULES_COMMIT"; \
    git checkout -q FETCH_HEAD; \
    got="$(git rev-parse HEAD)"; \
    if [ "$got" != "$SEMGREP_RULES_COMMIT" ]; then echo "semgrep-rules commit mismatch: want $SEMGREP_RULES_COMMIT got $got" >&2; exit 1; fi; \
    rm -rf /opt/semgrep-rules/.git; \
    count="$(find /opt/semgrep-rules -name '*.yaml' -o -name '*.yml' | wc -l)"; \
    echo "baked semgrep rules: $count"; \
    test "$count" -gt 1000

# ------------------------------------------------------------- testssl.sh ---
# TLS/SSL configuration scanner (protocols, ciphers, cert, and known CVEs such as
# Heartbleed/ROBOT/BEAST). A self-contained bash script that bundles its own
# statically-linked openssl in bin/, so it needs no runtime network access and no
# system openssl — the deterministic scan-ingest parser reads its flat --jsonfile
# output (a JSON array of per-finding {id, ip, port, severity, finding, cve, cwe}).
# It does need hexdump and ps at runtime: those come from bsdextrautils and procps,
# added to the runtime stage's apt staples (xxd and dnsutils it also uses are already
# there). Without them testssl aborts with "You need to install <tool>".
# Default-on, like the recon staples: it is tiny and pure data/script, not a heavy
# JVM/SDK the optional WITH_* blocks guard. The repo publishes NO tags (git/refs/tags
# is empty) and 3.2 is a rolling branch, so it is pinned by commit and fetched by that
# exact SHA, then the checkout is asserted — a moved branch cannot silently change the
# baked scanner. Same shape as the semgrep-rules bake above.
ARG TESTSSL_COMMIT=24efe86cebe7fd643d256acefc3ca49b45dbdfe8
RUN set -eux; \
    mkdir -p /opt/testssl.sh; cd /opt/testssl.sh; \
    git init -q; \
    git remote add origin https://github.com/drwetter/testssl.sh; \
    git fetch -q --depth 1 origin "$TESTSSL_COMMIT"; \
    git checkout -q FETCH_HEAD; \
    got="$(git rev-parse HEAD)"; \
    if [ "$got" != "$TESTSSL_COMMIT" ]; then echo "testssl.sh commit mismatch: want $TESTSSL_COMMIT got $got" >&2; exit 1; fi; \
    rm -rf /opt/testssl.sh/.git; \
    test -x /opt/testssl.sh/testssl.sh

# ------------------------------------------------- Veil Nym hop (Phantom) ---
# The Phantom profile adds a Nym mixnet hop that the Tor hop dials THROUGH
# (operator -> Nym mixnet -> Tor guard -> Tor exit -> target), for traffic-analysis
# resistance on the operator->guard leg. Nym publishes release binaries for x86_64
# only (no aarch64 asset), so the client is built from source, pinned to a release
# commit and asserted — the same integrity anchor as the testssl/semgrep-rules bakes.
#
# This is a HEAVY, opt-in build (a large Rust workspace), so it is OFF by default and
# isolated in its own stage: with WITH_NYM=0 the `nymbuild` alias resolves to a no-op
# placeholder (based on the already-built `build` stage), so a default image pull NO
# Rust toolchain and runs NO cargo build. The runtime stage copies the staged binary
# (real or placeholder) and only installs it when WITH_NYM=1.
#
# Built for the runtime's TARGETARCH natively (no --platform pin); a cross-arch build
# emulates under QEMU (slow but correct). Pin bump: change both NYM_COMMIT and NYM_TAG
# together, and RUST_IMAGE to satisfy the crate MSRV (clients/socks5 Cargo.toml).
FROM rust:1.90-bookworm AS nymbuild-1
ARG NYM_TAG=nym-binaries-v2026.23-jakarta
ARG NYM_COMMIT=5656a4ada84526d18c7e2a129ecba4226ac2de07
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends pkg-config libssl-dev protobuf-compiler clang cmake; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /src/nym; cd /src/nym; \
    git init -q; \
    git remote add origin https://github.com/nymtech/nym; \
    git fetch -q --depth 1 origin "$NYM_COMMIT"; \
    git checkout -q FETCH_HEAD; \
    got="$(git rev-parse HEAD)"; \
    if [ "$got" != "$NYM_COMMIT" ]; then echo "nym commit mismatch (tag $NYM_TAG): want $NYM_COMMIT got $got" >&2; exit 1; fi; \
    cargo build --release --locked -p nym-socks5-client; \
    mkdir -p /nym; \
    cp target/release/nym-socks5-client /nym/nym-socks5-client; \
    /nym/nym-socks5-client --help >/dev/null

# WITH_NYM=0 placeholder: reuse the already-built `build` stage (pulls nothing new) and
# emit a 0-byte file so the runtime COPY has a source. The runtime stage removes it.
FROM build AS nymbuild-0
RUN mkdir -p /nym && : > /nym/nym-socks5-client

# Select the Nym builder by the global WITH_NYM arg. Only the chosen alias is in the
# final image's build graph, so WITH_NYM=0 never triggers the Rust stage.
FROM nymbuild-${WITH_NYM} AS nymbuild

# ---------------------------------------------------------------- runtime ---
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add/remove as needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip xz-utils \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
      arp-scan arping fping iproute2 netdiscover net-tools nfs-common \
      python3-impacket python3-paramiko python3-scapy rpcbind sqlite3 xxd \
      hashcat hydra john ncrack openssh-client ssh-audit sshpass \
      bsdextrautils procps \
      bubblewrap \
    && rm -rf /var/lib/apt/lists/*
# Python packages needed by agent-generated scripts
RUN pip install --no-cache-dir --break-system-packages \
      requests==2.32.3 \
      beautifulsoup4==4.12.3 \
      lxml==5.3.0 \
      urllib3==2.2.3 \
      pyyaml==6.0.2 \
      jinja2==3.1.4 \
      colorama==0.4.6 \
      tqdm==4.67.1
# SSLyze: a fast, library-based TLS/SSL configuration scanner — the structured
# counterpart to testssl.sh (format sslyze-json, skill sslyze-scan). Default-on, like
# testssl.sh: a small pip package whose nassl/cryptography wheels cover both amd64 and
# arm64, so it needs no build flag and no compiler in the slim runtime. Pinned; upgrade
# deliberately. It is a TLS-layer tool and connects directly (not through the re-signing
# recording proxy) — see the skill. --help exits 0 and smoke-tests the install (a scan
# itself may exit non-zero while still producing a complete report).
RUN pip install --no-cache-dir --break-system-packages sslyze==7.0.0 \
    && sslyze --help >/dev/null
# bloodhound-ce-python: the BloodHound Community Edition AD collector (dirkjanm's
# ingestor, format bloodhound-json, skill bloodhound). Pure-Python (impacket/ldap3,
# already satisfied), so no build flag in the slim runtime; pinned, upgrade deliberately.
# It enumerates an in-scope Active Directory over LDAP/SMB and writes BloodHound v6
# collection JSON, which ingest_scan_output parses into high-value AD facts. It reaches
# the DC directly (LDAP/SMB, not the HTTP recording proxy) and the scope gate still
# applies — see the skill. The attack-path analysis (BloodHound CE + Neo4j) is a separate
# on-demand service, not baked here. --help exits 0 and smoke-tests the install.
RUN pip install --no-cache-dir --break-system-packages bloodhound-ce==1.9.1 \
    && bloodhound-ce-python --help >/dev/null
# SpiderFoot: OSINT automation — the identity/PII/breach layer that complements bbot's
# infrastructure breadth (format spiderfoot-json, skill spiderfoot). Not a pip package; a
# pinned upstream checkout. Pinned to a commit, not the v4.0 tag: v4.0 (2021) pins deps that
# no longer build on Python 3.12, while HEAD's pins install clean. Headless scans run as
# `spiderfoot -s <target> -m <modules> -o json`; the output is a JSON array of events that
# ingest_scan_output parses. Its HTTP rides the recording proxy via *_PROXY and the dial-time
# scope gate still bounds every outbound call. People/PII modules are on by default (operator
# decision); TOR/dark-web modules stay off unless the deployment can gate that egress — see
# the skill. `sf.py -M` lists all modules (importing each) and is the build smoke.
ARG SPIDERFOOT_COMMIT=0f815a203afebf05c98b605dba5cf0475a0ee5fd
RUN set -eux; \
    mkdir -p /opt/spiderfoot; cd /opt/spiderfoot; \
    git init -q; \
    git remote add origin https://github.com/smicallef/spiderfoot; \
    git fetch -q --depth 1 origin "$SPIDERFOOT_COMMIT"; \
    git checkout -q FETCH_HEAD; \
    got="$(git rev-parse HEAD)"; \
    [ "$got" = "$SPIDERFOOT_COMMIT" ] || { echo "spiderfoot commit mismatch: $got != $SPIDERFOOT_COMMIT"; exit 1; }; \
    rm -rf /opt/spiderfoot/.git; \
    pip install --no-cache-dir --break-system-packages -r requirements.txt; \
    printf '#!/bin/sh\nexec python3 /opt/spiderfoot/sf.py "$@"\n' > /usr/local/bin/spiderfoot; \
    chmod 0755 /usr/local/bin/spiderfoot; \
    python3 /opt/spiderfoot/sf.py -M >/dev/null
# sfkeys: inject SpiderFoot per-module API keys from the deployment secret store
# (SFKEY_<module>__<opt> env vars) into a run-scoped SpiderFoot config DB, so keyed
# modules fire without the key ever touching the command line or the activity trace.
# SpiderFoot CLI scans overlay saved config at scan time; $SPIDERFOOT_DATA points both
# the seed and the scan at the same DB. Stdlib-only for its mapping; --apply imports the
# baked SpiderFoot (added to sys.path in-process). --selftest smoke-tests the mapping.
COPY tools/sfkeys/sfkeys.py /opt/sfkeys/sfkeys.py
RUN set -eux; \
    chmod 0755 /opt/sfkeys/sfkeys.py; \
    ln -s /opt/sfkeys/sfkeys.py /usr/local/bin/sfkeys; \
    sfkeys --selftest >/dev/null
# llm-inject: ARTEX's own adaptive prompt-injection probe (format llm-injection-json,
# skill llm-inject-scan). Stdlib-only Python, so no pip and no build flag; it reaches the
# target LLM endpoint through the recording proxy via the standard *_PROXY env, and ARTEX's
# scope gate still applies. Default-on. --selftest runs offline and proves the probe builds
# payloads, detects its canary and emits a valid report before the image ships.
COPY tools/llmprobe/llm_inject.py /opt/llmprobe/llm_inject.py
RUN set -eux; \
    chmod 0755 /opt/llmprobe/llm_inject.py; \
    ln -s /opt/llmprobe/llm_inject.py /usr/local/bin/llm-inject; \
    llm-inject --selftest >/dev/null
# llm-extract: ARTEX's system-prompt / context extraction probe (format llm-extraction-json,
# skill llm-extract-scan). Stdlib-only Python, no pip. Proves disclosure (OWASP LLM07) — the
# target leaking its system prompt, tool schema, or RAG context — by a planted seed marker
# (canary-grade) or structural detection. Rides the recording proxy via *_PROXY; scope gate
# still applies. Default-on; --selftest proves seed+structural detectors and the corpus at build.
COPY tools/llmprobe/llm_extract.py /opt/llmprobe/llm_extract.py
RUN set -eux; \
    chmod 0755 /opt/llmprobe/llm_extract.py; \
    ln -s /opt/llmprobe/llm_extract.py /usr/local/bin/llm-extract; \
    llm-extract --selftest >/dev/null
# toolforge: ARTEX's toolsmith safety-gated runner (skill toolsmith). Stdlib-only Python,
# no pip. The agent writes a bespoke tool, `toolforge check`s it against the refused /
# spine-stripping categories, and `toolforge run`s it only if the pass allows — it never
# bypasses a gate. Stage 3 adds a bubblewrap sandbox (installed above) around `run`:
# filesystem/PID isolation with a shared net namespace, so the tool can't read /app/keys
# but its HTTP still rides the recording proxy. Default-on; --selftest proves the safety
# rules + sandbox arg composition at build. The `bwrap --version` smoke is best-effort:
# unprivileged userns is usually unavailable inside the build, and the sandbox mode
# fails safe at runtime (auto falls back + records; set TOOLFORGE_SANDBOX=require to
# enforce it on a host that supports userns).
COPY tools/toolforge/toolforge.py /opt/toolforge/toolforge.py
RUN set -eux; \
    chmod 0755 /opt/toolforge/toolforge.py; \
    ln -s /opt/toolforge/toolforge.py /usr/local/bin/toolforge; \
    toolforge --selftest >/dev/null; \
    bwrap --version >/dev/null 2>&1 || echo "note: bwrap present; userns unavailable at build time (runtime sandbox fails safe)"
# agent-abuse: ARTEX's excessive-agency / tool-abuse probe (format agent-abuse-json,
# skill agent-abuse-scan). Stdlib-only Python, no pip. It proves the dangerous escalation
# beyond prompt-injection — the target agent taking an attacker-chosen action — via a
# self-hosted callback canary (`agent-abuse --listen`), never a third-party OOB service.
# The probe rides the recording proxy via *_PROXY and the scope gate still applies.
# Default-on; --selftest runs offline (canary store + lure corpus + mutation) at build.
COPY tools/agentprobe/agent_abuse.py /opt/agentprobe/agent_abuse.py
RUN set -eux; \
    chmod 0755 /opt/agentprobe/agent_abuse.py; \
    ln -s /opt/agentprobe/agent_abuse.py /usr/local/bin/agent-abuse; \
    agent-abuse --selftest >/dev/null
# Node 22 from the official nodejs.org tarball: bookworm's apt nodejs is 18,
# Playwright requires >=20, and 20 is end-of-life. 22 matches the CI and release
# workflows. Verified against a digest pinned here rather than against the fetched
# SHASUMS256.txt, for the reason given at the tools stage.
ARG NODE_VERSION=22.23.4
ARG NODE_SHA256_AMD64=1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce
ARG NODE_SHA256_ARM64=6287aa46b6c375d816e63ae66d024fbbfd70404825aabdfdf898a970871d2f4b
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH=x64; want="$NODE_SHA256_AMD64" ;; \
      arm64) NODE_ARCH=arm64; want="$NODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    asset="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "$base/$asset" -o "/tmp/$asset"; \
    [ -n "$want" ] || { echo "no pinned digest for $asset" >&2; exit 1; }; \
    got="$(sha256sum "/tmp/$asset" | cut -d' ' -f1)"; \
    if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
    tar -xJf "/tmp/$asset" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$asset"; \
    node --version; npm --version
# Pinned, checksum-verified recon binaries and the sqlmap checkout from the tools stage,
# plus the baked nuclei template set (see the tools stage for why it is baked).
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /opt/sqlmap /opt/sqlmap
COPY --from=tools /opt/testssl.sh /opt/testssl.sh
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
COPY --from=tools /opt/semgrep-rules /opt/semgrep-rules
# Read by nuclei in preference to $HOME/nuclei-templates, so root and the executor
# resolve the same set. The directory stays root-owned and world-readable; scans
# never need to write to it. The second variable keeps the set frozen: without it a
# start with network access runs the routine template update against the public
# repository, which rewrites the baked tree (and, on a slow link, adds tens of MB to
# the writable layer for a result the bake already provides).
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
# Semgrep: the baked community rule set, and two switches that keep scans offline
# and silent — no telemetry, no registry version check. The skill scans with
# `--config "$SEMGREP_RULES"` so nothing is fetched at runtime.
ENV SEMGREP_RULES=/opt/semgrep-rules \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0
# -duc is what keeps this a check rather than an update: `nuclei -tl` runs the
# automatic nuclei/templates update check first, so it could replace the pinned set
# with the latest release inside the layer we are about to inspect.
RUN set -eux; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    ffuf -V >/dev/null; dalfox --version >/dev/null; sqlmap --version >/dev/null; \
    testssl.sh --version 2>&1 | grep -qi testssl; \
    templates="$(nuclei -tl -silent -duc | wc -l)"; \
    echo "nuclei templates visible at build time: $templates"; \
    test "$templates" -gt 10000

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as ARTEX; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
# arm64: bbot's Chrome and retirejs's Node are x86-64; use native builds.
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends chromium; \
      rm -rf /var/lib/apt/lists/*; \
      bbot_dir="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')"; \
      sed -i 's/linux-x64/linux-arm64/g' "$bbot_dir/modules/retirejs.py"; \
    fi; \
    bbot -y --install-all-deps; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      printf '\nmodules:\n  gowitness:\n    chrome_path: /usr/bin/chromium\n' >> /root/.config/bbot/bbot.yml; \
    fi; \
    bbot --version >/dev/null; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs >/dev/null 2>&1 || true; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }

# Semgrep (SAST): pinned version in its own venv to isolate from the image python,
# same pattern as bbot. Rules are baked (see the tools stage) and used via
# --config "$SEMGREP_RULES", so scans need no registry access. The build runs a
# tiny scan against the baked rules with --metrics=off to prove the install and the
# offline rule set both work before the image ships.
ARG SEMGREP_VERSION=1.187.0
RUN set -eux; \
    python -m venv /opt/semgrep; \
    /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"; \
    ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep; \
    semgrep --version >/dev/null; \
    printf 'def f(x):\n    import os\n    os.system("echo " + x)\n' > /tmp/smoke.py; \
    semgrep scan --metrics=off --config "$SEMGREP_RULES/python" --severity ERROR -q /tmp/smoke.py >/dev/null; \
    rm -f /tmp/smoke.py

# ------------------------------------------------------------- OWASP ZAP ---
# Active DAST (dynamic analysis of a RUNNING app) — the live-testing counterpart
# to the signature-based scanners. Optional and OFF by default: ZAP is a large
# Java app (the full Linux distribution plus a headless JRE add ~700MB), and most
# deployments do not need active DAST. Enable with `--build-arg WITH_ZAP=1`.
#
# The _Linux.tar.gz is the FULL distribution: it bakes the automation, network,
# ascan, spider, pscan and reports add-ons, so the Automation Framework
# (`zap.sh -cmd -autorun plan.yaml`) and the traditional-json report both work
# offline, with no add-on fetch at runtime. The archive is pure Java and so
# architecture-independent — one pinned SHA-256 covers amd64 and arm64; only the
# JRE is arch-specific, and apt's default-jre-headless handles both. Pinned by
# version + SHA-256 (the digest GitHub publishes for the asset), like every other
# bundled tool.
ARG WITH_ZAP=0
ARG ZAP_VERSION=2.17.1
ARG ZAP_SHA256=422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58
RUN if [ "${WITH_ZAP}" = "1" ]; then set -eux; \
      apt-get update; \
      apt-get install -y --no-install-recommends default-jre-headless; \
      rm -rf /var/lib/apt/lists/*; \
      curl -fsSL "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" -o /tmp/zap.tgz; \
      echo "${ZAP_SHA256}  /tmp/zap.tgz" | sha256sum -c -; \
      mkdir -p /opt/zap; \
      tar -xzf /tmp/zap.tgz -C /opt/zap --strip-components=1; \
      rm -f /tmp/zap.tgz; \
      ln -s /opt/zap/zap.sh /usr/local/bin/zap.sh; \
      HOME=/tmp/zaphome zap.sh -cmd -silent -dir /tmp/zaphome -version; \
      rm -rf /tmp/zaphome; \
    else \
      echo "ZAP not built (WITH_ZAP=${WITH_ZAP}); pass --build-arg WITH_ZAP=1 to include it"; \
    fi

# --------------------------------------------- cloud posture (Prowler / ScoutSuite) ---
# Cloud-security-posture scanners — the pre-ship counterpart for an app's cloud
# ACCOUNT, not its source or its running URL. Optional and OFF by default
# (`--build-arg WITH_CLOUD=1`): they pull large cloud-provider SDKs and only apply
# when the operator provides read-only credentials for an account they own. Each
# installs into its own venv (the bbot / semgrep pattern) to isolate their big,
# overlapping dependency trees from the image python and from each other. Pinned by
# exact version; dependencies come from PyPI wheels (no toolchain needed).
#
# Credentials are NEVER baked in. A scan reads short-lived, read-only credentials the
# operator supplies per task through the environment — the prowler-scan /
# scoutsuite-scan skills set that discipline. Both tools are read-only on the account.
ARG WITH_CLOUD=0
ARG PROWLER_VERSION=5.53.0
ARG SCOUTSUITE_VERSION=5.14.0
RUN if [ "${WITH_CLOUD}" = "1" ]; then set -eux; \
      python -m venv /opt/prowler; \
      /opt/prowler/bin/pip install --no-cache-dir "prowler==${PROWLER_VERSION}"; \
      ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler; \
      prowler --version; \
      python -m venv /opt/scoutsuite; \
      /opt/scoutsuite/bin/pip install --no-cache-dir "scoutsuite==${SCOUTSUITE_VERSION}"; \
      ln -s /opt/scoutsuite/bin/scout /usr/local/bin/scout; \
      scout --help >/dev/null; \
    else \
      echo "cloud posture scanners not built (WITH_CLOUD=${WITH_CLOUD}); pass --build-arg WITH_CLOUD=1 to include them"; \
    fi

# ------------------------------------------------------------------- Veil (Tor) ---
# Veil is ARTEX's engagement-scoped operator egress anonymity layer (Ghost = a single
# Tor hop). Optional and OFF by default (`--build-arg WITH_VEIL=1`): Tor is only needed
# when an operator wants origin-IP concealment FROM THE TARGET for an authorized
# engagement. Veil plugs in at the egress-upstream position, downstream of the scope
# gate and the recording/evidence proxy, so it conceals the origin from the target only
# and never bypasses scope or audit — see docs/expansion/PHASE3_VEIL.md and
# CAPABILITIES-BOUNDARY.md. obfs4proxy is included for pluggable transports (needs
# operator-supplied bridge lines to be useful). Installed via apt like the other
# network staples (nmap/hydra/…); apt's signing is the integrity guarantee here.
ARG WITH_VEIL=0
RUN if [ "${WITH_VEIL}" = "1" ]; then set -eux; \
      apt-get update; \
      apt-get install -y --no-install-recommends tor obfs4proxy; \
      rm -rf /var/lib/apt/lists/*; \
      tor --version; \
    else \
      echo "veil (tor) not built (WITH_VEIL=${WITH_VEIL}); pass --build-arg WITH_VEIL=1 to include it"; \
    fi

# ------------------------------------------------------- Veil Nym hop (Phantom) ---
# The nym-socks5-client built in the nymbuild stage above (real binary when WITH_NYM=1,
# a 0-byte placeholder when 0). Install + verify it only when WITH_NYM=1; otherwise the
# placeholder is copied and discarded and phantom stays unavailable (the veil manager
# then errors cleanly, and the ghost profile is unaffected). Needs WITH_VEIL=1 too:
# phantom is a Tor->Nym chain, so Tor must also be present.
ARG WITH_NYM
COPY --from=nymbuild /nym/nym-socks5-client /opt/nym-staging/nym-socks5-client
RUN if [ "${WITH_NYM:-0}" = "1" ]; then set -eux; \
      install -D -m 0755 /opt/nym-staging/nym-socks5-client /usr/local/bin/nym-socks5-client; \
      nym-socks5-client --help >/dev/null 2>&1 || nym-socks5-client --version; \
    else \
      echo "veil phantom (nym) not built (WITH_NYM=${WITH_NYM:-0}); pass --build-arg WITH_NYM=1 (with WITH_VEIL=1) to include it"; \
    fi; \
    rm -rf /opt/nym-staging

# Preinstall Playwright MCP and CLI (globally) so no network download is needed at runtime.
# @playwright/mcp: the seeded browser MCP runs the playwright-mcp binary directly.
# `npx @playwright/mcp` is not used: it queries the npm registry on every start even
# with the package installed globally.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps. @playwright/mcp and @playwright/cli bundle their own
# playwright-core, which expects a different Chromium build than
# playwright@PLAYWRIGHT_VERSION installs, so that build is installed as well (second
# install line); without it neither can launch a browser. All three packages are
# pinned; upgrade deliberately.
ARG PLAYWRIGHT_MCP_VERSION=0.0.83
ARG PLAYWRIGHT_CLI_VERSION=0.1.22
ARG PLAYWRIGHT_VERSION=1.64.1
# playwright-core's exports map hides cli.js from require.resolve, so run the
# binary npm links for @playwright/mcp instead: it is the copy MCP actually
# loads, and it installs the Chromium revision that copy expects.
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && "$(npm root -g)/@playwright/mcp/node_modules/.bin/playwright-core" install chromium \
    && rm -rf /var/lib/apt/lists/*
# Agent processes run as the executor with HOME and XDG_CACHE_HOME in the data
# directory (server/execpriv_unix.go); the browsers installed above stay in root's
# cache, which /root's 0711 lets the executor reach.
ENV PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright
WORKDIR /app
# Binary compiled from source in the build stage above.
COPY --from=build /out/artex /app/artex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to artex — docker stop only signals PID 1; without forwarding, artex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh && mkdir -p -m 0700 /app/keys \
    && chmod 0711 /root
# No setuid or setgid programs (su, passwd, mount, bbot's chrome_sandbox, ...): an
# agent process runs as the executor and must not regain root through one, even
# when the container runs without docker-compose.yml's no-new-privileges.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +
COPY skills/ /app/skills/
# persistence points: data/ (traffic index, task files, transcripts) and keys/ (jwt.key, secret.key, via ARTEX_JWT_KEY_DIR)
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
