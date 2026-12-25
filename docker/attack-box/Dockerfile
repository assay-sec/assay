# Attack box (hunter door 1). Build from the REPOSITORY ROOT (the requirements files live under
# src/assay/tools/requirements/, the same hashed files the host installer uses):
#   docker build -f docker/attack-box/Dockerfile -t assay-attack-box:0.1.0 .
# The hunter runs commands here. assay attaches the box to an --internal network only (no route
# out), with no capabilities, no Docker socket, a read-only /repo and /run and a writable /work.
#
# Every binary and package is fixed by a hash written in THIS file or in a hashed requirements
# file: ffuf and nuclei by the per-arch sha256 ARGs below (the build never downloads or reads a
# hash list; first pin of a version is trust on first use), semgrep and sqlmap by
# `pip install --require-hashes`. Debian packages (curl, jq, procps) are not pinned by version;
# their versions are recorded in /opt/assay/box-tools.json.
# Bumping ffuf or nuclei: python3 scripts/refresh_box_pins.py [--tool T] [--version V] (it computes
# the sha256 of both assets itself; exit 0 ok, 1 an asset of an already pinned version changed and
# nothing was written, 2 usage or network error; the first pin of a version is trust on first use,
# its cross-check comes from the same publisher). Then review the diff, run
# `assay install --images` (the recipe digest changes by itself, so the old box is rebuilt) and the
# opt-in `-m docker` test. semgrep and sqlmap move only through `uv pip compile --universal
# --generate-hashes --python-version 3.12` plus src/assay/tools/manifest.json, never by editing
# this file alone.
# Keep the versions below equal to src/assay/tools/manifest.json and to the requirements file
# names (tests/test_box_dockerfile.py checks it).
#
# nuclei templates: one set, fixed by release tag AND commit (a tag can move, a commit cannot),
# cloned in the `tools` stage, commit asserted, `.git` removed, baked root-owned at
# /opt/nuclei-templates; nothing is downloaded or updated at run time.
# How nuclei 3.11.1 finds a fixed templates directory (spike, from the official source at tag
# v3.11.1, github.com/projectdiscovery/nuclei, files read, nothing run): pkg/catalog/config/
# nucleiconfig.go init() calls ReadTemplatesConfig(), which reads
# <config dir>/.templates-config.json (config dir = $NUCLEI_CONFIG_DIR, else
# $HOME/.config/nuclei) and takes `nuclei-templates-directory` from it as TemplatesDirectory;
# only when that file is missing does applyDefaultConfig() use $HOME/nuclei-templates.
# NUCLEI_TEMPLATES_DIR is declared in constants.go but is not used to pick the directory. So the
# box writes that one config file for hunter and keeps ONE copy of the templates (no symlink, no
# second tree). The install and the update of templates both sit inside
# config.DefaultConfig.CanCheckForUpdates() in internal/runner/runner.go (lines 130, 149, 152),
# which `-duc` (-disable-update-check) turns off; the `nuclei` on PATH is a wrapper that always
# passes -duc and execs the real binary at /opt/nuclei/bin/nuclei (not on PATH). The wrapper is a
# default, not a boundary: the hunter can run the real binary, and the internal network is the
# control. Not proven by a real build on the machine that wrote this (see build-notes.md).
# The label io.assay.box.recipe is a digest of this file and the two requirements files
# (assay.hunt.box_image.recipe_digest): a changed recipe makes the cached image stale.

ARG NUCLEI_TEMPLATES_TAG=v10.5.4
ARG NUCLEI_TEMPLATES_COMMIT=e7a2f7f0267cc447568b0463bf398a85685e6793
ARG NUCLEI_TEMPLATES_MIN=10000

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS tools
ARG TARGETARCH
ARG NUCLEI_TEMPLATES_TAG
ARG NUCLEI_TEMPLATES_COMMIT
ARG NUCLEI_TEMPLATES_MIN
ARG FFUF_VERSION=2.1.0
ARG FFUF_SHA256_AMD64=fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5
ARG FFUF_SHA256_ARM64=6ae920d09d5202762fca21967a460c6fb88135bdfa806bee4d3d2c430dcedeea
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git unzip \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) ffuf_sha="$FFUF_SHA256_AMD64"; nuclei_sha="$NUCLEI_SHA256_AMD64" ;; \
      arm64) ffuf_sha="$FFUF_SHA256_ARM64"; nuclei_sha="$NUCLEI_SHA256_ARM64" ;; \
      *) echo "unsupported arch $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out/bin; \
    f="ffuf_${FFUF_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    curl -fsSL -o "$f" "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/$f"; \
    echo "${ffuf_sha}  $f" | sha256sum -c -; \
    mkdir ff; tar -xzf "$f" -C ff; mv ff/ffuf /out/bin/; \
    f="nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip"; \
    curl -fsSL -o "$f" "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/$f"; \
    echo "${nuclei_sha}  $f" | sha256sum -c -; \
    mkdir nu /out/nuclei; unzip -q "$f" -d nu; mv nu/nuclei /out/nuclei/
RUN set -eu; \
    git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_TAG" \
      https://github.com/projectdiscovery/nuclei-templates.git /out/templates; \
    got=$(git -C /out/templates rev-parse HEAD); \
    [ "$got" = "$NUCLEI_TEMPLATES_COMMIT" ] \
      || { echo "nuclei-templates $NUCLEI_TEMPLATES_TAG: expected $NUCLEI_TEMPLATES_COMMIT, got $got" >&2; exit 1; }; \
    n=$(find /out/templates -name '*.yaml' | wc -l); \
    [ "$n" -ge "$NUCLEI_TEMPLATES_MIN" ] \
      || { echo "nuclei-templates: $n YAML files, fewer than $NUCLEI_TEMPLATES_MIN" >&2; exit 1; }; \
    rm -rf /out/templates/.git

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
ARG FFUF_VERSION=2.1.0
ARG NUCLEI_VERSION=3.11.1
ARG SQLMAP_VERSION=1.10.11
ARG SEMGREP_VERSION=1.176.0
ARG NUCLEI_TEMPLATES_TAG
ARG NUCLEI_TEMPLATES_COMMIT
ARG NUCLEI_TEMPLATES_MIN
ARG ASSAY_BOX_VERSION=0.1.0
ARG ASSAY_BOX_RECIPE=unknown
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl jq procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 --shell /bin/sh hunter \
 && mkdir /work && chown hunter:hunter /work
COPY src/assay/tools/requirements/semgrep-${SEMGREP_VERSION}.txt /tmp/req/semgrep.txt
COPY src/assay/tools/requirements/sqlmap-${SQLMAP_VERSION}.txt /tmp/req/sqlmap.txt
RUN python -m venv /opt/semgrep \
 && /opt/semgrep/bin/pip install --no-cache-dir --require-hashes -r /tmp/req/semgrep.txt \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
 && python -m venv /opt/sqlmap \
 && /opt/sqlmap/bin/pip install --no-cache-dir --require-hashes -r /tmp/req/sqlmap.txt \
 && ln -s /opt/sqlmap/bin/sqlmap /usr/local/bin/sqlmap \
 && rm -rf /tmp/req
COPY --from=tools /out/bin/ /usr/local/bin/
COPY --from=tools /out/nuclei/nuclei /opt/nuclei/bin/nuclei
COPY --from=tools /out/templates /opt/nuclei-templates
RUN printf '#!/bin/sh\nexec /opt/nuclei/bin/nuclei -duc "$@"\n' > /usr/local/bin/nuclei \
 && chmod 755 /usr/local/bin/nuclei \
 && chown -R root:root /opt/nuclei /opt/nuclei-templates \
 && chmod -R go-w /opt/nuclei /opt/nuclei-templates
LABEL org.opencontainers.image.version="${ASSAY_BOX_VERSION}" \
      io.assay.box.recipe="${ASSAY_BOX_RECIPE}" \
      io.assay.box.tools="ffuf=${FFUF_VERSION},nuclei=${NUCLEI_VERSION},semgrep=${SEMGREP_VERSION},sqlmap=${SQLMAP_VERSION}" \
      io.assay.box.templates="${NUCLEI_TEMPLATES_TAG}"
# no setuid or setgid file may survive in the box; the build fails if one does
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 && [ -z "$(find / -xdev -perm /6000 -type f)" ] \
 && mkdir /opt/assay && chown hunter:hunter /opt/assay
USER hunter
# point nuclei at the one baked templates directory (see the spike above)
RUN mkdir -p /home/hunter/.config/nuclei \
 && printf '{"nuclei-templates-directory":"/opt/nuclei-templates"}\n' \
    > /home/hunter/.config/nuclei/.templates-config.json
# smoke check as hunter: every tool prints a version, the pinned ones equal their ARG; the
# versions are written to /opt/assay/box-tools.json from the tools' own output
RUN set -eu; \
    ver() { \
      name="$1"; shift; \
      out=$("$@" 2>&1) || { echo "smoke: $name exited non-zero: $out" >&2; exit 1; }; \
      v=$(printf '%s\n' "$out" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)*' | head -n 1 || true); \
      [ -n "$v" ] || { echo "smoke: $name printed no version" >&2; exit 1; }; \
      printf '%s %s\n' "$name" "$v"; \
    }; \
    { ver curl curl --version; ver jq jq --version; ver python3 python3 --version; \
      ver ffuf ffuf -V; ver nuclei nuclei -version; \
      ver semgrep env SEMGREP_ENABLE_VERSION_CHECK=0 semgrep --version; \
      ver sqlmap sqlmap --version; } > /tmp/tools.txt; \
    [ "$(grep '^ffuf ' /tmp/tools.txt)" = "ffuf ${FFUF_VERSION}" ] \
      || { echo "smoke: ffuf version is not ${FFUF_VERSION}" >&2; exit 1; }; \
    [ "$(grep '^nuclei ' /tmp/tools.txt)" = "nuclei ${NUCLEI_VERSION}" ] \
      || { echo "smoke: nuclei version is not ${NUCLEI_VERSION}" >&2; exit 1; }; \
    [ "$(grep '^semgrep ' /tmp/tools.txt)" = "semgrep ${SEMGREP_VERSION}" ] \
      || { echo "smoke: semgrep version is not ${SEMGREP_VERSION}" >&2; exit 1; }; \
    [ "$(grep '^sqlmap ' /tmp/tools.txt)" = "sqlmap ${SQLMAP_VERSION}" ] \
      || { echo "smoke: sqlmap version is not ${SQLMAP_VERSION}" >&2; exit 1; }; \
    count=$(nuclei -tl -silent 2>/dev/null | wc -l | tr -d ' '); \
    [ "$count" -ge "$NUCLEI_TEMPLATES_MIN" ] \
      || { echo "nuclei -tl lists $count templates, fewer than $NUCLEI_TEMPLATES_MIN" >&2; exit 1; }; \
    tools=$(jq -R -s -c 'split("\n") | map(select(length > 0) | split(" ") | {name: .[0], version: .[1]}) | sort_by(.name)' /tmp/tools.txt); \
    jq -n -c --argjson tools "$tools" --arg iv "${ASSAY_BOX_VERSION}" \
      --arg tag "${NUCLEI_TEMPLATES_TAG}" --arg commit "${NUCLEI_TEMPLATES_COMMIT}" \
      --argjson count "$count" \
      '{schema: 1, image_version: $iv, tools: $tools, nuclei_templates: {tag: $tag, commit: $commit, count: $count}}' \
      > /opt/assay/box-tools.json; \
    rm -f /tmp/tools.txt
USER root
RUN chown -R root:root /opt/assay && chmod -R go-w /opt/assay
USER hunter
WORKDIR /work
CMD ["sleep", "infinity"]
