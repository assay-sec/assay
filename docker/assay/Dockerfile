# assay image (door 10). Build from the repository root:
#   docker build -f docker/assay/Dockerfile -t assay:<version> .
# Run:
#   docker run --rm -v "$PWD:/src" assay:<version> scan /src --out /src/out/findings.json
# Add `-v /var/run/docker.sock:/var/run/docker.sock` to enable the dynamic stage.

# Docker CLI and compose plugin come from the official CLI image (28.3.0), pinned by digest.
FROM docker@sha256:402f150151fd6e68c8f9a0cb7c50d35ee3bf64268d920716b4f6dc93bf093830 AS dockercli

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS tools
ARG TARGETARCH
ARG TRIVY_VERSION=0.74.0
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.97.5
ARG NUCLEI_VERSION=3.11.1
# safe.directory: the Action and the documented command mount the repository at /src, owned by
# another uid than the container user, and git refuses such a directory without it. Only that
# path (AD-274): a mount anywhere else is read as a plain directory, never trusted by default.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
# Every archive is checked against the checksums file published in the same release.
RUN set -eu; \
    case "$TARGETARCH" in \
      arm64) trivy_a=ARM64; gitleaks_a=arm64; other_a=arm64 ;; \
      amd64) trivy_a=64bit; gitleaks_a=x64; other_a=amd64 ;; \
      *) echo "unsupported arch $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    fetch() { \
      curl -fsSL -o "$2" "$1/$2"; \
      curl -fsSL -o "$3" "$1/$3"; \
      grep -F " $2" "$3" | sha256sum -c -; \
    }; \
    mkdir -p /out/bin /out/licenses; \
    b=https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}; \
    fetch "$b" "trivy_${TRIVY_VERSION}_Linux-${trivy_a}.tar.gz" "trivy_${TRIVY_VERSION}_checksums.txt"; \
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-${trivy_a}.tar.gz" trivy LICENSE; \
    mv trivy /out/bin/; mv LICENSE /out/licenses/trivy-LICENSE; \
    b=https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}; \
    fetch "$b" "gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_a}.tar.gz" "gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    mkdir gl; tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_a}.tar.gz" -C gl; \
    mv gl/gitleaks /out/bin/; mv gl/LICENSE /out/licenses/gitleaks-LICENSE; \
    b=https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}; \
    fetch "$b" "trufflehog_${TRUFFLEHOG_VERSION}_linux_${other_a}.tar.gz" "trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt"; \
    mkdir th; tar -xzf "trufflehog_${TRUFFLEHOG_VERSION}_linux_${other_a}.tar.gz" -C th; \
    mv th/trufflehog /out/bin/; mv th/LICENSE /out/licenses/trufflehog-LICENSE; \
    b=https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}; \
    fetch "$b" "nuclei_${NUCLEI_VERSION}_linux_${other_a}.zip" "nuclei_${NUCLEI_VERSION}_checksums.txt"; \
    mkdir nu; unzip -q "nuclei_${NUCLEI_VERSION}_linux_${other_a}.zip" -d nu; \
    mv nu/nuclei /out/bin/; \
    if [ -f nu/LICENSE.md ]; then mv nu/LICENSE.md /out/licenses/nuclei-LICENSE; fi

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
ARG SEMGREP_VERSION=1.176.0
ARG GUARDDOG_VERSION=3.2.0
ARG ZIZMOR_VERSION=1.32.0
ARG UV_VERSION=0.14.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system safe.directory /src

# Semgrep in its own virtual environment, so its dependencies never meet assay's.
RUN python -m venv /opt/semgrep \
 && /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep

# GuardDog (supply-chain code analysis) in its own virtual environment too.
RUN python -m venv /opt/guarddog \
 && /opt/guarddog/bin/pip install --no-cache-dir "guarddog==${GUARDDOG_VERSION}" \
 && ln -s /opt/guarddog/bin/guarddog /usr/local/bin/guarddog

# zizmor (GitHub Actions auditor, MIT) in its own virtual environment. Its wheel is the Rust
# binary; pip installs it only from the hashed requirements file (every wheel and the sdist of
# the release), the same file `assay install` uses.
COPY src/assay/tools/requirements/zizmor-${ZIZMOR_VERSION}.txt /tmp/zizmor-requirements.txt
RUN python -m venv /opt/zizmor \
 && /opt/zizmor/bin/pip install --no-cache-dir --require-hashes -r /tmp/zizmor-requirements.txt \
 && ln -s /opt/zizmor/bin/zizmor /usr/local/bin/zizmor \
 && rm /tmp/zizmor-requirements.txt

COPY --from=tools /out/bin/ /usr/local/bin/
COPY --from=tools /out/licenses/ /usr/share/doc/assay/licenses/
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose \
     /usr/local/libexec/docker/cli-plugins/docker-compose
COPY docker/assay/NOTICE.md /usr/share/doc/assay/NOTICE.md

# README.md and the licence files are named by pyproject.toml: the wheel does not build without them.
COPY pyproject.toml uv.lock README.md LICENSE NOTICE THIRD_PARTY_LICENSES.md /build/
COPY src /build/src
COPY schema /build/schema
# Assay's own dependencies are the versions of uv.lock, checked by hash. `ai` and `mcp` serve --triage, --hunt and `assay mcp`; the web mode is not here.
RUN python -m venv /tmp/uv && /tmp/uv/bin/pip install --no-cache-dir "uv==${UV_VERSION}" \
 && /tmp/uv/bin/uv export --project /build --frozen --no-dev --no-emit-project \
      --extra ai --extra mcp --quiet --output-file /tmp/requirements.txt \
 && python -m venv /opt/assay \
 && /opt/assay/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && /opt/assay/bin/pip install --no-cache-dir --no-deps /build \
 && ln -s /opt/assay/bin/assay /usr/local/bin/assay \
 && assay --help > /dev/null \
 && rm -rf /build /tmp/uv /tmp/requirements.txt /root/.cache /root/.assay

# ASSAY_IN_IMAGE makes assay run its dynamic stage in sibling mode (and only with the Docker socket
# mounted). ASSAY_DEFAULT_TOOLS is the default tool list: everything but CodeQL. A flag or the
# `tools` key of assay.yaml still wins.
ENV ASSAY_IN_IMAGE=1 \
    ASSAY_DEFAULT_TOOLS=trivy,gitleaks,trufflehog,semgrep,zap,nuclei,supply-chain,osv,agent-config,zizmor

WORKDIR /src
ENTRYPOINT ["assay"]
