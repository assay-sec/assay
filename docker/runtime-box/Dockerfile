# The runtime box: a disposable container for text-only LLM tasks run by Codex or Cursor
# (AD-091). Built locally:
#   docker build -f docker/runtime-box/Dockerfile -t assay-runtime-box:0.2.0 docker/runtime-box
# The base is pinned by the digest of the multi-arch index of node:22-bookworm-slim.
FROM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee

ARG TARGETARCH
# Cursor publishes no package-manager artifact: the official installer (https://cursor.com/install)
# downloads a versioned tarball from downloads.cursor.com. This fetches the same tarball for a
# fixed version and verifies its sha256 per architecture.
ARG CURSOR_VERSION=2026.07.09-a3815c0
ARG CURSOR_SHA256_ARM64=11b2b6801136a11a3632a4b1080ea3bfc7d97d0a68382be9ede1faf5333207fb
ARG CURSOR_SHA256_AMD64=c7c1f32249cedb99cc20cd4eed1f9308dc2299a78c283bbc6efd6d658cd4977e

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 \
    && rm -rf /var/lib/apt/lists/*

# Codex: installed with `npm ci` from the committed package.json and package-lock.json (0.163.0,
# integrity hashes for the CLI and its per-platform packages). These two files are the only
# thing copied from the host. python3 runs the egress proxy (src/assay/hunt/egress_proxy.py,
# passed as `python3 -c` at run time, never baked in). bubblewrap is not installed: Codex's own
# sandbox cannot start in the box (no namespaces); the box and its egress allow-list are the
# sandbox (AD-093).
COPY package.json package-lock.json /opt/codex/
RUN cd /opt/codex && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && ln -s /opt/codex/node_modules/.bin/codex /usr/local/bin/codex \
    && npm cache clean --force

RUN set -eu; \
    case "${TARGETARCH}" in \
      arm64) arch=arm64; sum="${CURSOR_SHA256_ARM64}" ;; \
      amd64) arch=x64; sum="${CURSOR_SHA256_AMD64}" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://downloads.cursor.com/lab/${CURSOR_VERSION}/linux/${arch}/agent-cli-package.tar.gz" \
      -o /tmp/cursor.tgz; \
    echo "${sum}  /tmp/cursor.tgz" | sha256sum -c -; \
    mkdir -p /opt/cursor-agent; \
    tar --strip-components=1 -xzf /tmp/cursor.tgz -C /opt/cursor-agent; \
    rm /tmp/cursor.tgz; \
    ln -s /opt/cursor-agent/cursor-agent /usr/local/bin/cursor-agent

RUN codex --version && cursor-agent --version

# No user code, no login and no secret is baked in. The box runs read-only with tmpfs mounts
# for HOME, /work and /io; assay copies the login and the brief in at run time.
ENV HOME=/home/box
WORKDIR /work
CMD ["sleep", "3600"]
