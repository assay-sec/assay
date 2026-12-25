#!/usr/bin/env python3
"""Move or check the release pins of the attack box (docker/attack-box/Dockerfile).

    python3 scripts/refresh_box_pins.py [--tool ffuf|nuclei] [--version V] [--check]
    python3 scripts/refresh_box_pins.py --templates v10.5.5

The script downloads the linux amd64 and arm64 release assets of ffuf and nuclei over HTTPS,
computes their sha256 itself and rewrites the `<TOOL>_VERSION` and `<TOOL>_SHA256_*` ARGs of the
Dockerfile, and nothing else. It prints one line per asset: `nuclei 3.11.2 linux-amd64 <64 hex>`.

Exit codes: 0 pins written (or already right, or `--check` clean); 1 an asset of an already pinned
version hashes differently, or a published digest disagrees with the computed hash (nothing is
written); 2 usage error or network error (nothing is written).

Trust on first use: the first pin of a version is the hash of what the publisher serves today. The
cross-check (nuclei's release API `digest`, or the release checksums file) comes from the same
publisher, so it catches a corrupt download, not a publisher that serves bad bytes from the start.
The value written is always the one computed here. After that, a changed hash for a pinned
version is refused (exit 1).

`--templates <tag>` resolves the nuclei-templates tag with `git ls-remote` (the `^{}` line when the
tag is annotated, the plain line otherwise) and rewrites NUCLEI_TEMPLATES_TAG and
NUCLEI_TEMPLATES_COMMIT. `--check` recomputes every pinned asset hash and writes nothing.

Only github.com, objects.githubusercontent.com, release-assets.githubusercontent.com (GitHub's
own release download host) and api.github.com are fetched, over HTTPS; a redirect to any other
host is refused; an asset above 200 MB is refused; the Dockerfile is written atomically.

Bump procedure: run this script, review the diff, rebuild with `assay install --images` (the
recipe digest changes by itself and the old box is rebuilt), run the opt-in `-m docker` test.
semgrep and sqlmap are never bumped here: use `uv pip compile --universal --generate-hashes
--python-version 3.12` for the requirements file and `src/assay/tools/manifest.json`, then the
Dockerfile ARG, all to the same version string.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[1] / "docker" / "attack-box" / "Dockerfile"
HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "api.github.com",
    }
)
MAX_BYTES = 200 * 1024 * 1024
ARCHES = ("amd64", "arm64")
TOOL_RE = re.compile(r"^[a-z]+$")
VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,19}$")
TAG_RE = re.compile(r"^v?[0-9][0-9A-Za-z.+-]{0,19}$")
TEMPLATES_REPO = "https://github.com/projectdiscovery/nuclei-templates"
# tool -> (repository, asset name template)
TOOLS = {
    "ffuf": ("ffuf/ffuf", "ffuf_{v}_linux_{arch}.tar.gz"),
    "nuclei": ("projectdiscovery/nuclei", "nuclei_{v}_linux_{arch}.zip"),
}


class NetworkError(Exception):
    """A fetch failed or was refused (exit 2)."""


class RateLimited(NetworkError):
    """HTTP 403 or 429: GitHub's unauthenticated API limit, not a missing release."""


class NotFound(NetworkError):
    """The URL answered 404."""


Fetch = Callable[[str], bytes]
LsRemote = Callable[[str, str], str]


# -- fetching ------------------------------------------------------------------------------------


def check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "") not in HOSTS:
        raise NetworkError(f"refused: {parts.hostname or url} is not an allowed host over https")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_capped(resp, max_bytes: int = MAX_BYTES) -> bytes:  # type: ignore[no-untyped-def]
    """Read the whole response, refusing more than `max_bytes`."""
    chunks, total = [], 0
    while chunk := resp.read(1024 * 1024):
        total += len(chunk)
        if total > max_bytes:
            raise NetworkError(f"refused: the download is larger than {max_bytes // 1024**2} MB")
        chunks.append(chunk)
    return b"".join(chunks)


def http_fetch(url: str) -> bytes:
    check_url(url)
    opener = urllib.request.build_opener(_Redirects)
    request = urllib.request.Request(url, headers={"User-Agent": "assay-pins"})  # noqa: S310
    try:
        with opener.open(request) as r:
            check_url(r.geturl())
            return read_capped(r)
    except urllib.error.HTTPError as exc:
        kind = (
            NotFound if exc.code == 404 else RateLimited if exc.code in (403, 429) else NetworkError
        )
        raise kind(f"{url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise NetworkError(f"{url}: {exc}") from exc


def git_ls_remote(repo: str, tag: str) -> str:
    out = subprocess.run(
        ["git", "ls-remote", repo, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if out.returncode != 0:
        raise NetworkError(f"git ls-remote failed: {out.stderr.strip()[:200]}")
    return out.stdout


def resolve_tag(ls_remote: LsRemote, tag: str) -> str:
    """The commit a tag points at: the `^{}` line for an annotated tag, else the plain line."""
    plain = peeled = None
    for line in ls_remote(TEMPLATES_REPO, tag).splitlines():
        sha, _, ref = line.partition("\t")
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            continue
        if ref == f"refs/tags/{tag}^{{}}":
            peeled = sha
        elif ref == f"refs/tags/{tag}":
            plain = sha
    commit = peeled or plain
    if commit is None:
        raise NetworkError(f"tag {tag} not found in {TEMPLATES_REPO}")
    return commit


# -- the Dockerfile ------------------------------------------------------------------------------


def arg_name(tool: str, kind: str, arch: str = "") -> str:
    return f"{tool.upper()}_{kind}" + (f"_{arch.upper()}" if arch else "")


def read_arg(text: str, name: str) -> str:
    """The value of `ARG name=value`; every declaration (the build stages repeat versions) must
    agree."""
    found = set(re.findall(rf"^ARG {name}=(\S+)$", text, re.M))
    if len(found) != 1:
        raise NetworkError(f"the Dockerfile must hold `ARG {name}=<value>` with one value")
    return found.pop()


def set_args(text: str, values: dict[str, str]) -> str:
    for name, value in values.items():
        read_arg(text, name)
        text = re.sub(
            rf"^ARG {name}=\S+$", lambda _m, n=name, v=value: f"ARG {n}={v}", text, flags=re.M
        )
    return text


def write_atomic(path: Path, text: str) -> None:
    """Temp file in the same folder, then `os.replace`: a crash leaves the old file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".pins-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# -- one tool ------------------------------------------------------------------------------------


def published_digest(fetch: Fetch, tool: str, version: str, asset: str) -> str | None:
    """The sha256 the publisher shows for `asset`: the release API `digest`, else the checksums
    file; None when neither has it."""
    repo = TOOLS[tool][0]
    try:
        api = json.loads(
            fetch(f"https://api.github.com/repos/{repo}/releases/tags/v{version}").decode()
        )
        for a in api.get("assets", []):
            digest = str(a.get("digest") or "")
            if a.get("name") == asset and digest.startswith("sha256:"):
                return digest[7:].lower()
    except (NotFound, RateLimited, ValueError, AttributeError):
        pass
    try:
        sums = fetch(
            f"https://github.com/{repo}/releases/download/v{version}/{tool}_{version}_checksums.txt"
        ).decode()
    except NotFound:
        return None
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == asset:
            return parts[0].lower()
    return None


def process_tool(
    tool: str, version: str, text: str, fetch: Fetch, out: Callable[[str], None]
) -> tuple[dict[str, str], list[str]]:
    """The ARG values to write and the problems (exit 1) for one tool."""
    pinned_version = read_arg(text, arg_name(tool, "VERSION"))
    values = {arg_name(tool, "VERSION"): version}
    problems: list[str] = []
    for arch in ARCHES:
        asset = TOOLS[tool][1].format(v=version, arch=arch)
        url = f"https://github.com/{TOOLS[tool][0]}/releases/download/v{version}/{asset}"
        computed = hashlib.sha256(fetch(url)).hexdigest()
        out(f"{tool} {version} linux-{arch} {computed}")
        theirs = published_digest(fetch, tool, version, asset)
        if theirs is None:
            out(f"{tool} {version} linux-{arch}: no published digest")
        elif theirs != computed:
            problems.append(
                f"{tool} {version} {arch}: published digest {theirs} differs from computed "
                f"{computed}"
            )
        name = arg_name(tool, "SHA256", arch)
        old = read_arg(text, name)
        if version == pinned_version and old != computed:
            problems.append(
                f"{tool} {version} {arch}: pinned {old} but the asset now hashes to {computed}"
            )
        values[name] = computed
    return values, problems


# -- main ----------------------------------------------------------------------------------------


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="refresh_box_pins.py",
        description=(__doc__ or "").split("\n\n", 1)[0],
        epilog=(__doc__ or "").split("\n\n", 1)[1],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--tool", help="ffuf or nuclei (default: both)")
    p.add_argument("--version", help="the release to pin (default: the pinned one)")
    p.add_argument(
        "--check", action="store_true", help="recompute every pinned hash, write nothing"
    )
    p.add_argument("--templates", metavar="TAG", help="move the nuclei-templates tag and commit")
    p.add_argument("--dockerfile", type=Path, default=DOCKERFILE, help=argparse.SUPPRESS)
    return p


def main(
    argv: list[str] | None = None,
    *,
    fetch: Fetch = http_fetch,
    ls_remote: LsRemote = git_ls_remote,
    out: Callable[[str], None] = print,
) -> int:
    args = parser().parse_args(argv)  # a usage error exits 2 here, before any URL is built
    if args.tool and (not TOOL_RE.match(args.tool) or args.tool not in TOOLS):
        print(f"usage: unknown --tool {args.tool!r} (ffuf or nuclei)", file=sys.stderr)
        return 2
    if args.version and not VERSION_RE.match(args.version):
        print(f"usage: bad --version {args.version!r}", file=sys.stderr)
        return 2
    if args.templates and not TAG_RE.match(args.templates):
        print(f"usage: bad --templates {args.templates!r}", file=sys.stderr)
        return 2
    path: Path = args.dockerfile
    try:
        text = path.read_text(encoding="utf-8")
        values: dict[str, str] = {}
        problems: list[str] = []
        only_templates = args.templates and not (args.tool or args.version or args.check)
        if not only_templates:
            for tool in [args.tool] if args.tool else list(TOOLS):
                version = (
                    read_arg(text, arg_name(tool, "VERSION"))
                    if args.check or not args.version
                    else args.version
                )
                got, bad = process_tool(tool, version, text, fetch, out)
                values.update(got)
                problems += bad
        if args.templates and not args.check:
            commit = resolve_tag(ls_remote, args.templates)
            out(
                f"nuclei-templates commit {read_arg(text, 'NUCLEI_TEMPLATES_COMMIT')} -> {commit}"
                f" ({args.templates})"
            )
            values["NUCLEI_TEMPLATES_TAG"] = args.templates
            values["NUCLEI_TEMPLATES_COMMIT"] = commit
    except (NetworkError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 1
    if args.check:
        return 0
    try:
        new = set_args(text, values)
        if new != text:
            write_atomic(path, new)
    except (NetworkError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
