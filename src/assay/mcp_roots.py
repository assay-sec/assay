"""Where the MCP server may read (AD-276). A tool call comes from a model, so a path it names is
never trusted: it is resolved (symbolic links followed) and must sit inside a root the operator
allowed. The roots are the server's working directory when it started, plus the paths of the
environment variable `ASSAY_MCP_ROOTS` (separated like `PATH`)."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import unquote, urlsplit

from assay.checkout import is_git_url
from assay.config import UsageError

ROOTS_ENV = "ASSAY_MCP_ROOTS"
_SCP_LIKE = re.compile(r"^[\w.-]+@[\w.-]+:")


def default_roots(env: Mapping[str, str] | None = None) -> list[Path]:
    """The working directory now, then each non-empty entry of `ASSAY_MCP_ROOTS`, resolved."""
    env = os.environ if env is None else env
    found = [Path.cwd().resolve()]
    for entry in (env.get(ROOTS_ENV) or "").split(os.pathsep):
        if entry.strip():
            root = Path(entry.strip()).expanduser().resolve()
            if root not in found:
                found.append(root)
    return found


def inside(path: Path, roots: Sequence[Path]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def _refusal(what: str, shown: str, roots: Sequence[Path]) -> UsageError:
    listing = ", ".join(str(r) for r in roots)
    return UsageError(
        f"{what} {shown} is outside the allowed roots ({listing}); the server reads only its "
        f"working directory and the paths in {ROOTS_ENV}"
    )


def resolve_in(value: str | Path, roots: Sequence[Path], what: str) -> Path:
    """The resolved `value`, which must be inside one of `roots`."""
    resolved = Path(value).expanduser().resolve()
    if not inside(resolved, roots):
        raise _refusal(what, str(value), roots)
    return resolved


def local_path_of(source: str) -> Path | None:
    """The local path a target names, or None for a remote git URL. `file://` is local."""
    if source.startswith("file://"):
        return Path(unquote(urlsplit(source).path))
    if is_git_url(source) or _SCP_LIKE.match(source):
        return None
    return Path(source)


def _addresses(host: str) -> list[str]:
    """What `host` means to git: the old spellings of an IPv4 address (`127.1`, `2130706433`,
    `0x7f000001`) and the names in DNS. Empty when it does not resolve: git cannot reach it."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        return [socket.inet_ntoa(socket.inet_aton(host))]
    except (OSError, UnicodeError):
        pass
    try:
        return [str(i[4][0]) for i in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        return []


def _check_remote_target(target: str) -> str:
    """Allow only HTTPS remote git URLs with non-local, non-private hostnames in MCP."""
    if _SCP_LIKE.match(target):
        raise UsageError(
            f"remote target {target!r} uses SSH/SCP syntax; MCP allows only public https:// URLs"
        )
    parts = urlsplit(target)
    if parts.scheme != "https":
        raise UsageError(
            f"remote target {target!r} must use https:// (got {parts.scheme or 'none'!r})"
        )
    host = (parts.hostname or "").strip().lower().rstrip(".")
    # git and urllib must read the same host: no `%31` (git decodes it), `\\`, second `@` or IDN
    if parts.netloc.count("@") > 1 or not re.fullmatch(r"[a-z0-9._:-]*", host):
        raise UsageError(f"remote target {target!r} has a host this server does not accept")
    if not host or host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise UsageError(f"remote target {target!r} points at a local host ({host!r})")
    for found in _addresses(host):
        if not ipaddress.ip_address(found.partition("%")[0]).is_global:
            raise UsageError(f"remote target {target!r} points at a non-public IP address ({host})")
    return target


def check_target(target: str, roots: Sequence[Path]) -> str:
    """The target to scan: a validated public HTTPS URL, or a local path resolved inside roots
    so what is checked and what is scanned cannot differ (a link swapped in between)."""
    local = local_path_of(target)
    if local is None:
        return _check_remote_target(target)
    return str(resolve_in(local, roots, "target"))


def check_source(source: str, roots: Sequence[Path]) -> None:
    """`target.source` of a findings document: a local path must be inside the roots too."""
    local = local_path_of(source)
    if local is not None:
        resolve_in(local, roots, "target source")


def run_findings(value: str, roots: Sequence[Path]) -> Path:
    """A findings.json of a run directory (`<root>/.../.assay/runs/<id>/findings.json`) inside the
    roots; the link is followed before the check."""
    resolved = resolve_in(value, roots, "findings path")
    run = resolved.parent
    if (
        resolved.name != "findings.json"
        or run.parent.name != "runs"
        or run.parent.parent.name != ".assay"
    ):
        raise UsageError(
            f"findings path {value} is not in a run directory (.assay/runs/<id>/findings.json) "
            "that a scan wrote"
        )
    return resolved
