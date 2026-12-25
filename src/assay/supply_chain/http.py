"""The HTTP seam of the supply-chain stage. Tests inject a fake `Http`; the default uses urllib.

Only `https` URLs, a timeout on every call, and a size cap on the answer."""

from __future__ import annotations

import contextvars
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

TIMEOUT_S = 60.0
MAX_BODY = 64 * 1024 * 1024


class HttpError(Exception):
    """The request did not complete (connection, timeout, TLS)."""


# The host allow-list of the request in flight (set by fetch_url for the duration of one
# call, per thread): every redirect hop is checked against it, not only the first URL.
ALLOWED_HOSTS: contextvars.ContextVar[frozenset[str] | None] = contextvars.ContextVar(
    "supply_chain_allowed_hosts", default=None
)


# `(timeout per socket operation, largest body to read)` of the request in flight; a caller that
# knows its own limits (the intel fetchers) sets it so the read stops at the cap, not after
# `MAX_BODY` bytes. None: the defaults above.
READ_LIMITS: contextvars.ContextVar[tuple[float, int] | None] = contextvars.ContextVar(
    "supply_chain_read_limits", default=None
)


def _is_allowed(host: str, path: str, allowed: frozenset[str]) -> bool:
    """An entry is a host, or `host/folder/`: one folder of a host that serves other people's files
    too. The path is read decoded: one with a dot segment, a backslash or a second escape never
    matches a folder."""
    if host in allowed:
        return True
    path = unquote(path)
    if "%" in path or "\\" in path or {".", ".."} & set(path.split("/")):
        return False
    return any("/" in entry and f"{host}{path}".startswith(entry) for entry in allowed)


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to another https URL, and to an allowed host when one is set."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise HttpError(f"refusing redirect to a non-https URL: {newurl.split('?')[0]}")
        allowed = ALLOWED_HOSTS.get()
        parts = urlsplit(newurl)
        host = parts.hostname or ""
        if allowed is not None and not _is_allowed(host, parts.path, allowed):
            raise HttpError(f"refusing redirect to {host}: not an official source")
        try:
            port = parts.port
        except ValueError:
            port = -1
        if allowed is not None and port not in (None, 443):
            raise HttpError(f"refusing redirect to {host}: not the https port")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirect)


# The absolute `time.monotonic()` instant by which the request in flight must be done:
# connect, headers and body together. Unlike the socket timeout it cannot be stretched by a peer
# that sends one byte at a time. None: no deadline (the callers that never set one).
DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "supply_chain_deadline", default=None
)
DEADLINE_MESSAGE = "request deadline exceeded"
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)


# (method, url, body, headers) -> Response; raises HttpError when no answer came back
Http = Callable[[str, str, bytes | None, Mapping[str, str]], Response]


def _read(resp, limit: int, deadline: float | None) -> bytes:
    """Read at most `limit` bytes; with a deadline, in chunks that check the clock."""
    if deadline is None:
        return resp.read(limit)
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        if time.monotonic() > deadline:
            raise HttpError(DEADLINE_MESSAGE)
        chunk = resp.read(min(_CHUNK, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _lower(headers: Any) -> dict[str, str]:
    try:
        return {str(k).lower(): str(v) for k, v in headers.items()}
    except AttributeError:  # a test double, or no headers at all
        return {}


def _maybe_decompress(raw: bytes, headers: Mapping[str, str], limit: int) -> bytes:
    """Decompress gzipped HTTP responses up to `limit` bytes (bounded against gzip bombs)."""
    enc = headers.get("content-encoding", "").lower().strip()
    if enc != "gzip" or not raw:
        return raw
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(raw, limit + 1)
        if not dec.eof and len(out) <= limit:
            out += dec.flush(limit + 1 - len(out))
        return out[:limit]
    except zlib.error:
        return raw


def request(
    method: str, url: str, body: bytes | None, headers: Mapping[str, str], deadline: float | None
) -> Response:
    """The urllib request, with no scheme check (`urllib_http` makes it). The socket timeout is
    never longer than the time left to the deadline."""
    req_headers = dict(headers)
    if not any(k.lower() == "accept-encoding" for k in req_headers):
        req_headers["Accept-Encoding"] = "gzip"
    req = urllib.request.Request(url, data=body, method=method, headers=req_headers)  # noqa: S310
    timeout, limit = READ_LIMITS.get() or (TIMEOUT_S, MAX_BODY)
    if deadline is not None:
        timeout = max(0.05, min(timeout, deadline - time.monotonic()))
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            resp_headers = _lower(getattr(resp, "headers", None))
            raw = _read(resp, limit, deadline)
            return Response(resp.status, _maybe_decompress(raw, resp_headers, limit), resp_headers)
    except urllib.error.HTTPError as exc:
        return Response(
            exc.code, _read(exc, limit, deadline), _lower(getattr(exc, "headers", None))
        )
    except HttpError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HttpError(str(getattr(exc, "reason", exc))) from exc


def request_with_deadline(
    method: str, url: str, body: bytes | None, headers: Mapping[str, str], deadline: float
) -> Response:
    """A hard wall-clock bound over connect, headers and body: the request runs in a daemon
    thread and the caller stops waiting at the deadline (a peer that sends one byte at a time
    keeps only that thread, which ends at its next chunk or socket timeout)."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise HttpError(DEADLINE_MESSAGE)
    box: dict[str, Any] = {}
    context = contextvars.copy_context()

    def work() -> None:
        try:
            box["response"] = context.run(request, method, url, body, headers, deadline)
        except BaseException as exc:  # handed to the caller below
            box["error"] = exc

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(left)
    if worker.is_alive():
        raise HttpError(DEADLINE_MESSAGE)
    if "error" in box:
        raise box["error"]
    return box["response"]


def urllib_http(method: str, url: str, body: bytes | None, headers: Mapping[str, str]) -> Response:
    if not url.startswith("https://"):
        raise HttpError(f"refusing non-https URL: {url.split('?')[0]}")
    deadline = DEADLINE.get()
    if deadline is None:
        return request(method, url, body, headers, None)
    return request_with_deadline(method, url, body, headers, deadline)
