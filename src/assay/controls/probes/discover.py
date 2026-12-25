"""Endpoint discovery for the probes (pure, criterion 31): login, register and reset endpoints from
an OpenAPI document, else the URLs ZAP's spider exported, else the auth routes the static controls
check already found. The order is fixed; a source that gives nothing falls through to the next.
Only the path of an endpoint is kept, and only paths: a host in a source is dropped here, so the
probe cannot be pointed anywhere else."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from assay.controls.probes.shapes import LOGOUT_PATHS, ROLE_WORDS

MAX_ENDPOINTS = 6  # per role
_NOTE = re.compile(r"^auth route (?P<method>\S+) (?P<url>\S+) at ")
_PATH_OK = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/\-]*$")
SOURCES = ("openapi", "zap", "static")


@dataclass(frozen=True)
class Endpoint:
    role: str  # login, register or reset
    path: str
    source: str  # openapi, zap or static

    def to_json(self) -> dict[str, str]:
        return {"role": self.role, "path": self.path, "source": self.source}


def role_of(path: str) -> str | None:
    """The role the words of a path name (the last matching segment decides), or None."""
    low = path.lower()
    for role, words in ROLE_WORDS.items():
        if any(w in low for w in words):
            return role
    return None


def clean_path(raw: str) -> str | None:
    """A request path with no host, query or fragment, or None when it is not a plain path."""
    text = raw.strip()
    if "://" in text:
        text = urlsplit(text).path
    text = text.split("?", 1)[0].split("#", 1)[0]
    if not text.startswith("/") or "{" in text or len(text) > 200 or not _PATH_OK.match(text):
        return None
    return text


def from_openapi(doc: Any) -> list[Endpoint]:
    """POST operations of an OpenAPI document whose path names a role."""
    paths = doc.get("paths") if isinstance(doc, Mapping) else None
    out: list[Endpoint] = []
    if not isinstance(paths, Mapping):
        return out
    for raw, ops in paths.items():
        path = clean_path(str(raw))
        if path is None or not isinstance(ops, Mapping):
            continue
        role = role_of(path)
        if role is not None and any(str(m).lower() == "post" for m in ops):
            out.append(Endpoint(role, path, "openapi"))
    return out


def from_zap(text: str | None) -> list[Endpoint]:
    """The spider's URL export (one URL per line, the host is dropped)."""
    out: list[Endpoint] = []
    for line in (text or "").splitlines():
        parts = line.split()
        url = parts[-1] if parts else ""
        path = clean_path(url)
        role = role_of(path) if path else None
        if path is not None and role is not None:
            out.append(Endpoint(role, path, "zap"))
    return out


def from_static(notes: Iterable[str]) -> list[Endpoint]:
    """The auth routes of the static check, from the ledger lines of the controls stage."""
    out: list[Endpoint] = []
    for line in notes:
        m = _NOTE.match(line)
        if m is None:
            continue
        path = clean_path(m.group("url"))
        role = role_of(path) if path else None
        if path is not None and role is not None:
            out.append(Endpoint(role, path, "static"))
    return out


def discover(
    openapi: Any = None, zap_urls: str | None = None, static_notes: Iterable[str] = ()
) -> list[Endpoint]:
    """Per role, the endpoints of the first source (openapi, zap, static) that has one for it."""
    by_source = {
        "openapi": from_openapi(openapi),
        "zap": from_zap(zap_urls),
        "static": from_static(static_notes),
    }
    out: list[Endpoint] = []
    for role in ("login", "register", "reset"):
        for source in SOURCES:
            found = []
            for e in by_source[source]:
                if e.role == role and e.path not in [x.path for x in found]:
                    found.append(e)
            if found:
                out.extend(found[:MAX_ENDPOINTS])
                break
    return out


def logout_candidates(zap_urls: str | None) -> list[str]:
    """Logout paths: the closed list plus any `logout` or `signout` path the spider saw."""
    seen = []
    for line in (zap_urls or "").splitlines():
        parts = line.split()
        path = clean_path(parts[-1]) if parts else None
        if path and any(w in path.lower() for w in ("logout", "signout", "sign-out")):
            seen.append(path)
    return list(dict.fromkeys([*seen, *LOGOUT_PATHS]))[:6]


# -- object URLs for the access probes (access-probes, criteria 7 to 9) --------------------------

MAX_OBJECT_URLS = 50
MAX_PER_SHAPE = 5
_NUMERIC = re.compile(r"^[0-9]{1,18}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# a long hex or base64 string: a capability URL is a secret and is never requested (criterion 8)
_OPAQUE = re.compile(r"^(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{24,}={0,2}$")
_ID_KEY = re.compile(r"^(id|uuid|guid)$|id$", re.IGNORECASE)
UNSAFE_WORDS = ("logout", "signout", "sign-out", "log-out", "delete", "remove", "destroy")
_REQUEST_OK = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/\-?]*$")


def is_object_id(value: str) -> bool:
    return bool(_NUMERIC.match(value) or _UUID.match(value))


def _same_origin(url: str, base_url: str) -> bool:
    a, b = urlsplit(url), urlsplit(base_url)
    if a.scheme.lower() != b.scheme.lower() or (a.hostname or "").lower() != (b.hostname or ""):
        return False
    default = 443 if b.scheme.lower() == "https" else 80
    return (a.port or default) == (b.port or default)


def _classify(url: str) -> tuple[str, str] | None:
    """`(kind, shape)` of a URL's path and query: kind `id`, `opaque` or `none`. The shape has
    each identifier replaced by `{id}` and keeps only the sorted query keys."""
    parts = urlsplit(url)
    kind = "none"
    segments = []
    for seg in parts.path.split("/"):
        if is_object_id(seg):
            kind = "id" if kind != "opaque" else kind
            segments.append("{id}")
        elif _OPAQUE.match(seg):
            kind = "opaque"
            segments.append("{id}")
        else:
            segments.append(seg)
    keys = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if _ID_KEY.search(key) and is_object_id(value):
            kind = "id" if kind != "opaque" else kind
            keys.append(f"{key}={{id}}")
        elif _ID_KEY.search(key) and _OPAQUE.match(value):
            kind = "opaque"
            keys.append(f"{key}={{id}}")
        else:
            keys.append(key)
    shape = "/".join(segments) + ("?" + "&".join(sorted(keys)) if keys else "")
    return kind, shape


def crawl_urls(zap_urls: str | None, base_url: str) -> list[str]:
    """The distinct request targets (path and query) of the ZAP export on the recipe's own origin,
    in file order. A URL on another scheme or host, or with an unsafe character, is dropped."""
    seen: dict[str, None] = {}
    for line in (zap_urls or "").splitlines():
        parts = line.split()
        url = parts[-1] if parts else ""
        if "://" not in url or not _same_origin(url, base_url):
            continue
        split = urlsplit(url)
        target = split.path + (f"?{split.query}" if split.query else "")
        if len(target) <= 300 and _REQUEST_OK.match(target):
            seen[target] = None
    return list(seen)


def unsafe(target: str) -> bool:
    low = urlsplit(target).path.lower()
    return any(w in low for w in UNSAFE_WORDS)


@dataclass
class ObjectUrls:
    """The selection of criteria 7 to 9: what is requested and what is counted, by reason."""

    selected: list[str]
    not_tested: dict[str, int]  # `opaque token`, `unsafe path`, `cap`
    candidates: int  # N: every object URL found, so tested + not tested adds up to it


def object_urls(
    zap_urls: str | None,
    base_url: str,
    max_urls: int = MAX_OBJECT_URLS,
    per_shape: int = MAX_PER_SHAPE,
) -> ObjectUrls:
    """Object URLs of the crawl: a path segment or an `id`-like query value that is a number of
    1 to 18 digits or a UUID. A URL with a long opaque token is counted and not requested. At most
    `max_urls`, at most `per_shape` per shape, the first URL of every shape before any second."""
    not_tested = {"opaque token": 0, "unsafe path": 0, "cap": 0}
    shapes: dict[str, list[str]] = {}
    for target in crawl_urls(zap_urls, base_url):
        found = _classify(target)
        if found is None or found[0] == "none":
            continue
        kind, shape = found
        if kind == "opaque":
            not_tested["opaque token"] += 1
        elif unsafe(target):
            not_tested["unsafe path"] += 1
        else:
            shapes.setdefault(shape, []).append(target)
    total = sum(len(v) for v in shapes.values())
    chosen: list[str] = []
    for rank in range(per_shape):
        for urls in shapes.values():
            if rank < len(urls) and len(chosen) < max_urls:
                chosen.append(urls[rank])
    not_tested["cap"] = total - len(chosen)
    return ObjectUrls(chosen, not_tested, len(chosen) + sum(not_tested.values()))


def plain_urls(zap_urls: str | None, base_url: str, limit: int = 30) -> list[str]:
    """Crawl URLs with no object identifier and no unsafe word (for the JWT and CORS probes)."""
    out = []
    for target in crawl_urls(zap_urls, base_url):
        found = _classify(target)
        if found is not None and found[0] == "none" and not unsafe(target):
            out.append(target)
    return out[:limit]
