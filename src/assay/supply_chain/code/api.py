"""The extension points of the code analysis: data types and the registries."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from assay.runner import Runner
from assay.supply_chain.http import ALLOWED_HOSTS, MAX_BODY, Http, HttpError
from assay.supply_chain.model import Dependency

REMOVED_STATUSES = (404, 410)
MATCH = "match"
MISMATCH = "mismatch"
UNVERIFIED = "unverified"

USER_AGENT = {"User-Agent": "assay-supply-chain (+https://github.com/assay-sec/assay)"}


class FetchError(Exception):
    """The registry did not give the package (down, 404, wrong host, too large)."""


class TooLarge(FetchError):
    """The download reached the size cap. A published version never changes, so neither does this
    (the stage remembers it per package, version and hash, and the cap it was measured with)."""


class RateLimited(FetchError):
    """The registry answered HTTP 429; `retry_after` is its `Retry-After` in seconds when it
    gave a readable one."""

    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class Removed(FetchError):
    """The registry answered 404 or 410: the version was removed (unpublished or taken down).

    Not a failure of the stage: the package is skipped with a note, its advisories are kept."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


class Skip(Exception):
    """There is no source to analyse (the package is not counted as analysed, nor as failed)."""


@dataclass(frozen=True)
class Download:
    data: bytes
    format: str  # tar | zip | gem | (a format added with register_extractor)
    filename: str
    wheel: bool = False  # a binary distribution: compiled files are expected inside


@dataclass(frozen=True)
class Verification:
    status: str  # MATCH | MISMATCH | UNVERIFIED
    note: str = ""


@dataclass(frozen=True)
class Fetcher:
    ecosystem: str
    download: Callable[[Dependency, Http], Download]
    verify: Callable[[Dependency, Download], Verification]


@dataclass(frozen=True)
class Signal:
    rule: str  # the rule name, e.g. `assay-bidi-unicode` or `guarddog-threat-filesystem-read`
    file: str  # path inside the package
    line: int | None
    message: str
    excerpt: str = ""  # trimmed to 2 000 characters by the stage
    source: str = "assay"


@dataclass(frozen=True)
class Job:
    """What an analyzer gets: the extracted directory and where it came from."""

    dep: Dependency
    root: Path
    runner: Runner
    wheel: bool = False
    files: tuple[str, ...] = ()  # relative paths, sorted


@dataclass
class AnalyzerResult:
    signals: list[Signal] = field(default_factory=list)
    skipped: str | None = None  # why the analyzer did not run (e.g. binary not installed)


class Analyzer(Protocol):
    name: str

    def applies(self, ecosystem: str) -> bool: ...

    def version(self, runner: Runner) -> str:
        """Goes in the cache key. `missing` when the analyzer cannot run."""
        ...

    def analyze(self, job: Job) -> AnalyzerResult: ...


FETCHERS: dict[str, Fetcher] = {}
ANALYZERS: list[Analyzer] = []
EXTRACTORS: dict[str, Callable[[bytes, Path], None]] = {}


def register_fetcher(fetcher: Fetcher) -> None:
    FETCHERS[fetcher.ecosystem] = fetcher


def register_analyzer(analyzer: Analyzer) -> None:
    ANALYZERS[:] = [a for a in ANALYZERS if a.name != analyzer.name] + [analyzer]


def register_extractor(fmt: str, fn: Callable[[bytes, Path], None]) -> None:
    EXTRACTORS[fmt] = fn


def _retry_after(headers: Mapping[str, str] | None) -> float | None:
    """`Retry-After` as seconds (the delta form only; a date or junk is None)."""
    text = (headers or {}).get("retry-after", "").strip()
    if text.isdigit() and len(text) < 9:
        return float(text)
    return None


def fetch_url(
    http: Http,
    url: str,
    hosts: frozenset[str],
    headers: Mapping[str, str] | None = None,
) -> bytes:
    """GET `url` through the seam. https only, host in `hosts`, 200 only, under the size cap."""
    parts = urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "") not in hosts:
        raise FetchError(f"refusing {parts.scheme}://{parts.hostname}: not an official source")
    token = ALLOWED_HOSTS.set(hosts)  # redirects are re-checked against the same allow-list
    try:
        resp = http("GET", url, None, {**USER_AGENT, **(headers or {})})
    except HttpError as exc:
        raise FetchError(f"registry unreachable: {exc}") from exc
    finally:
        ALLOWED_HOSTS.reset(token)
    if resp.status in REMOVED_STATUSES:
        raise Removed(
            f"registry answered HTTP {resp.status} for {parts.hostname}{parts.path}", resp.status
        )
    if resp.status == 429:
        raise RateLimited(
            f"registry answered HTTP 429 for {parts.hostname}{parts.path}",
            _retry_after(getattr(resp, "headers", None)),
        )
    if resp.status != 200:
        raise FetchError(f"registry answered HTTP {resp.status} for {parts.hostname}{parts.path}")
    if len(resp.body) >= MAX_BODY:
        raise TooLarge(f"download is {MAX_BODY} bytes or more")
    return resp.body
