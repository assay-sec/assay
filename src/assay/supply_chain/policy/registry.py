"""Registry facts for a locked version (door 1, AD-225): one GET per request to a host that
`fetchers.py` already allows, through the injected `Http` and `fetch_url` (https only, host
allow-list on every redirect hop, 200 only), under a short timeout and an 8 MiB body cap.

The answer is attacker-influenced JSON (a package author writes `deprecated`): it is read for a
few fields, text is capped and never used to build a URL. A request that did not answer is an
`error` on the facts, never a guess."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote

from assay.jsonguard import TooDeep, loads
from assay.redact import mask_secrets
from assay.scope import printable
from assay.supply_chain.code.api import FetchError, RateLimited, Removed, fetch_url
from assay.supply_chain.code.fetchers import GO_HOSTS, RUBYGEMS_HOSTS, go_escape
from assay.supply_chain.http import DEADLINE, READ_LIMITS, Http
from assay.supply_chain.model import GO, NPM, PYPI, RUBYGEMS
from assay.supply_chain.policy.guard import GUARD, REQUEST_S, Refused

TIMEOUT_S = REQUEST_S
MAX_BODY = 8 * 1024 * 1024
NPM_MAX_BODY = 32 * 1024 * 1024
MAX_TEXT = 200
MAX_NAME = 214

NPM_HOSTS = frozenset({"registry.npmjs.org"})
PYPI_HOSTS = frozenset({"pypi.org"})


@dataclass
class Facts:
    """What a registry says about one locked version. `present` False: the registry does not
    serve the version (HTTP 404/410 or absent from the package document): not a policy finding,
    the code-analysis `removed` path owns it. `error` set: the lookup did not answer (nothing
    else is meaningful). `state_known` False: only `published` is trusted (cached)."""

    published: str | None = None
    deprecated: str | None = None
    yanked: bool | None = None
    yanked_reason: str | None = None
    latest_release: str | None = None
    latest_version: str | None = None
    present: bool = True
    error: str | None = None
    state_known: bool = True
    # why `error` is set, when it is not a plain failure: "budget" (the run's time is spent),
    # "host" (the breaker stopped `host`), "too_large" (a document over the cap)
    kind: str | None = None
    host: str | None = None
    # why `published` is missing though the version is served (so the note says it)
    age_reason: str | None = None


_BIDI = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")


def clean_text(text: Any) -> str:
    """Registry text for any output: capped, control characters as `\\xNN`, bidirectional
    controls and zero-width characters as `\\uNNNN` (a name or a deprecation message must not
    reorder the line it is printed in), secrets masked."""
    escaped = _BIDI.sub(lambda m: f"\\u{ord(m.group()):04x}", printable(str(text)[:MAX_TEXT]))
    return mask_secrets(escaped)


_NPM_NAME = re.compile(r"(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*")
_PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_GO_NAME = re.compile(r"[A-Za-z0-9._~+-]+(/[A-Za-z0-9._~+-]+)*")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~!-]*")


def name_error(ecosystem: str, name: str) -> str | None:
    """Why this name may not go into a registry URL, or None. No network call is made for a
    name that fails: a lockfile (or an agent) chooses it."""
    if not name or len(name) > MAX_NAME:
        return f"name is empty or over {MAX_NAME} characters"
    pattern = {NPM: _NPM_NAME, PYPI: _PLAIN_NAME, RUBYGEMS: _PLAIN_NAME}.get(ecosystem, _GO_NAME)
    if not pattern.fullmatch(name) or (ecosystem == GO and ".." in name.split("/")):
        return "name has a character a registry name cannot have"
    return None


def version_error(version: str) -> str | None:
    if not version or len(version) > MAX_NAME:
        return f"version is empty or over {MAX_NAME} characters"
    if not _VERSION.fullmatch(version):
        return "version has a character a release version cannot have"
    return None


class TooLarge(FetchError):
    """The document is over the byte cap of its registry."""


class Stopped(FetchError):
    """The guard refused the request (`kind` budget or host): nothing was sent."""

    def __init__(self, refused: Refused) -> None:
        super().__init__(str(refused))
        self.kind = refused.kind
        self.host = refused.host


def _host_of(url: str) -> str:
    return url.split("/")[2] if url.startswith("https://") else ""


def _counts_as_failure(exc: FetchError) -> bool:
    """A host that does not answer, or answers 5xx or 403: the breaker's food. A document that is
    too large or not JSON is not a host failure."""
    text = str(exc)
    return text.startswith("registry unreachable") or any(
        f"HTTP {code}" in text for code in ("403", "500", "502", "503", "504")
    )


def get_json(http: Http, url: str, hosts: frozenset[str], max_body: int = MAX_BODY) -> Any:
    """GET `url` and parse it. Raises `Removed` for 404/410, `FetchError` for anything else
    (unreachable, non-200, over the cap, not JSON, a deadline, a stopped host). Each request has
    a hard 20 s wall-clock deadline (never past the run's budget); the run's `Guard`, when one is
    set, counts failures per host and stops a host that fails or rate-limits."""
    guard = GUARD.get()
    host = _host_of(url)
    deadline = time.monotonic() + REQUEST_S
    if guard is not None:
        try:
            guard.before(host)
        except Refused as exc:
            raise Stopped(exc) from exc
        deadline = guard.request_deadline()
    limits = READ_LIMITS.set((TIMEOUT_S, max_body + 1))
    stop = DEADLINE.set(deadline)
    try:
        body = fetch_url(http, url, hosts)
    except RateLimited as exc:
        if guard is not None:
            guard.rate_limited(host, exc.retry_after)
        raise
    except Removed:
        if guard is not None:
            guard.ok(host)
        raise
    except FetchError as exc:
        if guard is not None and _counts_as_failure(exc):
            guard.failed(host)
        raise
    finally:
        DEADLINE.reset(stop)
        READ_LIMITS.reset(limits)
    if guard is not None:
        guard.ok(host)
    if len(body) > max_body:
        raise TooLarge(f"registry document over {max_body // (1024 * 1024)} MiB")
    try:
        return loads(body)
    except TooDeep as exc:
        raise FetchError("registry answer is not JSON (nested too deeply)") from exc
    except ValueError as exc:
        raise FetchError("registry answer is not JSON") from exc


def failed(exc: FetchError) -> Facts:
    """The facts of a lookup that did not answer, with why when it was the guard's refusal."""
    kind = getattr(exc, "kind", None)
    if isinstance(exc, TooLarge):
        kind = "too_large"
    text = clean_text(exc)
    if isinstance(exc, RateLimited) and exc.retry_after is not None:
        text += f" (Retry-After {int(exc.retry_after)} s)"
    return Facts(error=text, kind=kind, host=getattr(exc, "host", None))


_RFC3339 = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)")


def parse_ts(text: str) -> datetime | None:
    """An RFC 3339 timestamp with an offset, or None: anything else is unreadable, never a
    guess (criterion 11)."""
    if not _RFC3339.fullmatch(text):
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _extreme(stamps: list[str], pick: Any) -> str | None:
    """The earliest or latest of the stamps that parse; None when none does (an unparseable
    stamp alone is kept so `rules` can say it is unreadable)."""
    parsed = [(t, s) for s in stamps if (t := parse_ts(s)) is not None]
    if parsed:
        return pick(parsed)[1]
    return stamps[0] if stamps else None


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def npm_facts(name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    """One document per package (the full one: the abbreviated install document has no `time`),
    read up to 32 MiB. The answer holds EVERY version of the package (the caller caches them
    all, so one big download serves later runs). A document over the cap falls back to the
    single-version endpoint for `deprecated`, and the cooldown is reported as not checked."""
    url = f"https://registry.npmjs.org/{quote(name, safe='@')}"
    try:
        doc = get_json(http, url, NPM_HOSTS, NPM_MAX_BODY)
        if not isinstance(doc, dict):
            raise FetchError("registry answer is not a package document")
    except Removed:
        return {v: Facts(present=False) for v in versions}
    except TooLarge as exc:
        return {v: _npm_one(name, v, http, str(exc)) for v in versions}
    except FetchError as exc:
        return {v: failed(exc) for v in versions}
    return npm_from_document(doc, versions, every=True)


def _npm_one(name: str, version: str, http: Http, why: str) -> Facts:
    """The version object alone (1.5 to 2.6 KB): `deprecated`, no publish time."""
    url = f"https://registry.npmjs.org/{quote(name, safe='@')}/{quote(version, safe='')}"
    try:
        doc = get_json(http, url, NPM_HOSTS)
        if not isinstance(doc, dict):
            raise FetchError("registry answer is not a version object")
    except Removed:
        return Facts(present=False)
    except FetchError as exc:
        return failed(exc)
    dep = doc.get("deprecated")
    return Facts(
        deprecated=clean_text(dep) if isinstance(dep, str) and dep.strip() else None,
        age_reason=f"cooldown not checked: {why}, so no publish time",
    )


def npm_from_document(doc: dict, versions: list[str], every: bool = False) -> dict[str, Facts]:
    """The facts of each version out of one full package document (all of them with `every`)."""
    time_map = doc.get("time") if isinstance(doc.get("time"), dict) else {}
    objects = doc.get("versions") if isinstance(doc.get("versions"), dict) else {}
    dist_tags = doc.get("dist-tags") if isinstance(doc.get("dist-tags"), dict) else {}
    latest_tag = _str(dist_tags.get("latest"))
    if latest_tag and version_error(latest_tag) is not None:
        latest_tag = None
    released = [
        t for k, t in time_map.items() if k in objects and isinstance(t, str)
    ]  # a release is a version the document lists
    latest = _extreme(released, max)
    wanted = list(objects) if every else versions
    out: dict[str, Facts] = {}
    for v in dict.fromkeys([*versions, *wanted]):
        obj = objects.get(v)
        if not isinstance(obj, dict):
            out[v] = Facts(present=False)
            continue
        dep = obj.get("deprecated")
        out[v] = Facts(
            published=_str(time_map.get(v)),
            deprecated=clean_text(dep) if isinstance(dep, str) and dep.strip() else None,
            latest_release=latest,
            latest_version=latest_tag,
        )
    return out


def pypi_facts(name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    """One request per version: the release document lists the files, their upload times and
    the yank state. The project document (every release) would be a second request per package,
    so `latest_release` stays unset (stale is not evaluated for PyPI, criterion 17)."""
    out: dict[str, Facts] = {}
    for v in versions:
        url = f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(v, safe='')}/json"
        try:
            doc = get_json(http, url, PYPI_HOSTS)
            out[v] = pypi_release(doc)
        except Removed:
            out[v] = Facts(present=False)
        except FetchError as exc:
            out[v] = failed(exc)
    return out


def pypi_release(doc: Any) -> Facts:
    if not isinstance(doc, dict):
        raise FetchError("registry answer is not release metadata")
    urls = [u for u in doc.get("urls") or [] if isinstance(u, dict)]
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    stamps = [s for u in urls if (s := _str(u.get("upload_time_iso_8601")))]
    yanked = info.get("yanked") is True or any(u.get("yanked") is True for u in urls)
    reason = _str(info.get("yanked_reason")) or next(
        (r for u in urls if u.get("yanked") is True and (r := _str(u.get("yanked_reason")))), None
    )
    if not stamps and not urls:
        raise FetchError("PyPI lists no files for this version")
    return Facts(
        published=_extreme(stamps, min),
        yanked=yanked,
        yanked_reason=clean_text(reason) if yanked and reason else None,
    )


def rubygems_facts(name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    """One request per gem for the list of every release (`created_at`); a locked version that
    is not in the list is asked about on its own (`yanked`, HTTP 404): a yanked release is
    not listed."""
    quoted = quote(name, safe="")
    try:
        doc = get_json(http, f"https://rubygems.org/api/v1/versions/{quoted}.json", RUBYGEMS_HOSTS)
        if not isinstance(doc, list):
            raise FetchError("registry answer is not a version list")
    except Removed:
        return {v: Facts(present=False) for v in versions}
    except FetchError as exc:
        return {v: failed(exc) for v in versions}
    rows = [r for r in doc if isinstance(r, dict) and isinstance(r.get("number"), str)]
    stamps: dict[str, list[str]] = {}
    for row in rows:
        if isinstance(row.get("created_at"), str):
            stamps.setdefault(row["number"], []).append(row["created_at"])
    stable_rows = [
        r for r in rows if r.get("prerelease") is False and isinstance(r.get("created_at"), str)
    ]
    latest = _extreme([r["created_at"] for r in stable_rows], max)
    latest_ver: str | None = None
    parsed_stable = [
        (t, r["number"]) for r in stable_rows if (t := parse_ts(r["created_at"])) is not None
    ]
    if parsed_stable:
        cand = max(parsed_stable, key=lambda pair: pair[0])[1]
        if version_error(cand) is None:
            latest_ver = cand
    out: dict[str, Facts] = {}
    for v in versions:
        if v in stamps:
            out[v] = Facts(
                published=_extreme(stamps[v], min),
                yanked=False,
                latest_release=latest,
                latest_version=latest_ver,
            )
        else:
            out[v] = _rubygems_one(quoted, v, latest, latest_ver, http)
    return out


def _rubygems_one(
    quoted: str, version: str, latest: str | None, latest_ver: str | None, http: Http
) -> Facts:
    url = f"https://rubygems.org/api/v2/rubygems/{quoted}/versions/{quote(version, safe='')}.json"
    try:
        doc = get_json(http, url, RUBYGEMS_HOSTS)
        if not isinstance(doc, dict):
            raise FetchError("registry answer is not release metadata")
    except Removed:
        return Facts(present=False)
    except FetchError as exc:
        return failed(exc)
    return Facts(
        published=_str(doc.get("created_at")),
        yanked=doc.get("yanked") is True,
        latest_release=latest,
        latest_version=latest_ver,
    )


def go_facts(name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    """The proxy's `.info` of each version: `Time` is when the version was created. Retraction
    and deprecation live in `go.mod`, a second download that this check does not make."""
    out: dict[str, Facts] = {}
    for v in versions:
        version = v if v.startswith("v") else "v" + v
        path = quote(go_escape(name), safe="/!")
        url = f"https://proxy.golang.org/{path}/@v/{quote(go_escape(version), safe='!')}.info"
        try:
            doc = get_json(http, url, GO_HOSTS)
            if not isinstance(doc, dict):
                raise FetchError("proxy answer is not version info")
            out[v] = Facts(published=_str(doc.get("Time")))
        except Removed:
            out[v] = Facts(present=False)
        except FetchError as exc:
            out[v] = failed(exc)
    return out


def fetch(ecosystem: str, name: str, versions: list[str], http: Http) -> dict[str, Facts]:
    """The facts of each version, one request per package where the registry allows it."""
    bad = name_error(ecosystem, name)
    if bad is not None:
        return {v: Facts(error=bad) for v in versions}
    ok = [v for v in versions if version_error(v) is None]
    out = {v: Facts(error=version_error(v)) for v in versions if v not in ok}
    reader = READERS.get(ecosystem)
    if reader is None:
        return {**out, **{v: Facts(error="no checker for this ecosystem") for v in ok}}
    return {**out, **reader(name, ok, http)}


READERS = {NPM: npm_facts, PYPI: pypi_facts, RUBYGEMS: rubygems_facts, GO: go_facts}
SUPPORTED = frozenset(READERS)
