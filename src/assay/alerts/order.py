"""A strict, per-ecosystem version order for the alert matcher. Pure functions.

`supply_chain.versions.compare` is one tolerant comparator for every ecosystem and the scan relies
on it, so it stays as it is. The alert matcher asks this module as a second opinion on every
record the scan comparator rejects: `affects` answers True (affected), False (not affected) or
None (this ecosystem's order cannot decide it, which the update counts as an unmatched range, never
as "not affected"). Orders implemented: semver section 11 (npm, crates.io, Go, GitHub Actions,
Hex, Pub, SwiftURL, NuGet), PEP 440 with epoch, pre, post and dev (PyPI). Every other ecosystem
(Maven, RubyGems, Packagist, Debian, ...) is decided only by its numeric release part, and only
when no qualifier can change the answer: a qualifier on either side with one release part a prefix
of the other (`1.0.0-1` against `1.0.0.1`) is undecided, not False. NuGet compares prerelease
labels case-insensitively (learn.microsoft.com/nuget/concepts/package-versioning, "Where
NuGetVersion diverges"). Known limit: the PEP 440 local part (`+local`) is ignored, which can only
over-alert. A malformed range event (two keys, an unknown key, a non-string bound) makes the
record undecided."""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import cmp_to_key
from typing import Any

from assay.supply_chain.model import GH_ACTIONS, PYPI

SEMVER_ECOSYSTEMS = frozenset(
    {"npm", "crates.io", "Go", GH_ACTIONS, "Hex", "Pub", "SwiftURL", "NuGet"}
)
_SEMVER = re.compile(r"v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", re.IGNORECASE)
_PEP440 = re.compile(
    r"""v?(?:(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?)
    (?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?""",
    re.IGNORECASE | re.VERBOSE,
)
_GENERIC = re.compile(r"v?(\d+(?:\.\d+)*)([.\-_+~A-Za-z].*)?")
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


class Undecided(Exception):
    """This ecosystem's order cannot say how two versions relate."""


def _release(text: str) -> tuple[int, ...]:
    parts = [int(p) for p in text.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _cmp(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


def _semver_key(version: str, fold: bool = False) -> tuple[Any, ...]:
    m = _SEMVER.fullmatch(version.strip())
    if m is None:
        raise Undecided(version)
    pre = m.group(2)
    if pre is None:
        return (_release(m.group(1)), 1, ())
    if fold:
        pre = pre.lower()
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split("."))
    return (_release(m.group(1)), 0, ids)


def _pep440_key(version: str) -> tuple[Any, ...]:
    m = _PEP440.fullmatch(version.strip())
    if m is None:
        raise Undecided(version)
    pre = (_PRE_RANK[m["pre_l"].lower()], int(m["pre_n"] or 0)) if m["pre"] else None
    post = None
    if m["post"]:
        post = int(m["post_n1"] or m["post_n2"] or 0)
    dev = int(m["dev_n"] or 0) if m["dev"] else None
    pre_key: tuple[Any, ...]
    if pre is None and post is None and dev is not None:
        pre_key = (-1, 0, 0)  # 1.0.dev1 sorts before 1.0a1
    elif pre is None:
        pre_key = (1, 0, 0)
    else:
        pre_key = (0, *pre)
    return (
        int(m["epoch"] or 0),
        _release(m["release"]),
        pre_key,
        (-1,) if post is None else (0, post),
        (1,) if dev is None else (0, dev),
    )


def _generic(version: str) -> tuple[tuple[int, ...], str]:
    text = version.strip()
    m = _GENERIC.fullmatch(text)
    if m is None or ":" in text or "!" in text:
        raise Undecided(version)
    return _release(m.group(1)), m.group(2) or ""


def compare(ecosystem: str, a: str, b: str) -> int:
    """-1, 0 or 1; raises `Undecided` when this ecosystem's order cannot place them."""
    if ecosystem in SEMVER_ECOSYSTEMS:
        fold = ecosystem == "NuGet"
        return _cmp(_semver_key(a, fold), _semver_key(b, fold))
    if ecosystem == PYPI:
        return _cmp(_pep440_key(a), _pep440_key(b))
    (ra, qa), (rb, qb) = _generic(a), _generic(b)
    if qa == qb and ra == rb:
        return 0
    short = min(len(ra), len(rb))
    if ra[:short] != rb[:short] or (not qa and not qb):
        return _cmp(ra, rb)  # decided at a numeric part, or no qualifier to misplace
    raise Undecided(f"{a} / {b}")  # `1.0.0-1` against `1.0.0.1`: a qualifier may rank either way


def _events_affect(eco: str, version: str, events: list[Any]) -> bool:
    pairs = []
    for event in events:
        if not isinstance(event, Mapping) or len(event) != 1:
            raise Undecided("malformed range event")
        kind, bound = next(iter(event.items()))
        if kind not in ("introduced", "fixed", "last_affected", "limit") or not isinstance(
            bound, str
        ):
            raise Undecided("malformed range event")
        pairs.append((kind, bound))

    event_rank = {"fixed": -1, "limit": -1, "introduced": 0, "last_affected": 1}

    def order(x: tuple[str, str], y: tuple[str, str]) -> int:
        if x[1] == "0" or y[1] == "0":
            return _cmp(y[1] == "0", x[1] == "0")
        c = compare(eco, x[1], y[1])
        return c if c != 0 else _cmp(event_rank.get(x[0], 2), event_rank.get(y[0], 2))

    affected = False
    for kind, bound in sorted(pairs, key=cmp_to_key(order)):
        if kind == "introduced":
            if bound == "0" or compare(eco, version, bound) >= 0:
                affected = True
        elif kind in ("fixed", "limit"):
            if compare(eco, version, bound) >= 0:
                affected = False
        elif compare(eco, version, bound) > 0:
            affected = False
    return affected


def _known_range(eco: str, version: str, expression: str) -> bool:
    for part in expression.split(","):
        m = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*(\S+)\s*", part)
        if m is None:
            return False
        c = compare(eco, version, m.group(2))
        ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[m.group(1) or "="]
        if not ok:
            return False
    return True


def _range_affects(
    eco: str, version: str, entry: Mapping[str, Any], rng: Mapping[str, Any]
) -> bool:
    events = rng.get("events") or []
    if not _events_affect(eco, version, events):
        return False
    if any("fixed" in e or "last_affected" in e for e in events if isinstance(e, Mapping)):
        return True
    for holder in (rng, entry):
        known = (holder.get("database_specific") or {}).get("last_known_affected_version_range")
        if isinstance(known, str) and known.strip():
            return _known_range(eco, version, known)
    return True


_CASE_FOLD = frozenset({"NuGet", GH_ACTIONS})


def _same_listed(eco: str, version: str, item: str) -> bool:
    if version == item:
        return True
    if eco in _CASE_FOLD:
        return version.casefold() == item.casefold()
    if eco == PYPI:
        try:
            return _pep440_key(version) == _pep440_key(item)
        except Undecided:
            return False
    return False


def listed(record: Mapping[str, Any], ecosystem: str, name: str, version: str, norm: Any) -> bool:
    """Does the record's own `versions` list name this version (exact string, case-folded for
    NuGet and GitHub Actions refs, PEP 440 normalised for PyPI)? An explicit statement of the
    advisory: no range comparator overrides it."""
    wanted = norm(ecosystem, name)
    for entry in record.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or norm(ecosystem, pkg.get("name", "")) != wanted:
            continue
        for item in entry.get("versions") or []:
            if isinstance(item, str) and _same_listed(ecosystem, version, item):
                return True
    return False


def entry_affects(eco: str, version: str, entry: Mapping[str, Any]) -> bool | None:
    """One `affected` entry: True, False, or None when it cannot be decided (no ranges and no
    versions, only commit ranges, or a bound this ecosystem's order cannot place)."""
    listed = [v for v in entry.get("versions") or [] if isinstance(v, str)]
    ranges = [
        r
        for r in entry.get("ranges") or []
        if isinstance(r, Mapping) and r.get("type") in ("SEMVER", "ECOSYSTEM")
    ]
    if not listed and not ranges:
        return None
    undecided = False
    if version in listed:
        return True
    for item in listed:
        try:
            if compare(eco, version, item) == 0:
                return True
        except Undecided:
            undecided = True
    for rng in ranges:
        try:
            if _range_affects(eco, version, entry, rng):
                return True
        except Undecided:
            undecided = True
    return None if undecided else False


def affects(
    record: Mapping[str, Any], ecosystem: str, name: str, version: str, norm: Any
) -> bool | None:
    """True when some entry of `record` for this package affects `version`; None when none does
    and some entry could not be decided; else False. `norm(ecosystem, name)` is the name
    normaliser."""
    wanted = norm(ecosystem, name)
    verdict: bool | None = False
    for entry in record.get("affected") or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or norm(ecosystem, pkg.get("name", "")) != wanted:
            continue
        result = entry_affects(ecosystem, version, entry)
        if result is True:
            return True
        if result is None:
            verdict = None
    return verdict
