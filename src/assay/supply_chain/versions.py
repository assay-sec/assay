"""Version comparison and the exact-version range check (criterion 5). Pure functions.

One tolerant comparator serves every ecosystem: numeric release parts compare as integers, a
pre-release word (alpha, beta, rc, dev...) sorts before the release, a post word after it."""

from __future__ import annotations

import re
from typing import Any

_DEV = {"dev"}
_PRE = {
    "a",
    "alpha",
    "b",
    "beta",
    "c",
    "cr",
    "rc",
    "pre",
    "preview",
    "snapshot",
    "m",
    "milestone",
}
_POST = {"post", "rev", "r"}
_EVENT_ORDER = {"fixed": -1, "limit": -1, "introduced": 0, "last_affected": 1}


def _parts(text: str) -> tuple[Any, ...]:
    return tuple((0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|[a-z]+", text))


def _key(version: str) -> tuple[int, tuple[int, ...], int, tuple[Any, ...]]:
    v = version.strip().lower().removeprefix("v")
    v = v.split("+", 1)[0]
    epoch = 0
    if "!" in v:
        head, tail = v.split("!", 1)
        if head.isdigit():
            epoch = int(head)
            v = tail
    if "-" in v:
        base, pre_str = v.split("-", 1)
    else:
        base, pre_str = v, ""
    tokens = re.findall(r"\d+|[a-z]+", base)
    release: list[int] = []
    i = 0
    while i < len(tokens) and tokens[i].isdigit():
        release.append(int(tokens[i]))
        i += 1
    while release and release[-1] == 0:
        release.pop()
    rest = tokens[i:]
    if pre_str:
        pre_tokens = re.findall(r"\d+|[a-z]+", pre_str)
        combined = [*rest, *pre_tokens]
        first = combined[0] if combined else ""
        if first in _DEV:
            rank = -2
        elif first in _POST:
            rank = 1
        else:
            rank = -1  # SemVer / Go pseudo-version hyphenated prerelease always sorts < release
        return (epoch, tuple(release), rank, _parts(".".join(combined)))
    if not rest:
        return (epoch, tuple(release), 0, ())
    first = rest[0]
    if first in _DEV:
        rank = -2
    elif first in _PRE:
        rank = -1
    elif first in _POST:
        rank = 1
    else:
        rank = 1
    return (
        epoch,
        tuple(release),
        rank,
        tuple((0, int(t)) if t.isdigit() else (1, t) for t in rest),
    )


def compare(a: str, b: str) -> int:
    ka, kb = _key(a), _key(b)
    return (ka > kb) - (ka < kb)


def in_range(version: str, events: list[dict[str, str]]) -> bool:
    """OSV range events (`introduced`, `fixed`, `last_affected`, `limit`): is `version` affected?"""

    def event_key(e: dict[str, str]) -> tuple[Any, int]:
        kind, bound = next(iter(e.items()))
        ver_key = (-1, (), -3, ()) if bound == "0" else _key(bound)
        return (ver_key, _EVENT_ORDER.get(kind, 2))

    ordered = sorted(events, key=event_key)
    affected = False
    for event in ordered:
        if "introduced" in event:
            if event["introduced"] == "0" or compare(version, event["introduced"]) >= 0:
                affected = True
        elif "fixed" in event:
            if compare(version, event["fixed"]) >= 0:
                affected = False
        elif "limit" in event:
            if compare(version, event["limit"]) >= 0:
                affected = False
        elif "last_affected" in event and compare(version, event["last_affected"]) > 0:
            affected = False
    return affected


def in_github_range(version: str, expression: str) -> bool:
    """GitHub's `vulnerable_version_range`: comma-joined comparators such as `>= 1.0, < 2.0`."""
    expr = expression.strip()
    if not expr:
        return False
    for part in expr.split(","):
        m = re.match(r"^\s*(<=|>=|<|>|=)?\s*(\S+)\s*$", part)
        if not m:
            return False
        op, bound = m.group(1) or "=", m.group(2)
        c = compare(version, bound)
        ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[op]
        if not ok:
            return False
    return True
