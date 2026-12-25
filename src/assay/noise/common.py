"""Signals for the other kinds (S2, criteria 17 to 25): path classes, one repeated informational
rule, the same line seen in another commit, a package seen as `sca` and as `image`, a fix that
does not exist, and the secret facts a parser recorded. A path or a url path, a rule id, a count
or a closed fact: never free text, never the value of a secret."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from assay.noise.facts import LOW_ENTROPY
from assay.noise.signals import Signal, real, strong, weak

TOOLING_COPIES = ("/.claude/worktrees/", "/.git/worktrees/")
REPEAT_MIN_URLS = 10
TEST_DIRS = frozenset(
    {
        "tests",
        "test",
        "Tests",
        "__tests__",
        "spec",
        "specs",
        "testing",
        "fixtures",
        "testdata",
        "e2e",
    }
)
DOC_DIRS = frozenset({"docs", "doc", "docs_src", "examples", "example"})
TEST_NAMES = frozenset({".test_durations", "conftest.py"})
LOG_DIRS = frozenset({"log", "logs"})


def _loc(finding: Mapping[str, Any]) -> Mapping[str, Any]:
    loc = finding.get("location")
    return loc if isinstance(loc, Mapping) else {}


def path_of(finding: Mapping[str, Any]) -> str | None:
    """The path of a finding, or the path part of its url (never the query)."""
    loc = _loc(finding)
    for key in ("path", "file"):
        value = loc.get(key)
        if isinstance(value, str) and value:
            return value
    url = loc.get("url")
    if isinstance(url, str) and url:
        rest = url.split("://", 1)[-1]
        for sep in ("?", "#"):
            rest = rest.split(sep, 1)[0]
        _, slash, path = rest.partition("/")
        return "/" + path if slash else None
    return None


def is_tooling_copy(path: str) -> bool:
    wrapped = "/" + path.replace("\\", "/").strip("/") + "/"
    return any(marker in wrapped for marker in TOOLING_COPIES)


def is_test_location(path: str, docs: bool = False) -> bool:
    p = PurePosixPath(path)
    name = p.name
    dirs = set(p.parts[:-1])
    if dirs & TEST_DIRS or (docs and dirs & DOC_DIRS):
        return True
    return (
        name in TEST_NAMES
        or name.startswith("test_")
        or ".test." in name
        or ".spec." in name
        or "_test." in name
    )


def is_real_key(facts: Mapping[str, Any], path: str) -> bool:
    """A secret whose value has a real provider format, outside the test locations: fixtures hold
    made-up keys of a real shape, so there it stays a finding to review."""
    return facts.get("real_format") is True and not is_test_location(path)


def log_location(path: str) -> str | None:
    """`folder` for a file under a top-level `log/` or `logs/` of the repository, `file` for a
    `*.log` file, else None. A source folder that happens to be called `log` deeper in the tree
    (`internal/log/`, `app/logs/`) is not one (AD-133)."""
    p = PurePosixPath(path.replace("\\", "/").lstrip("/"))
    if len(p.parts) > 1 and p.parts[0] in LOG_DIRS:
        return "folder"
    return "file" if p.name.endswith(".log") else None


def is_log_location(path: str) -> bool:
    return log_location(path) is not None


def _ref(finding: Mapping[str, Any], key: str) -> str | None:
    refs = finding.get("references")
    value = refs.get(key) if isinstance(refs, Mapping) else None
    return value if isinstance(value, str) and value else None


def signals(
    finding: Mapping[str, Any], facts: Mapping[str, Any] | None, floor: bool
) -> list[Signal]:
    """The own signals of a finding that is not a supply-chain one. A floor finding gets no
    `tooling_copy` (criterion 17)."""
    out: list[Signal] = []
    kind = finding.get("kind")
    path = path_of(finding)
    if path is not None and not floor and is_tooling_copy(path):
        out.append(strong("tooling_copy", "in a coding agent's worktree, a copy of the repository"))
    if kind == "secret":
        out.extend(_secret_signals(path, facts))
    elif (
        kind in ("sast", "iac", "agent-config")
        and path is not None
        and is_test_location(path, docs=True)
    ):
        out.append(weak("test_file", "in a test or docs path"))
    if kind in ("sca", "image"):
        loc = _loc(finding)
        if "fixed_version" in loc and not loc["fixed_version"]:
            out.append(weak("no_fix_available", "no fixed version is known"))
    return out


def _secret_signals(path: str | None, facts: Mapping[str, Any] | None) -> list[Signal]:
    out: list[Signal] = []
    f = facts or {}
    if path is not None and is_test_location(path):
        out.append(weak("test_file", "in a test path"))
    where = log_location(path) if path is not None else None
    if where is not None:
        reason = "in the top-level log folder" if where == "folder" else "in a .log file"
        out.append(strong("bundled_file", reason))
    entropy = f.get("entropy")
    if isinstance(entropy, int | float) and entropy < LOW_ENTROPY:
        out.append(strong("low_entropy", f"entropy {entropy:g} is below {LOW_ENTROPY:g}"))
    if f.get("placeholder") is True:
        out.append(strong("placeholder_value", "a placeholder, an example or a known test value"))
    if f.get("real_format") is True and f.get("placeholder") is not True:
        out.append(real("real_format", "the value has the format of a real provider credential"))
    return out


@dataclass
class Cross:
    """Signals that need the other findings of the document, by index, and the `duplicate_of`."""

    signals: dict[int, list[Signal]] = field(default_factory=lambda: defaultdict(list))
    duplicate_of: dict[int, str] = field(default_factory=dict)


def cross(
    findings: Sequence[Mapping[str, Any]],
    floors: Sequence[str | None],
    facts: Mapping[str, Mapping[str, Any]] | None = None,
) -> Cross:
    out = Cross()
    _history_repeat(findings, floors, facts or {}, out)
    _repeat_info_rule(findings, out)
    _twins(findings, out)
    return out


def _history_repeat(
    findings: Sequence[Mapping[str, Any]],
    floors: Sequence[str | None],
    facts: Mapping[str, Mapping[str, Any]],
    out: Cross,
) -> None:
    """Criterion 18 (AD-133): the same rule, path and line in older commits. The finding of the
    NEWEST commit (or of the working tree, which has no commit) is never marked, only strictly
    older ones are. The order comes from the commit time a parser recorded as a fact; when any
    member of a group has none, or one of them is a floor, nothing in that group is marked. The
    value of the secret is never part of the key, so a rotated key on the same line leaves the
    current value shown."""
    groups: dict[tuple[Any, Any, Any], list[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        loc = _loc(f)
        if f.get("kind") == "secret" and loc.get("path") and loc.get("line") is not None:
            groups[(f.get("rule_id"), loc["path"], loc["line"])].append(i)
    for members in groups.values():
        if len(members) < 2 or any(floors[i] is not None for i in members):
            continue
        times = [_commit_time(findings[i], facts) for i in members]
        known = [t for t in times if t is not None]
        if len(known) != len(times):
            continue  # the order is not known: collapse nothing
        newest = max(known)
        for i, t in zip(members, known, strict=True):
            if t < newest:
                out.signals[i].append(
                    strong("history_repeat", "the same line is also in a newer commit")
                )


def _commit_time(
    finding: Mapping[str, Any], facts: Mapping[str, Mapping[str, Any]]
) -> float | None:
    """When the finding's commit was made (a fact of the scan), infinity for the working tree (no
    commit), None when it is not known."""
    if not _loc(finding).get("commit"):
        return float("inf")
    value = (facts.get(finding.get("id")) or {}).get("commit_time")
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _repeat_info_rule(findings: Sequence[Mapping[str, Any]], out: Cross) -> None:
    """Criterion 19: one informational DAST rule on at least 10 distinct URLs."""
    groups: dict[Any, list[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        if f.get("kind") == "dast" and f.get("severity") == "info" and f.get("rule_id"):
            groups[f["rule_id"]].append(i)
    for members in groups.values():
        urls = {_loc(findings[i]).get("url") for i in members}
        if len(urls) >= REPEAT_MIN_URLS:
            for i in members:
                out.signals[i].append(
                    strong("repeat_info_rule", f"an informational rule on {len(urls)} URLs")
                )


def _twins(findings: Sequence[Mapping[str, Any]], out: Cross) -> None:
    """Criterion 20: an `sca` and an `image` finding for the same package and advisory. Both stay;
    the image one points at the first `sca` one."""
    first_sca: dict[tuple[str, str], int] = {}
    for i, f in enumerate(findings):
        key = _twin_key(f)
        if key is not None and f["kind"] == "sca":
            first_sca.setdefault(key, i)
    paired: set[int] = set()
    for i, f in enumerate(findings):
        key = _twin_key(f)
        if key is not None and f["kind"] == "image" and key in first_sca:
            out.duplicate_of[i] = findings[first_sca[key]]["id"]
            paired.update((i, first_sca[key]))
    for i in sorted(paired):
        other = "image" if findings[i]["kind"] == "sca" else "sca"
        out.signals[i].append(
            real(
                "corroborated", f"the same package and advisory is also reported as {other} finding"
            )
        )


def _twin_key(f: Mapping[str, Any]) -> tuple[str, str] | None:
    if f.get("kind") not in ("sca", "image"):
        return None
    package = _loc(f).get("package")
    advisory = _ref(f, "cve") or _ref(f, "advisory") or f.get("rule_id")
    if isinstance(package, str) and package and isinstance(advisory, str) and advisory:
        return package, advisory
    return None
