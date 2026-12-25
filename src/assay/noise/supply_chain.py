"""Supply-chain signals (S1, criteria 4 to 11). Each reads one finding (and, for
`corroborated`, its siblings in the same document): a path, a lockfile flag, a rule id or a
version. No file is read, nothing is fetched, and no text of the target reaches a reason except
a version string that passes `_version_ok`."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from assay.noise.signals import Signal, real, strong, weak

MALICIOUS_VERSION_EXISTS = "malicious-version-exists"
UNPINNED_ACTION = "unpinned-action"
UNPINNED_IMAGE = "unpinned-image"
PROCESS_RULES = frozenset({UNPINNED_ACTION, UNPINNED_IMAGE})
FIRST_PARTY_OWNERS = frozenset({"actions", "github"})

# directories of a dependency's own tests, stubs, docs, examples or Rust crates (criterion 4)
TEST_DIRS = frozenset(
    {"tests", "Tests", "testing", "typeshed", "docs", "docs_src", "examples", "crates"}
)
BUNDLE_DIRS = frozenset({"dist", "assets"})
INSTALL_NAMES = frozenset({"setup.py", "install.js"})
INSTALL_PREFIXES = ("postinstall", "preinstall")
_VERSION_OK = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_~-]{0,39}")
MAX_VERSIONS = 5


def is_exact_match(finding: Mapping[str, Any]) -> bool:
    """A supply-chain finding for an advisory that names the locked version: `confirmed`, and the
    rule id is the advisory id (`MAL-...`, `GHSA-...`)."""
    refs = finding.get("references")
    advisory = refs.get("advisory") if isinstance(refs, Mapping) else None
    rule = finding.get("rule_id")
    return (
        finding.get("kind") == "supply-chain"
        and finding.get("state") == "confirmed"
        and isinstance(advisory, str)
        and bool(advisory)
        and rule == advisory
    )


def _location(finding: Mapping[str, Any]) -> Mapping[str, Any]:
    loc = finding.get("location")
    return loc if isinstance(loc, Mapping) else {}


def _file(finding: Mapping[str, Any]) -> str | None:
    value = _location(finding).get("file")
    return value if isinstance(value, str) and value else None


def _file_line(finding: Mapping[str, Any]) -> Any:
    """The line inside the package file; `line` is the manifest line (older documents: this one)."""
    loc = _location(finding)
    return loc["file_line"] if "file_line" in loc else loc.get("line")


def is_install_time(file: str, rule_id: str | None) -> bool:
    name = PurePosixPath(file).name
    if name in INSTALL_NAMES or name.endswith(".pth") or name.startswith(INSTALL_PREFIXES):
        return True
    return name == "package.json" and "install" in (rule_id or "")


def is_test_path(file: str) -> bool:
    path = PurePosixPath(file)
    name = path.name
    if any(part in TEST_DIRS for part in path.parts[:-1]):
        return True
    return (
        name.startswith("test_")
        or name.endswith(".pyi")
        or re.fullmatch(r".+_test\..+", name) is not None
    )


def is_bundled_path(file: str) -> bool:
    path = PurePosixPath(file)
    name = path.name
    if any(part in BUNDLE_DIRS for part in path.parts[:-1]):
        return True
    return ".min." in name or name.endswith("Bundle.js") or name == "vendor.js"


def _versions_text(versions: Any) -> str:
    if not isinstance(versions, list):
        return "other versions"
    shown = [v for v in versions if isinstance(v, str) and _VERSION_OK.fullmatch(v)]
    text = ", ".join(shown[:MAX_VERSIONS])
    return text + (" ..." if len(shown) > MAX_VERSIONS else "") if text else "other versions"


def sibling_signals(findings: Sequence[Mapping[str, Any]]) -> set[int]:
    """Indexes of the supply-chain findings whose `file` and `line` are also reported by a finding
    of another source tool (`guarddog` and `supply-chain`), criterion 9. Several rules of one
    tool on one line are one source, and one rule on one location is not corroborated."""
    groups: dict[tuple[str, Any], list[int]] = {}
    for index, f in enumerate(findings):
        file = _file(f) if f.get("kind") == "supply-chain" else None
        if file is not None:
            groups.setdefault((file, _file_line(f)), []).append(index)
    out: set[int] = set()
    for members in groups.values():
        tools = {
            s.get("tool")
            for i in members
            for s in findings[i].get("sources") or []
            if isinstance(s, Mapping)
        }
        if len(members) >= 2 and len(tools) >= 2:
            out.update(members)
    return out


def signals(finding: Mapping[str, Any], corroborated: bool) -> tuple[list[Signal], bool]:
    """The signals of one supply-chain finding and whether `likely_noise` is blocked for it
    (criterion 11: a `recent` advisory, or an advisory that lists the locked version)."""
    out: list[Signal] = []
    loc = _location(finding)
    rule = finding.get("rule_id")
    refs = finding.get("references")
    advisory = refs.get("advisory") if isinstance(refs, Mapping) else None
    version = loc.get("version")
    affected = loc.get("affected_versions")
    blocked = finding.get("recent") is True or (
        isinstance(advisory, str)
        and advisory.startswith("MAL-")
        and isinstance(affected, list)
        and version in affected
    )
    if isinstance(rule, str) and rule.startswith("dependency-"):
        blocked = True  # dependency-policy (AD-225): a cooldown warning is never collapsed
    file = _file(finding)
    if file is not None:
        if is_install_time(file, rule if isinstance(rule, str) else None):
            out.append(
                real("install_time_file", "runs at install time (setup, .pth or install hook)")
            )
        else:
            # the dependency's author chooses these folders (AD-133): at high or critical they are
            # a hint only and never enough alone for `likely_noise`
            high = finding.get("severity") in ("high", "critical")
            make = weak if high else strong
            if is_test_path(file):
                out.append(make("test_file", "in the dependency's own tests, stubs or docs"))
            if is_bundled_path(file):
                out.append(make("bundled_file", "in a bundled, minified or generated file"))
    if (
        rule == MALICIOUS_VERSION_EXISTS
        and loc.get("scope") == "development"
        and loc.get("direct") is False
        and loc.get("hash_locked") is True
    ):
        out.append(
            strong(
                "other_version_only",
                f"the locked version is not in the malware record (it lists "
                f"{_versions_text(affected)}); development-only, transitive, pinned by hash",
            )
        )
    if loc.get("scope") == "development":
        out.append(weak("dev_only", "development dependency"))
    if loc.get("direct") is False:
        out.append(weak("transitive_only", "transitive dependency"))
    if rule in PROCESS_RULES and _first_party(rule, loc.get("package")):
        out.append(weak("first_party_mutable_ref", "a mutable reference to a first-party source"))
    if corroborated:
        out.append(real("corroborated", "another source reports the same file and line"))
    return out, blocked


def _first_party(rule: str, package: Any) -> bool:
    if not isinstance(package, str) or not package:
        return False
    if rule == UNPINNED_ACTION:
        return package.split("/", 1)[0] in FIRST_PARTY_OWNERS
    return "/" not in package  # an official library image has no owner part
