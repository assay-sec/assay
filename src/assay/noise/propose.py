"""`assay fp propose` (S4, criterion 41): which repeated noise could become a suppression. Pure:
it reads a findings document and the user's labels and RETURNS proposals. It never writes a
suppression, a label or a config, and never runs a command; the user runs the printed
`assay suppress add` (AD-108, AD-128)."""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from assay.noise import common
from assay.noise_labels import effective, rule_of
from assay.scope import GlobError, check_glob, glob_regex

MIN_FINDINGS = 5
MIN_LABELS = 5
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def path_class(finding: Mapping[str, Any]) -> str:
    path = common.path_of(finding)
    if path is None:
        return "no path"
    if common.is_tooling_copy("/" + path.lstrip("/")):
        return "tooling copy"
    if common.is_log_location(path):
        return "logs"
    if common.is_test_location(path, docs=True):
        return "tests"
    return "other"


def scoped_glob(members: Sequence[Mapping[str, Any]]) -> str | None:
    """The narrowest `--path` glob that covers every member: the directory they all share, then
    `/**` (AD-133). None when they share no directory or the glob would be too broad to be
    accepted, and the proposal falls back to the rule with a warning."""
    paths = [common.path_of(f) for f in members]
    if not all(isinstance(p, str) and p and "\x00" not in p for p in paths):
        return None
    dirs = [posixpath.dirname(p.replace("\\", "/").lstrip("/")) for p in paths if p]
    base = posixpath.commonpath(dirs) if all(dirs) else ""
    glob = f"{base}/**" if base else None
    if glob is None or any(c in base for c in "*?[]!\\") or _CONTROL.search(base):
        return None
    try:
        check_glob(glob)
    except GlobError:
        return None
    from assay.suppress import too_broad  # late: a reader of the rule, never a writer

    return None if too_broad(glob) else glob


def proposals(
    document: Mapping[str, Any],
    labels: Mapping[str, Mapping[str, Any]],
    repo: Path,
) -> list[dict[str, Any]]:
    """One proposal per (tool, rule_id, path class) with at least 5 live findings, every one with
    a noise hint (recorded, or moved there by the user's `noise` label) and a `noise` label on at
    least 5 of them. A finding with a floor never counts, so the group holds none."""
    live = [
        f
        for f in document.get("findings") or []
        if f.get("state") != "rejected" and not f.get("suppression")
    ]
    per_rule: dict[tuple[str, str], int] = {}
    groups: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
    for f in live:
        pair = rule_of(f)
        if pair is None or _CONTROL.search(pair[1]) or _CONTROL.search(pair[0]):
            continue
        per_rule[pair] = per_rule.get(pair, 0) + 1
        groups.setdefault((*pair, path_class(f)), []).append(f)
    out = []
    for (tool, rule, klass), members in sorted(groups.items()):
        if len(members) < MIN_FINDINGS:
            continue
        shown = [
            effective(f["noise"], labels.get(f.get("id")))
            if isinstance(f.get("noise"), dict)
            else None
            for f in members
        ]
        if any(b is None or b.get("hint") != "likely_noise" or b.get("floor") for b in shown):
            continue
        marked = sum(1 for f in members if labels.get(f.get("id"), {}).get("label") == "noise")
        if marked < MIN_LABELS:
            continue
        reason = (
            f"{len(members)} findings of {tool} rule {rule} in {klass} paths are noise; "
            f"I marked {marked} of them as noise"
        )
        glob = scoped_glob(members)
        also_paths = 0
        if glob is not None:  # every other live finding the glob would silence, of any rule
            regex = re.compile(glob_regex(glob))
            ids = {id(f) for f in members}
            also_paths = sum(
                1
                for f in live
                if id(f) not in ids
                and isinstance(common.path_of(f), str)
                and regex.match(str(common.path_of(f)))
            )
        flag = f"--path {shlex.quote(glob)}" if glob else f"--rule {shlex.quote(rule)}"
        out.append(
            {
                "tool": tool,
                "rule_id": rule,
                "path_class": klass,
                "findings": len(members),
                "labelled_noise": marked,
                "also_covers": per_rule[(tool, rule)] - len(members),
                "scope": "path" if glob else "rule",
                "path": glob,
                "also_covers_paths": also_paths,
                "reason": reason,
                "command": (
                    f"assay suppress add {flag} --status false_positive "
                    f"--reason {shlex.quote(reason)} --repo {shlex.quote(str(repo))}"
                ),
            }
        )
    return out


def render(items: Sequence[Mapping[str, Any]]) -> str:
    if not items:
        return "no proposals: nothing repeats enough yet (it needs 5 noise findings and 5 labels)"
    lines = ["proposals (nothing was written; run a command yourself to apply it):"]
    for p in items:
        lines.append(
            f"# {p['tool']} {p['rule_id']} in {p['path_class']} paths: {p['findings']} findings, "
            f"{p['labelled_noise']} labelled noise"
        )
        if p["scope"] == "path":
            lines.append(
                f"# scoped to {p['path']}: it silences every rule there, "
                f"{p['also_covers_paths']} other live finding(s) of this path would be covered"
            )
        else:
            lines.append(
                "# WARNING: no narrower path was found, so this silences the rule everywhere: "
                f"{p['also_covers']} other live finding(s) of this rule would be covered too"
            )
        lines.append(p["command"])
    return "\n".join(lines)
