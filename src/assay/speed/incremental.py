"""`--incremental` (scan-speed S4, criteria 26-28): Semgrep and Opengrep read only the files that
changed since the `--baseline` run's commit. Opt-in, never the default.

What it can miss, said once and printed with every incremental run: a cross-file finding whose
source or sink lies in an unchanged file is not re-checked, and a file that changed back is not
re-read against rules that changed. Everything unsafe falls back to a full scan with a reason,
so a wrong answer is never silent:

- the baseline has no commit, or the commit is not an ancestor of HEAD (history rewrite, other
  branch, unreadable);
- Assay, Semgrep or Opengrep changed version since the baseline, or the selected tools, rulesets
  or history options differ (a different rule set would make "unchanged" files stale);
- a scan config or ignore file changed (`assay.yaml`, `.semgrepignore`, `.gitignore`, ...);
- nothing changed, a changed path has glob characters, or more than `MAX_FILES` changed.

`decide` is pure; `changed_files` is the one function that talks to git, through `GIT`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from assay.git_safety import GIT
from assay.runner import Runner

MAX_FILES = 200  # more than this and a full scan is as cheap as a long argv
ENGINES = ("semgrep", "opengrep")
WARNING = (
    "incremental: Semgrep and Opengrep read only the files changed since the baseline; "
    "cross-file findings outside those files were not re-checked"
)
CONFIG_FILES = frozenset(
    {
        "assay.yaml",
        ".assay.yaml",
        ".assay.yml",
        "assay.yml",
        ".semgrepignore",
        ".semgrep.yml",
        ".semgrep.yaml",
        ".gitignore",
        ".gitattributes",
    }
)
_GLOB_CHARS = frozenset("*?[]{}!\\")
# options that change which rules or files the engines read: equal to the baseline's or no go
_OPTION_KEYS = ("tools", "only", "history", "history_refs", "semgrep_rulesets", "codeql_suite")


@dataclass(frozen=True)
class Decision:
    active: bool
    reason: str  # why it fell back to a full scan; "" when active
    base: str = ""
    files: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"active": self.active}
        if self.reason:
            out["reason"] = self.reason
        if self.base:
            out["base"] = self.base
        if self.active:
            out["files"] = len(self.files)
            out["paths"] = list(self.files)
        return out


def _full(reason: str, base: str = "") -> Decision:
    return Decision(False, reason, base)


def rules_drift(
    base_doc: Mapping[str, Any],
    current_options: Mapping[str, Any],
    assay_version: str,
    engine_versions: Mapping[str, str],
) -> str | None:
    """Why an unchanged file may give another result than in the baseline run: Assay, an engine or
    an option that picks the rules differs. None when nothing does."""
    run = base_doc.get("run") or {}
    if run.get("assay_version") != assay_version:
        return "Assay changed version since the baseline run"
    base_tools = {
        t.get("name"): t.get("version") for t in base_doc.get("tools") or [] if isinstance(t, dict)
    }
    for engine in ENGINES:
        if base_tools.get(engine) != engine_versions.get(engine):
            return f"{engine} changed version since the baseline run"
    base_options = run.get("options") or {}
    for key in _OPTION_KEYS:
        if base_options.get(key) != current_options.get(key):
            return f"option `{key}` differs from the baseline run"
    return None


def decide(
    base_doc: Mapping[str, Any],
    head: str | None,
    ancestor: bool | None,
    changed: Sequence[str] | None,
    current_options: Mapping[str, Any],
    assay_version: str,
    engine_versions: Mapping[str, str],
) -> Decision:
    """Incremental or full, and why (pure). `ancestor` is None when git could not tell;
    `changed` is None when the changed files could not be listed."""
    base = str((base_doc.get("target") or {}).get("commit") or "")
    if not base:
        return _full("the baseline run has no commit")
    if not head:
        return _full("the target has no commit to compare with", base)
    if ancestor is not True:
        return _full(
            "the baseline commit is not an ancestor of HEAD or cannot be read "
            "(history rewrite, another branch or a shallow clone)",
            base,
        )
    drift = rules_drift(base_doc, current_options, assay_version, engine_versions)
    if drift is not None:
        return _full(drift, base)
    if changed is None:
        return _full("the changed files could not be listed", base)
    for path in changed:
        if path.rsplit("/", 1)[-1] in CONFIG_FILES:
            return _full(f"scan configuration changed ({path})", base)
    if not changed:
        return _full("no file changed since the baseline", base)
    if len(changed) > MAX_FILES:
        return _full(f"{len(changed)} files changed (more than {MAX_FILES})", base)
    if any(_GLOB_CHARS & set(p) or p.startswith("-") for p in changed):
        return _full("a changed path has glob characters", base)
    return Decision(True, "", base, tuple(sorted(changed)))


def _z(text: str) -> list[str]:
    return [p for p in text.split("\0") if p]


def is_ancestor(target: Path, base: str, runner: Runner) -> bool | None:
    """True/False from `git merge-base --is-ancestor`; None when git cannot answer."""
    done = runner(
        [*GIT, "-C", str(target), "merge-base", "--is-ancestor", base, "HEAD"], timeout=60
    )
    if done.rc == 0:
        return True
    return False if done.rc == 1 else None


def changed_files(target: Path, base: str, runner: Runner) -> list[str] | None:
    """Paths that differ between `base` and the working tree (committed, staged, unstaged and
    untracked, deletions included so a deleted config file is seen), or None on a git error."""
    root = ["-C", str(target)]
    diff = runner(
        [
            *GIT,
            *root,
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            base,
        ],
        timeout=120,
    )
    status = runner(
        [*GIT, *root, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all"],
        timeout=120,
    )
    if diff.rc != 0 or status.rc != 0:
        return None
    paths = set(_z(diff.stdout))
    for entry in _z(status.stdout):
        if len(entry) > 3:
            paths.add(entry[3:])
    return sorted(paths)
