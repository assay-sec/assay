"""What Semgrep and Opengrep did not analyse (AD-279 to AD-281).

Both engines pick their own target files: a built-in default ignore (`tests/`, `vendor/` and more)
when the repository has no root `.semgrepignore`, a size cap (`--max-target-bytes`) and a per-rule
time limit. Their JSON says what was left out: `paths.skipped` (only with `--verbose`) and
`errors`. This module reads both, purely, into run notes and one finding, so a file that was not
analysed is never silent. Opengrep is a Semgrep fork with the same fields (its `errors[].type` is
sometimes a list whose first item is the name)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from assay.model import Finding, Source, finding_id

# Raised from the engine default of 1,000,000 bytes (AD-279). A negative value would disable the
# cap, but a huge generated file then eats the whole rule time budget.
MAX_TARGET_BYTES = 5_000_000
# Reasons in `paths.skipped`, from real Semgrep 1.176.0 output (AD-281):
# - scope-owned, not counted: the path was left out by Assay's own `--exclude` (its scope, `.git`,
#   `.assay`) or by its `--include`; the scope ledger reports both
SCOPE_REASONS = frozenset({"cli_exclude_flags_match", "cli_include_flags_do_not_match"})
# - engine-owned or user-owned, counted but not a failure: the user's root `.semgrepignore`
#   (`semgrepignore_patterns_match`) and the engine's own deliberate skips
BENIGN_REASONS = frozenset(
    {
        "semgrepignore_patterns_match",
        "gitignore_patterns_match",
        "exclude_template",
        "always_skipped",
        "excluded_by_config",
        "wrong_language",
        "irrelevant_rule",
    }
)
# - everything else is counted AND makes the run incomplete: `exceeded_size_limit`, `too_big`,
#   `analysis_failed_*`, `insufficient_permissions` and any reason this list does not know yet
IGNORE_REASON = "semgrepignore_patterns_match"
SAMPLE = 10  # paths named in the `skipped sample` note
EVIDENCE_PATHS = 5  # paths named in the finding's evidence
# what Semgrep's built-in default ignore drops (verified: tests/ and vendor/, 1.176.0)
DEFAULT_SKIPS = "tests/, vendor/ and other paths of its own default list"


def is_git(path: str) -> bool:
    """The repository's own `.git` (a directory, or the file of a worktree): never a gap, never
    scanned (Assay passes `--exclude /.git`)."""
    return path == ".git" or path.startswith(".git/")


def _not_analysed_reason(reason: str) -> bool:
    return reason not in BENIGN_REASONS


@dataclass
class Coverage:
    skipped: dict[str, list[str]] = field(default_factory=dict)  # reason -> sorted paths
    errors: dict[str, int] = field(default_factory=dict)  # error type -> entries
    not_analysed: list[str] = field(default_factory=list)  # sorted unique target paths
    pathless_errors: int = 0  # errors that name no file (a rule that did not load)
    considered: int = 0  # files the engine was asked to read: scanned + counted skipped, once each

    @property
    def mostly_not_analysed(self) -> bool:
        """More than 20 percent of the files considered were not analysed (AD-281)."""
        return len(self.not_analysed) * 5 > self.considered

    @property
    def incomplete(self) -> bool:
        return bool(self.not_analysed or self.pathless_errors)

    def skipped_count(self) -> int:
        return sum(len(v) for v in self.skipped.values())

    def notes(self) -> list[str]:
        out: list[str] = []
        if self.skipped:
            by = ", ".join(f"{r} {len(self.skipped[r])}" for r in sorted(self.skipped))
            out.append(f"skipped files: {self.skipped_count()} ({by})")
            paths = sorted({p for v in self.skipped.values() for p in v})
            out.append("skipped sample: " + ", ".join(paths[:SAMPLE]))
        if self.errors:
            out.append("errors: " + ", ".join(f"{t} {n}" for t, n in sorted(self.errors.items())))
        if self.incomplete:
            text = f"incomplete: {len(self.not_analysed)} files not fully analysed"
            if self.pathless_errors:
                text += f"; {self.pathless_errors} errors name no file"
            out.append(text)
        return out


def _type(raw: object) -> str:
    if isinstance(raw, list) and raw:
        raw = raw[0]
    return str(raw) if isinstance(raw, str) and raw else "error"


def read(text: str) -> Coverage:
    """`paths.skipped` and `errors` of an engine's JSON; unreadable output reads as empty (the
    adapter already failed on it)."""
    cov = Coverage()
    try:
        data = json.loads(text)
    except ValueError:
        return cov
    if not isinstance(data, dict):
        return cov
    paths = data.get("paths")
    skipped = paths.get("skipped") if isinstance(paths, dict) else None
    files: set[str] = set()
    for item in skipped if isinstance(skipped, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        reason = str(item.get("reason") or "unknown")
        if reason in SCOPE_REASONS or is_git(item["path"]):
            continue
        cov.skipped.setdefault(reason, []).append(item["path"])
        if _not_analysed_reason(reason):
            files.add(item["path"])
    for paths_ in cov.skipped.values():
        paths_.sort()
    errors = data.get("errors")
    for err in errors if isinstance(errors, list) else []:
        if not isinstance(err, dict):
            continue
        raw = err.get("path")
        path = raw.removeprefix("./") if isinstance(raw, str) else ""
        if is_git(path):
            continue
        kind = _type(err.get("type"))
        cov.errors[kind] = cov.errors.get(kind, 0) + 1
        if path:
            files.add(path)
        else:
            cov.pathless_errors += 1
    cov.not_analysed = sorted(files)
    scanned = paths.get("scanned") if isinstance(paths, dict) else None
    seen = (
        {p.removeprefix("./") for p in scanned if isinstance(p, str)}
        if isinstance(scanned, list)
        else set()
    )
    seen = {p for p in seen if not is_git(p)}
    seen |= {p for v in cov.skipped.values() for p in v} | files
    cov.considered = len(seen)
    return cov


def incomplete_finding(
    tool: str,
    cov: Coverage,
    failed_rulesets: Sequence[tuple[str, str]] = (),
    rulesets: int = 0,
) -> Finding | None:
    """One `sast` finding per run when any file was not fully analysed (AD-281) or a ruleset did
    not load or run (AD-297): low, medium when more than 20 percent of the files considered were
    not analysed or more than half of the rulesets failed. The id does not depend on either."""
    if not cov.incomplete and not failed_rulesets:
        return None
    rule = f"{tool}-incomplete-analysis"
    n = len(cov.not_analysed)
    parts = [f"{n} file(s) not fully analysed"] if cov.incomplete else []
    if failed_rulesets:
        parts.append(
            "rulesets that failed: " + ", ".join(f"{name} ({why})" for name, why in failed_rulesets)
        )
    if cov.errors:
        parts.append("errors: " + ", ".join(f"{t} {c}" for t, c in sorted(cov.errors.items())))
    if cov.skipped:
        by = ", ".join(f"{r} {len(cov.skipped[r])}" for r in sorted(cov.skipped))
        parts.append(f"skipped: {by}")
    if cov.pathless_errors:
        parts.append(f"{cov.pathless_errors} error(s) name no file")
    shown = cov.not_analysed[:EVIDENCE_PATHS]
    if shown:
        more = f" (+{n - len(shown)} more)" if n > len(shown) else ""
        parts.append("first paths: " + ", ".join(shown) + more)
    mostly_failed = bool(failed_rulesets) and len(failed_rulesets) * 2 > max(rulesets, 1)
    if failed_rulesets and not cov.incomplete:
        title = (
            f"{tool.capitalize()} did not run {len(failed_rulesets)} ruleset(s): "
            "findings may be missing"
        )
    else:
        title = f"{tool.capitalize()} did not fully analyse {n} file(s): findings may be missing"
    return Finding(
        id=finding_id("sast", [".", rule, None]),
        kind="sast",
        severity="medium" if cov.mostly_not_analysed or mostly_failed else "low",
        state="needs_validation",
        title=title,
        rule_id=rule,
        sources=[Source(tool, rule)],
        # the first file not analysed (a directory path cannot be annotated); the id below
        # never depends on this choice
        location={"path": shown[0] if shown else ".", "line": None},
        evidence="; ".join(parts),
    )


def default_plan(
    tool: str,
    target: Path,
    harden: bool,
    pin_ok: bool,
    installed: str | None,
    pinned: str | None,
) -> tuple[bool, str | None]:
    """(pass the internal ignore flag for the built-in default, loud note).

    A root `.semgrepignore` of the repository replaces the built-in default (measured), so it is
    in effect only without one. A hardened run has its own flag (AD-239) and so has no say here;
    when it cannot use it (another version) the built-in default is in effect and says so."""
    if (target / ".semgrepignore").is_file() and not harden:
        return False, None
    if pin_ok:
        return (not harden), None
    if (target / ".semgrepignore").is_file():
        return False, None
    why = (
        f"the installed {tool} {installed} is not the pinned {pinned}"
        if installed and pinned
        else f"the installed {tool} version is unreadable or the pin is unknown"
    )
    return False, (
        f"built-in ignore: ON - {tool} itself skips {DEFAULT_SKIPS} because {why}; "
        "see `skipped files` for what it dropped"
    )


def own_ignore_note(target: Path, harden: bool, cov: Coverage) -> str | None:
    """One note when the user's own root `.semgrepignore` is in effect (a normal run: a hardened
    run has every `.semgrepignore` off), with the files it kept out."""
    if harden or not (target / ".semgrepignore").is_file():
        return None
    return f"your .semgrepignore is in effect ({len(cov.skipped.get(IGNORE_REASON, []))} files)"
