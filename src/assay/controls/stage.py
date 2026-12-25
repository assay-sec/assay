"""The controls stage: the only module here that touches the disk.

`build_repo` lists the files in scope (the same scope rules as every static tool) and returns a
`Repo` whose reader refuses symbolic links, files over 1 MiB and anything past the run budget.
`analyze` is pure: it runs each catalogue entry's check, merges the CodeQL and Semgrep findings of
the run and returns exactly one result per entry. Nothing is built, installed, run or fetched."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from assay.agent_config.readers import MAX_BYTES, Unreadable, read_file
from assay.controls import verdict
from assay.controls.catalogue import CATALOGUE
from assay.controls.detect import detect
from assay.controls.model import (
    CONFIG_EXT,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    CheckResult,
    ControlResult,
    Repo,
    lang_of,
    skipped_dir,
)
from assay.controls.registry import DETECTORS
from assay.controls.trust import Settings
from assay.model import Finding
from assay.scope import Scope, scoped_files

READ_TOOLS = ("codeql", "semgrep")
_MANIFEST_NAMES = (
    "package.json",
    "pyproject.toml",
    "pipfile",
    "setup.py",
    "setup.cfg",
    "gemfile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "composer.json",
    "go.mod",
    "cargo.toml",
    "mix.exs",
)


@dataclass
class Analysis:
    results: list[ControlResult]
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    block: dict[str, object] = field(default_factory=dict)


def wanted(path: str) -> bool:
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    if skipped_dir(path):
        return False
    return (
        lang_of(path) is not None
        or low.endswith((*CONFIG_EXT, ".template"))
        or name in _MANIFEST_NAMES
        or name.startswith("requirements")
        or name.endswith(".csproj")
        or name == "config/routes.rb"
        or low == "config/routes.rb"
    )


def build_repo(root: Path, scope: Scope) -> Repo:
    """The files of the scope the stage reads, with a bounded reader. Reasons a file was not read
    go to `repo.incomplete` (a symbolic link is only counted in `repo.skipped_links`)."""
    listed = [p for p in scoped_files(root, scope) if wanted(p)]
    over = max(0, len(listed) - MAX_FILES)
    repo_files = listed[:MAX_FILES]
    budget = {"bytes": 0}
    problems: Counter[str] = Counter()

    def read(rel: str) -> str | None:
        if budget["bytes"] > MAX_TOTAL_BYTES:
            problems["read budget reached"] += 1
            return None
        try:
            raw = read_file(root, rel)
        except Unreadable as exc:
            reason = str(exc)
            if reason == "symbolic link refused":
                problems["symbolic link refused (not an incomplete read)"] += 1
            elif "byte limit" in reason:
                problems[f"file over the {MAX_BYTES // 1024} KiB limit"] += 1
            else:
                problems[reason] += 1
            return None
        budget["bytes"] += len(raw.data)
        return raw.text

    repo = Repo(repo_files, read)
    repo.problems = problems
    repo.over_cap = over
    return repo


def incomplete_reasons(repo: Repo) -> list[str]:
    out = [
        f"{n} file(s): {why}"
        for why, n in sorted(repo.problems.items())
        if "not an incomplete read" not in why
    ]
    over = repo.over_cap
    if over:
        out.append(f"{over} file(s) beyond the {MAX_FILES} file limit were not read")
    return out


def analyze(
    repo: Repo,
    findings: Iterable[Finding],
    tools_ran: dict[str, bool],
    settings: Settings,
    today: date,
) -> Analysis:
    """One result per catalogue entry, in catalogue order (criteria 21 and 28)."""
    prior = list(findings)
    fw = detect(repo)
    out = Analysis([])
    out.notes.append(fw.note())
    if repo.excluded_tests:
        out.notes.append(
            f"controls: {repo.excluded_tests} test, spec or fixture file(s) "
            "excluded from every check"
        )
    results: list[ControlResult] = []
    errors: list[str] = []
    for entry in CATALOGUE:
        check: CheckResult | None = None
        error: str | None = None
        detector = DETECTORS.get(entry.detectors[0]) if entry.detectors else None
        enabled = entry.id in settings.enabled
        if enabled and detector is not None:
            try:
                check = detector(repo, fw)
            except Exception as exc:  # a crashing check is an unknown control, never a crash
                error = type(exc).__name__
                errors.append(f"{entry.id}: {error}")
        if check is not None:
            out.notes.extend(n for n in check.notes if n not in out.notes)
        hits = verdict.tool_evidence(entry, prior) if enabled else []
        accept = verdict.valid_accept(settings.accepted, entry.id, today)
        results.append(
            verdict.decide(
                entry,
                check,
                error=error,
                tool_hits=hits,
                tools_ran=tools_ran,
                enabled=enabled,
                accept=accept,
            )
        )
    out.results = results
    out.findings = [f for r in results if (f := verdict.finding_for(r)) is not None]
    out.incomplete = incomplete_reasons(repo) + errors
    out.notes.extend(verdict.summary_notes(results))
    out.notes.extend(
        verdict.accepted_notes(results, verdict.expired_accepts(settings.accepted, today))
    )
    out.block = verdict.block(results)
    out.block["gate"] = settings.gate  # recorded so a stored document is gated by the same rule
    out.block["gate_ids"] = sorted(settings.gate_ids)
    return out


def tools_ran_from(runs: Sequence[object]) -> dict[str, bool]:
    """Which of CodeQL and Semgrep ran in this scan (the controls stage runs after them)."""
    ran = {t: False for t in READ_TOOLS}
    for run in runs:
        tool = getattr(run, "tool", None)
        if tool in ran and getattr(run, "status", None) == "ran":
            ran[tool] = True
    return ran


def prior_findings(runs: Sequence[object]) -> list[Finding]:
    out: list[Finding] = []
    for run in runs:
        if getattr(run, "tool", None) in READ_TOOLS and getattr(run, "status", None) == "ran":
            out.extend(getattr(run, "findings", []))
    return out


Reader = Callable[[str], str | None]
