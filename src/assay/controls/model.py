"""Plain data of the controls stage and the bounded view of a repository the checks read.

`Repo` is pure: it holds a file list and a reader function. The only code that touches the disk
is `assay.controls.stage`, which builds the reader."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field

MAX_LINE = 2000  # characters of one line a rule looks at; the rest of a longer line is not read
MAX_FILES = 6000  # source and config files one run reads
MAX_TOTAL_BYTES = 96 * 1024 * 1024
SKIP_DIRS = frozenset(
    {"node_modules", "vendor", ".venv", "venv", "site-packages", "dist", "build", "target", ".tox"}
)
LANG_EXT = {
    "js": (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"),
    "py": (".py",),
    "rb": (".rb",),
    "java": (".java", ".kt", ".groovy"),
    "php": (".php",),
    "go": (".go",),
}
CONFIG_EXT = (".yml", ".yaml", ".conf", ".tf", ".toml", ".properties", ".ini", ".hcl")


@dataclass(frozen=True)
class Evidence:
    """One place that proves a verdict. Never carries a value read from the target."""

    path: str | None = None
    line: int | None = None
    url_path: str | None = None
    tool: str = "controls"
    rule: str | None = None
    finding_id: str | None = None

    def to_json(self) -> dict[str, object]:
        return {
            "path": self.path,
            "line": self.line,
            "url_path": self.url_path,
            "tool": self.tool,
            "rule": self.rule,
            "finding_id": self.finding_id,
        }


@dataclass
class CheckResult:
    """What one pure check concluded, before the verdict adds tool findings and the accept list."""

    status: str  # passed, failed or unknown
    reason: str | None = None  # why unknown, or a short line for passed and failed
    evidence: list[Evidence] = field(default_factory=list)
    rule: str | None = None  # rule id (door 3) of a failure
    detail: str | None = None  # the finding text of a failure; no target value in it
    notes: list[str] = field(default_factory=list)  # ledger lines (auth routes found, ...)


@dataclass
class ControlResult:
    id: str
    asvs: str
    level: int
    title: str
    kind: str
    status: str
    reason: str | None
    evidence: list[Evidence]
    severity: str = "medium"
    rule: str | None = None
    detail: str | None = None
    accepted: dict[str, str] | None = None

    def to_json(self) -> dict[str, object]:
        return {
            "id": self.id,
            "asvs": self.asvs,
            "level": self.level,
            "title": self.title,
            "status": self.status,
            "evidence": [e.to_json() for e in self.evidence],
            "reason": self.reason,
            "accepted": dict(self.accepted) if self.accepted else None,
        }


def lang_of(path: str) -> str | None:
    low = path.lower()
    for lang, exts in LANG_EXT.items():
        if low.endswith(exts):
            return lang
    return None


def skipped_dir(path: str) -> bool:
    return any(part in SKIP_DIRS for part in path.split("/")[:-1])


TEST_DIRS = frozenset(
    {"test", "tests", "spec", "specs", "__tests__", "__mocks__", "cypress", "e2e", "fixtures"}
)
TEST_WORDS = frozenset({"test", "tests", "spec", "specs", "e2e", "conftest"})
_SEGMENTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_test_path(path: str) -> bool:
    """A test, spec or fixture file (a controls verdict from it is never a pass and never a fail).
    A whole word of the file name or a directory name counts: `login.test.ts`, `auth_test.go`,
    `UserTest.java`, `conftest.py`, `tests/`, `cypress/`; `latest.js` and `contest.py` do not."""
    parts = path.split("/")
    if any(p.lower() in TEST_DIRS for p in parts[:-1]):
        return True
    stem = parts[-1].rsplit(".", 1)[0] if "." in parts[-1] else parts[-1]
    if ".test." in parts[-1].lower() or ".spec." in parts[-1].lower():
        return True
    return any(w.lower() in TEST_WORDS for w in _SEGMENTS.findall(stem))


class Repo:
    """A file list and lazily read, bounded texts. `read(path)` returns the text or None."""

    def __init__(self, files: list[str], read: Callable[[str], str | None]) -> None:
        kept = [f for f in files if not skipped_dir(f)]
        self.excluded_tests = sum(1 for f in kept if is_test_path(f))  # counted in the notes
        self.files = sorted(f for f in kept if not is_test_path(f))
        self._read = read
        self._text: dict[str, str | None] = {}
        self._low: dict[str, str] = {}
        self._lines: dict[str, list[str]] = {}
        self.problems: Counter[str] = Counter()  # why a file was not read, counted; never silent
        self.over_cap = 0  # files beyond MAX_FILES that were not read

    @classmethod
    def of(cls, texts: Mapping[str, str]) -> Repo:
        """An in-memory repository (tests and pure callers)."""
        return cls(list(texts), lambda p: texts.get(p))

    def text(self, path: str) -> str | None:
        if path not in self._text:
            self._text[path] = self._read(path)
        return self._text[path]

    def low(self, path: str) -> str:
        if path not in self._low:
            self._low[path] = (self.text(path) or "").lower()
        return self._low[path]

    def line_list(self, path: str) -> list[str]:
        """The lines of a file, each cut to MAX_LINE, split once and cached."""
        if path not in self._lines:
            text = self.text(path)
            self._lines[path] = [x[:MAX_LINE] for x in text.split("\n")] if text else []
        return self._lines[path]

    def lines(self, path: str) -> Iterator[tuple[int, str]]:
        """`(1-based number, line cut to MAX_LINE)`."""
        yield from enumerate(self.line_list(path), 1)

    def window(self, path: str, lo: int, hi: int) -> list[str]:
        """Lines `lo` to `hi` (1-based, inclusive, clamped)."""
        return self.line_list(path)[max(1, lo) - 1 : max(0, hi)]

    def source(self, *langs: str) -> list[str]:
        """Source files of these languages (all languages when none is named)."""
        out = []
        for f in self.files:
            lang = lang_of(f)
            if lang is not None and (not langs or lang in langs):
                out.append(f)
        return out

    def config(self) -> list[str]:
        return [f for f in self.files if f.lower().endswith(CONFIG_EXT)]


@dataclass(frozen=True)
class Pat:
    """A line rule: cheap substring gates (lower case) first, then one linear regex."""

    gates: tuple[str, ...]
    rx: re.Pattern[str]

    def search(self, line: str, low: str) -> re.Match[str] | None:
        if self.gates and not any(g in low for g in self.gates):
            return None
        return self.rx.search(line)


def pat(gates: tuple[str, ...], regex: str, flags: int = 0) -> Pat:
    return Pat(tuple(g.lower() for g in gates), re.compile(regex, flags))


def file_gate(repo: Repo, path: str, gates: tuple[str, ...]) -> bool:
    """True when the file text holds at least one gate string (lower case)."""
    low = repo.low(path)
    return any(g in low for g in gates)


def scan_lines(
    repo: Repo, paths: list[str], rules: Mapping[str, Pat]
) -> Iterator[tuple[str, int, str, str, re.Match[str]]]:
    """`(path, line number, rule name, line, match)` for every rule hit. A file whose text holds
    none of the rules' gate strings is skipped without splitting it."""
    gates = tuple(g for p in rules.values() for g in p.gates)
    for path in paths:
        if gates and not file_gate(repo, path, gates):
            continue
        for n, line in repo.lines(path):
            low = line.lower()
            for name, p in rules.items():
                m = p.search(line, low)
                if m is not None:
                    yield path, n, name, line, m
