"""Account lockout as a brute-force mitigation for CTRL-V6.3.1-1 (pure, AD-371).

A file is a lockout file when it writes a failed-attempt counter, writes a lock-until time and
compares that time with the current time. A route is covered by lockout when its own file, or a file
it imports directly (one hop), is a lockout file. Evidence is a path and a line, never the line."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from assay.controls.model import Evidence, Repo, lang_of

RULE = "controls-no-rate-limit"
MAX_EVIDENCE = 4
_COUNTER = (
    r"(?:failed[_-]?logins?|failed[_-]?attempts?|login[_-]?attempts?|failed[_-]?login[_-]?count|"
    r"invalid[_-]?attempts?)"
)
_LOCK = r"(?:locked[_-]?until|lock[_-]?until|lockout[_-]?until)"
_WRITE_TAIL = r"\s*(?:\+\+|--|\+=|-=|=(?!=))"
# a counter or a lock time on the left of an assignment or an increment, or `++name`; a SQL `SET`
# and a Mongo `$set` object are assignments too
_COUNTER_WRITE = re.compile(
    rf"(?<![A-Za-z0-9])(?:\+\+\s*)?{_COUNTER}(?![A-Za-z0-9]){_WRITE_TAIL}|\+\+\s*{_COUNTER}", re.I
)
_LOCK_WRITE = re.compile(
    rf"(?<![A-Za-z0-9]){_LOCK}(?![A-Za-z0-9])(?:{_WRITE_TAIL}|['\"]?\s*:(?!=))", re.I
)
_LOCK_NAME = re.compile(rf"(?<![A-Za-z0-9]){_LOCK}(?![A-Za-z0-9])", re.I)
_NOW = re.compile(r"\bnow\b|utcnow|datetime|Date\.now|time\.time|\bNOW\(\)|CURRENT_TIMESTAMP", re.I)
_CMP = re.compile(r"[<>]|\bWHERE\b|\bAND\b|isAfter|isBefore|after\(|before\(", re.I)
_SQL = re.compile(r"\b(?:SET|UPDATE|WHERE|SELECT|INSERT)\b", re.I)
_STRING = re.compile(r"""(["'`])(?!\w+\1)[^"'`\n]*\1""")
_COMMENT = {
    "py": re.compile(r"(?:^|\s)#.*$"),
    "rb": re.compile(r"(?:^|\s)#.*$"),
    "js": re.compile(r"(?:^|\s)//.*$|^\s*/?\*.*$"),
    "java": re.compile(r"(?:^|\s)//.*$|^\s*/?\*.*$"),
    "php": re.compile(r"(?:^|\s)(?://|#).*$|^\s*/?\*.*$"),
    "go": re.compile(r"(?:^|\s)//.*$"),
}
_GATES = ("failed", "login_attempts", "login-attempts", "loginattempts", "invalid")
_LOCK_GATES = ("lock",)


@dataclass(frozen=True)
class Lockout:
    counter: tuple[str, int]
    lock: tuple[str, int]

    def evidence(self) -> list[Evidence]:
        return [Evidence(p, n, None, rule=RULE) for p, n in (self.counter, self.lock)]


def _code(line: str, lang: str | None) -> str:
    """The line without its comment, and without a string literal that is more than one name
    (a message or a log text), unless the line is SQL: `SET failed_logins = 0` stays."""
    rx = _COMMENT.get(lang or "")
    if rx is not None:
        line = rx.sub("", line)
    if line.lstrip().startswith("--"):
        return ""
    return line if _SQL.search(line) else _STRING.sub(" ", line)


_DEFAULT = re.compile(r"\s*(?:0|0\.0|None|null|nil|NULL|false|False|undefined)?\s*[,;)}]*\s*$")
WINDOW = 60  # lines in which the counter write, the lock write and the comparison must lie


def _value(line: str, lang: str | None, write: re.Match[str]) -> str | None:
    """What a counter or lock write assigns; None when the write is a type annotation only."""
    rest = line[write.end() :]
    if write.group(0).rstrip().endswith(":"):  # `locked_until: datetime = ...` or `key: value`
        eq = re.search(r"(?<![=!<>])=(?!=)", rest)
        if eq is not None:
            return rest[eq.end() :]
        return None if lang == "py" else rest
    return rest


def _real_write(line: str, lang: str | None, rx: re.Pattern[str]) -> bool:
    """A write that sets something: not an initialisation to 0, None or null (a model default)
    and not a bare type annotation."""
    for w in rx.finditer(line):
        text = w.group(0).rstrip()
        if text.endswith(("++", "--", "+=", "-=")) or text.startswith("++"):
            return True
        value = _value(line, lang, w)
        if value is not None and not _DEFAULT.fullmatch(value):
            return True
    return False


def _connected(counter: list[int], lock: list[int], cmp: list[int]) -> tuple[int, int] | None:
    for c in counter:
        for lk in lock:
            for m in cmp:
                if max(c, lk, m) - min(c, lk, m) <= WINDOW:
                    return c, lk
    return None


def lockout_for(repo: Repo) -> dict[str, Lockout]:
    """The source files that hold a lockout, with the first counter line and lock-time line."""
    found: dict[str, Lockout] = {}
    for path in repo.source():
        low = repo.low(path)
        if "lock" not in low or not any(g in low for g in _GATES):
            continue
        lang = lang_of(path)
        lines = repo.line_list(path)
        counter: list[int] = []
        lock: list[int] = []
        cmp: list[int] = []
        for i, raw in enumerate(lines):
            if "lock" not in raw.lower() and not any(g in raw.lower() for g in _GATES):
                continue
            line = _code(raw, lang)
            if _COUNTER_WRITE.search(line) and _real_write(line, lang, _COUNTER_WRITE):
                counter.append(i + 1)
            if _LOCK_NAME.search(line):
                if _LOCK_WRITE.search(line):
                    if _real_write(line, lang, _LOCK_WRITE):
                        lock.append(i + 1)
                    continue  # a write line (a ternary on it too) is never the comparison
                near = " ".join(_code(x, lang) for x in lines[max(0, i - 1) : i + 2])
                if _CMP.search(line) and _NOW.search(near):
                    cmp.append(i + 1)
        hit = _connected(counter, lock, cmp)
        if hit:
            found[path] = Lockout((path, hit[0]), (path, hit[1]))
    return found


_PY_IMPORT = re.compile(
    r"^\s*(?:from\s+(?P<mod>\.{0,5}[\w.]*)\s+import\s+(?P<names>[\w\s,()*]+)|import\s+(?P<im>[\w.,\s]+))"
)
_JS_IMPORT = re.compile(
    r"""(?:require\(\s*|\bfrom\s+|^\s*import\s+)['"](?P<p>\.{1,2}/[^'"\n]{0,200}|\.{1,2})['"]"""
)
_JS_EXT = ("", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", "/index.js", "/index.ts")


def _py_candidates(repo: Repo, path: str, m: re.Match[str]) -> list[str]:
    here = posixpath.dirname(path)
    mods: list[tuple[str, bool]] = []  # (dotted module, relative)
    if m.group("im"):
        mods += [(x.strip().split(" as ")[0].strip(), False) for x in m.group("im").split(",")]
    else:
        mod = m.group("mod")
        dots = len(mod) - len(mod.lstrip("."))
        base = mod.lstrip(".")
        names = [n.strip().split(" as ")[0] for n in m.group("names").strip("() ").split(",")]
        prefix = base + "." if base else ""
        mods.append((mod, bool(dots)))
        mods += [(("." * dots) + prefix + n, bool(dots)) for n in names if n.isidentifier()]
    out: list[str] = []
    files = set(repo.files)
    for dotted, rel in mods:
        dots = len(dotted) - len(dotted.lstrip("."))
        parts = dotted.lstrip(".").replace(".", "/")
        if not parts:
            continue
        if rel:
            root = here
            for _ in range(dots - 1):
                root = posixpath.dirname(root)
            for ext in (".py", "/__init__.py"):
                cand = posixpath.normpath(posixpath.join(root, parts + ext))
                if cand in files:
                    out.append(cand)
        else:
            for root in ("", "src/"):  # the repository root or a `src/` root, never a suffix
                for ext in (".py", "/__init__.py"):
                    if root + parts + ext in files:
                        out.append(root + parts + ext)
    return out


def imports_of(repo: Repo, path: str) -> list[str]:
    """Repository files `path` imports directly: Python `import` and `from ... import`, JavaScript
    `require` and `import` of a relative path. One hop; a package that is not in the repository
    resolves to nothing."""
    lang = lang_of(path)
    files = set(repo.files)
    out: list[str] = []
    for raw in repo.line_list(path):
        if lang == "py":
            m = _PY_IMPORT.match(raw)
            if m:
                out += _py_candidates(repo, path, m)
        elif lang == "js":
            m = _JS_IMPORT.search(raw)
            if m:
                base = posixpath.normpath(posixpath.join(posixpath.dirname(path), m.group("p")))
                out += [base + e for e in _JS_EXT if base + e in files][:1]
    return out


def lockout_reach(path: str, repo: Repo, locked: dict[str, Lockout]) -> Lockout | None:
    """The lockout that covers a route in file `path`: its own file's, or a direct import's."""
    if path in locked:
        return locked[path]
    for imported in imports_of(repo, path):
        if imported in locked:
            return locked[imported]
    return None
