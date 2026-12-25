"""The unified diff of a pull request as an INPUT (pr-inline S2, door 3): which new-side lines of
which files a reviewer can see. Pure: it reads bytes, never the network.

The diff is untrusted. Every line is read once; a file keeps only line RANGES, in two compact
integer arrays (a 400 000 line diff stays small); a path is decoded (git's quoting) and checked (no
absolute path, no `..`, no control character after decoding). A file with an unsafe path is skipped
and counted, never fatal. A diff that is too big (`DiffTooLarge`: more than 5000 files or 20 MB)
costs only the inline comments: the command writes the summary with a note. Anything else that
cannot be read as a diff is a `DiffError`, which the command turns into exit 2."""

from __future__ import annotations

import re
import subprocess
import tempfile
import threading
from array import array
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from assay.git_safety import GIT, NO_DIFF_PROGRAMS
from assay.runner import tool_env
from assay.tools.locate import resolve_argv

MAX_FILES = 5_000
MAX_BYTES = 20 * 1024 * 1024
_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_OCTAL = re.compile(r"[0-7]{1,3}")
_ESCAPES = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92, '"': 34}


class DiffError(Exception):
    """The input is not a diff this reader can trust: the message is one line."""


class DiffTooLarge(DiffError):
    """More than 5000 files or 20 MB. The command drops the inline comments, not the summary."""


class Ranges:
    """Inclusive line ranges in two integer arrays (16 bytes a range, not a tuple of objects)."""

    __slots__ = ("ends", "starts")

    def __init__(self) -> None:
        self.starts = array("q")
        self.ends = array("q")

    def __len__(self) -> int:
        return len(self.starts)

    def __iter__(self) -> Iterator[tuple[int, int]]:
        return iter(zip(self.starts, self.ends, strict=True))

    def push(self, start: int, end: int) -> None:
        if self.starts and self.starts[-1] <= start <= self.ends[-1] + 1:
            self.ends[-1] = max(self.ends[-1], end)
        else:
            self.starts.append(start)
            self.ends.append(end)

    def merged(self) -> Ranges:
        out = Ranges()
        ordered = all(x <= y for x, y in zip(self.starts, self.starts[1:], strict=False))
        for start, end in self if ordered else sorted(self):
            if out and start <= out.ends[-1] + 1:
                out.ends[-1] = max(out.ends[-1], end)
            else:
                out.starts.append(start)
                out.ends.append(end)
        return out

    def contains(self, line: int) -> bool:
        i = bisect_right(self.starts, line) - 1
        return i >= 0 and self.starts[i] <= line <= self.ends[i]


@dataclass
class FileLines:
    visible: Ranges = field(default_factory=Ranges)  # added and context lines (RIGHT side)
    added: Ranges = field(default_factory=Ranges)

    def add_visible(self, start: int, end: int) -> None:
        self.visible.push(start, end)

    def add_added(self, start: int, end: int) -> None:
        self.added.push(start, end)


@dataclass
class DiffIndex:
    """New-side path -> the lines its hunks show."""

    files: dict[str, FileLines] = field(default_factory=dict)
    unsafe_files: int = 0  # files skipped for an unsafe path (absolute, `..`, control character)

    def accepts(self, path: object, line: object, scope: str = "added") -> bool:
        """True when `path` is a new-side path of the diff and `line` is shown by a hunk (`diff`)
        or was added by it (`added`)."""
        if not isinstance(path, str) or isinstance(line, bool) or not isinstance(line, int):
            return False
        entry = self.files.get(path)
        if entry is None:
            return False
        return (entry.added if scope == "added" else entry.visible).contains(line)

    def paths(self) -> list[str]:
        return sorted(self.files)


def _unquote(text: str) -> str:
    """git's C-style quoting: `"a/\\303\\251.py"` is `a/é.py`."""
    out = bytearray()
    i = 1
    while i < len(text):
        ch = text[i]
        if ch == '"':
            if text[i + 1 :].strip():
                raise DiffError("malformed diff: text after a quoted path")
            return out.decode("utf-8", errors="replace")
        if ch == "\\":
            i += 1
            if i >= len(text):
                break
            octal = _OCTAL.match(text, i)
            if octal:
                out.append(int(octal.group(), 8) & 0xFF)
                i = octal.end()
                continue
            if text[i] not in _ESCAPES:
                raise DiffError("malformed diff: unknown escape in a quoted path")
            out.append(_ESCAPES[text[i]])
        else:
            out.extend(ch.encode("utf-8"))
        i += 1
    raise DiffError("malformed diff: unterminated quoted path")


def _is_safe(path: str) -> bool:
    return not (
        not path
        or path.startswith("/")
        or any(p in ("", "..") for p in path.split("/"))
        or any(ord(c) < 32 or ord(c) == 127 for c in path)
    )


def _new_path(rest: str) -> tuple[str | None, bool]:
    """`(path, unsafe)` of a `+++ ` line without its `b/` prefix. `(None, False)` for `/dev/null`;
    `(None, True)` for a path that, once decoded, is absolute, has `..` or a control character."""
    path = _unquote(rest) if rest.startswith('"') else rest.split("\t", 1)[0].rstrip()
    if path == "/dev/null":
        return None, False
    if path.startswith("b/"):
        path = path[2:]
    return (path, False) if _is_safe(path) else (None, True)


def parse(lines: Iterable[bytes]) -> DiffIndex:
    """Read a unified diff (git's, any `--unified`), one line once."""
    index = DiffIndex()
    path: str | None = None
    skip = False  # a submodule: its `Subproject commit` lines are not file lines
    seen = False
    target = False  # a `+++` line was read for the current file
    content = False
    files = 0
    counted = False  # the current file was already counted by its `diff --git` line
    old_left = new_left = 0
    new_no = 0
    run_start = 0  # start of the current run of added lines, 0 when none
    entry: FileLines | None = None

    def close_run(upto: int) -> None:
        nonlocal run_start
        if run_start and entry is not None:
            entry.add_added(run_start, upto)
        run_start = 0

    for raw in lines:
        text = raw.decode("utf-8", errors="replace").rstrip("\n")
        if text.endswith("\r"):
            text = text[:-1]
        if old_left > 0 or new_left > 0:
            mark = text[:1]
            if mark == "\\":
                continue
            if mark in (" ", ""):
                close_run(new_no - 1)
                old_left -= 1
                new_left -= 1
                new_no += 1
            elif mark == "-":
                close_run(new_no - 1)
                old_left -= 1
            elif mark == "+":
                if not run_start:
                    run_start = new_no
                new_left -= 1
                new_no += 1
            else:
                raise DiffError("malformed diff: a hunk ends before its line counts")
            if old_left < 0 or new_left < 0:
                raise DiffError("malformed diff: a hunk has more lines than its header says")
            if old_left == 0 and new_left == 0:
                close_run(new_no - 1)
            continue
        if text.startswith("diff --git "):
            seen = True
            files += 1
            counted = True
            if files > MAX_FILES:
                raise DiffTooLarge("diff too large: more than 5000 files")
            path, skip, entry, target = None, False, None, False
        elif text.startswith("diff --cc ") or text.startswith("diff --combined "):
            raise DiffError("malformed diff: a combined diff is not supported")
        elif text.startswith("--- "):
            seen = True
        elif text.startswith("+++ "):
            seen = True
            if not counted:  # a bare `---`/`+++` pair from a tool other than git
                files += 1
                if files > MAX_FILES:
                    raise DiffTooLarge("diff too large: more than 5000 files")
            counted = False
            path, unsafe = _new_path(text[4:])
            index.unsafe_files += unsafe
            target = True
            entry = None
        elif text.startswith("@@"):
            seen = True
            if text.startswith("@@@"):
                raise DiffError("malformed diff: a combined diff is not supported")
            if not target:
                raise DiffError("malformed diff: a hunk before any file header")
            found = _HUNK.match(text)
            if found is None:
                raise DiffError("malformed diff: unreadable hunk header")
            old_left = int(found.group(2) if found.group(2) is not None else 1)
            new_left = int(found.group(4) if found.group(4) is not None else 1)
            new_no = int(found.group(3))
            start, count = new_no, new_left
            if path is not None and not skip and count > 0:
                if entry is None:
                    entry = index.files.setdefault(path, FileLines())
                entry.add_visible(start, start + count - 1)
            elif count > 0:
                entry = None
            run_start = 0
            if old_left == 0 and new_left == 0:
                continue
        elif text.endswith(" 160000") and text.startswith(
            ("index ", "old mode ", "new mode ", "new file mode ", "deleted file mode ")
        ):
            skip = True
        elif text.strip():
            content = True
    if old_left > 0 or new_left > 0:
        raise DiffError("malformed diff: the diff ends inside a hunk")
    if content and not seen:
        raise DiffError("malformed diff: no file header or hunk found")
    for lines_of in index.files.values():
        lines_of.visible = lines_of.visible.merged()
        lines_of.added = lines_of.added.merged()
    return index


def parse_bytes(data: bytes) -> DiffIndex:
    """`parse` over a whole diff held in memory (the output of `git diff`)."""
    if len(data) > MAX_BYTES:
        raise DiffTooLarge("diff too large: more than 20 MB")
    return parse(data.split(b"\n"))


def read_file(path: Path) -> DiffIndex:
    """`--diff FILE`, streamed line by line."""
    try:
        if path.stat().st_size > MAX_BYTES:
            raise DiffTooLarge("diff too large: more than 20 MB")
        with path.open("rb") as handle:
            return parse(handle)
    except OSError as exc:
        raise DiffError(f"cannot read diff {path}: {exc.strerror or exc}") from exc


_REF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./@^~{}-]*", re.ASCII)
GIT_TIMEOUT_S = 120.0


def _git_lines(proc: subprocess.Popen[bytes]) -> Iterator[bytes]:
    """The lines of git's output, at most MAX_BYTES: the process is killed the moment the cap is
    passed, so a huge file never sits in memory."""
    assert proc.stdout is not None
    total = 0
    for line in proc.stdout:
        total += len(line)
        if total > MAX_BYTES:
            proc.kill()
            raise DiffTooLarge("diff too large: more than 20 MB")
        yield line


def from_git(repo: Path, base: str) -> DiffIndex:
    """`--base REF`: `git diff REF...HEAD` read locally, streamed, with the environment of every
    git Assay starts (AD-099: `core.fsmonitor=false`), no external diff or text conversion and the
    standard `a/` `b/` prefixes whatever the user's `diff.*Prefix` settings say."""
    if not _REF.fullmatch(base) or ".." in base:
        raise DiffError(f"--base {base!r} is not a git ref name")
    argv = resolve_argv(
        [
            *GIT, "-C", str(repo), "diff", "--no-color", *NO_DIFF_PROGRAMS,
            "--src-prefix=a/", "--dst-prefix=b/", "-M", f"{base}...HEAD", "--",
        ]
    )  # fmt: skip
    with tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(
                argv,
                env=tool_env(argv0=argv[0]),
                stdout=subprocess.PIPE,
                stderr=err,
                stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise DiffError(f"git cannot diff {base}...HEAD in {repo}: {exc}") from exc
        timer = threading.Timer(GIT_TIMEOUT_S, proc.kill)
        timer.start()
        try:
            index = parse(_git_lines(proc))
            rc = proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            if proc.stdout is not None:
                proc.stdout.close()
        if rc != 0:
            err.seek(0)
            text = err.read(2000).decode("utf-8", errors="replace")
            first = (text.strip().splitlines() or ["git diff failed"])[0]
            raise DiffError(f"git cannot diff {base}...HEAD in {repo}: {first}")
    return index
