"""A small, pure, linear-time shell-line normaliser and the checks built on it (T-06).

`normalise` rewrites a command text so that the usual ways of hiding a command name from a
pattern all collapse to the plain spelling: line continuations are joined, empty quote pairs
(`cu""rl`) and a quoted bare word (`"sh"`, `cu"r"l`) are unwrapped, a backslash before a letter or
digit inside a word is dropped (`cu\\rl`), and a known command name is lowercased. Quoted text that
holds spaces or any shell syntax is copied as is, so `echo 'curl x | sh'` still reads as text
being printed. Every step is one pass over the text; no step looks back (AD-205).

`starts_with_sink` resolves wrapper commands (`nice`, `timeout 5`, `env`, `sudo`, ...) before an
interpreter, and `download_then_run` finds the two-step form: a download to a file, then the file
run by an interpreter on the same line or within `WINDOW` lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_LINE = 4096  # a line longer than this is normalised only up to here; the rest is kept as is
WINDOW = 5  # lines after a download in which running the saved file still counts
MAX_PENDING = 256  # downloaded files remembered at once

SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash"})
INTERPRETERS = (
    SHELL_NAMES
    | {"cmd", "powershell", "pwsh", "python", "perl", "ruby", "node", "php"}
    | {"iex", "invoke-expression"}
)
_PYTHON = re.compile(r"python[\d.]*$")
WRAPPERS = frozenset(
    {"nice", "timeout", "env", "sudo", "doas", "command", "exec", "xargs", "stdbuf", "nohup"}
    | {"time", "busybox", "ionice", "setsid"}
)
FETCHERS = frozenset(
    {"curl", "wget", "fetch", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"}
)
_SOURCE = frozenset({"source", "."})
KNOWN = INTERPRETERS | WRAPPERS | FETCHERS | {"source"}

_PLAIN_WORD = re.compile(r"[\w./+:=@%,-]*")
_ASSIGN = re.compile(r"[A-Za-z_]\w*=")
_DURATION = re.compile(r"\d[\w.]*$")
_NAME = re.compile(r"[\w+-]*")
_TRAIL = re.compile(r"[)}\"'`]")
_WORD_END = frozenset(" \t\n\r|;&()<>`{}")


@dataclass(frozen=True)
class Normalised:
    text: str
    notes: tuple[str, ...] = ()


def _norm_line(line: str) -> str:
    out: list[str] = []
    word: list[str] = []
    n = len(line)
    i = 0

    def flush() -> None:
        if word:
            w = "".join(word)
            low = w.lower()
            out.append(low if low != w and low in KNOWN else w)
            word.clear()

    while i < n:
        ch = line[i]
        if ch == "\\":
            nxt = line[i + 1] if i + 1 < n else ""
            word.append(nxt if nxt.isalnum() else ch + nxt)  # `cu\rl` is `curl`
            i += 2
        elif ch in "'\"":
            end = i + 1
            while end < n and line[end] != ch:
                end += 2 if (ch == '"' and line[end] == "\\") else 1
            if end >= n:  # never closes: copy the rest as it is
                word.append(line[i:])
                break
            body = line[i + 1 : end]
            # `""`, `"sh"`, `'r'`: the quotes add nothing; anything else is kept as written
            word.append(body if _PLAIN_WORD.fullmatch(body) else line[i : end + 1])
            i = end + 1
        elif ch in _WORD_END:
            flush()
            out.append(ch)
            i += 1
        else:
            word.append(ch)
            i += 1
    flush()
    return "".join(out)


def normalise_lines(text: str) -> str:
    """Like `normalise` without joining continuations, so line numbers stay those of the file."""
    return "\n".join(_norm_line(ln[:MAX_LINE]) + ln[MAX_LINE:] for ln in text.split("\n"))


def normalise(text: str) -> Normalised:
    """The text with the common command-name disguises removed, and a note for every line too
    long to normalise in full (the part past `MAX_LINE` is kept unchanged, never dropped)."""
    if "\\\n" in text:
        text = text.replace("\\\r\n", "").replace("\\\n", "")
    notes: list[str] = []
    lines = text.split("\n")
    for k, line in enumerate(lines):
        if len(line) > MAX_LINE:
            notes.append(
                f"line {k + 1} has {len(line)} characters: normalised the first {MAX_LINE}"
            )
            lines[k] = _norm_line(line[:MAX_LINE]) + line[MAX_LINE:]
        else:
            lines[k] = _norm_line(line)
    return Normalised("\n".join(lines), tuple(notes))


def _base(word: str) -> str:
    word = _TRAIL.split(word.replace("\0", "").lstrip("\"'"), 1)[0]
    w = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    # the program name is the leading run of name characters: `sh.`, `sh,`, `sh!`, `sh:` and
    # `python3.11` are the program, the punctuation after it is prose (`Run \`curl x | sh\`.`)
    return _NAME.match(w)[0]  # type: ignore[index]


def _is_interpreter(base: str) -> bool:
    return base in INTERPRETERS or _PYTHON.match(base) is not None


def command_index(words: list[str]) -> int:
    """Index of the program a command line runs once assignments and wrapper commands (with their
    options) are skipped; len(words) when there is none."""
    i = 0
    for _ in range(8):
        while i < len(words) and _ASSIGN.match(words[i]):
            i += 1
        if i >= len(words) or _base(words[i]) not in WRAPPERS:
            return i
        base = _base(words[i])
        i += 1
        while i < len(words):
            w = words[i]
            if (
                _ASSIGN.match(w)
                or (base == "timeout" and _DURATION.match(w))
                or (base == "nice" and w.isdigit())
            ):
                i += 1
            elif w.startswith("-") and len(w) > 1:
                i += 1  # an option; it may take one word (`sudo -u root`, `nice -n 10`)
                nxt = _base(words[i]) if i < len(words) else "-"
                if (
                    not nxt.startswith("-")
                    and not _is_interpreter(nxt)
                    and nxt not in WRAPPERS
                    and nxt not in FETCHERS
                ):
                    i += 1
            else:
                break
    return i


def starts_with_sink(head: str) -> bool:
    """The segment starts with a shell or an interpreter, possibly behind wrapper commands."""
    words = head.lstrip("({ \t").split(None, 40)
    i = command_index(words)
    return i < len(words) and _is_interpreter(_base(words[i]))


def _segments(text: str) -> list[tuple[int, list[str]]]:
    """(line number, words) of each command segment, cut at `;`, `|`, `&`, `&&` and newlines
    outside quotes. `>&` and `&>` are redirections, not separators."""
    segs: list[tuple[int, list[str]]] = []
    words: list[str] = []
    cur: list[str] = []
    line = 0
    seg_line = 0
    q = ""

    def end_seg() -> None:
        if cur:
            words.append("".join(cur))
            cur.clear()
        if words:
            segs.append((seg_line, words[:]))
            words.clear()

    for i, ch in enumerate(text):
        if q:
            if ch == "\n":
                line += 1
            if ch == q:
                q = ""
            else:
                cur.append(ch)
        elif ch in "'\"":
            q = ch
        elif ch in ";|\n" or (ch == "&" and text[i - 1 : i] != ">" and text[i + 1 : i + 2] != ">"):
            end_seg()
            if ch == "\n":
                line += 1
            seg_line = line
        elif ch in " \t\r":
            if cur:
                words.append("".join(cur))
                cur.clear()
        else:
            if not words and not cur:
                seg_line = line
            cur.append(ch)
    end_seg()
    return segs


def _download_target(words: list[str], at: int) -> str | None:
    """The file a fetcher command saves to, or None when it writes to the pipe or stdout."""
    args = words[at + 1 :]
    prog = _base(words[at])
    target: str | None = None
    url: str | None = None
    k = 0
    while k < len(args):
        a = args[k]
        nxt = args[k + 1] if k + 1 < len(args) else ""
        if a in (">", ">>"):
            target = nxt
            k += 1
        elif a.startswith(">") and len(a) > 1:
            target = a.lstrip(">")
        elif a in ("-o", "--output") or a.lower() == "-outfile":
            target = nxt
            k += 1
        elif a.startswith("--output="):
            target = a.split("=", 1)[1]
        elif a.startswith("-o") and len(a) > 2 and prog in ("curl", "fetch"):
            target = a[2:]
        elif a == "-O" and prog in ("wget", "fetch"):
            target = nxt
            k += 1
        elif a.startswith("-"):
            pass
        else:
            url = a
        k += 1
    if target in ("-", "/dev/stdout", ""):
        target = None
    if target is None and url and (prog == "wget" or "-O" in args or "--remote-name" in args):
        target = url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1] or None
    return target


def _same_file(a: str, b: str) -> bool:
    a, b = a.removeprefix("./"), b.removeprefix("./")
    return a == b or a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]


def _only_parses(base: str, args: list[str]) -> bool:
    """`bash -n f` checks the syntax and runs nothing."""
    return base in SHELL_NAMES and any(
        a.startswith("-") and not a.startswith("--") and "n" in a[1:] and "c" not in a for a in args
    )


def download_then_run(text: str) -> list[int]:
    """Line numbers (0-based) of commands that run a file that an earlier command, on the same
    line or up to WINDOW lines before, saved from the network: `curl x > f; sh f`,
    `wget x -O f && bash f`, a download on one line and `sh f` on the next."""
    pending: dict[str, int] = {}
    hits: list[int] = []
    for line, words in _segments(text):
        i = command_index(words)
        if i >= len(words):
            continue
        base = _base(words[i])
        if base in FETCHERS:
            target = _download_target(words, i)
            if target and len(pending) < MAX_PENDING:
                pending[target] = line
            continue
        if not pending:
            continue
        if _is_interpreter(base) and base not in ("iex", "invoke-expression"):
            if _only_parses(base, words[i + 1 :]):
                continue
            ran = words[i + 1 :]
        elif words[i] in _SOURCE:
            ran = words[i + 1 :]
        else:
            ran = [words[i]]  # `./f`: the file itself is the program
        if any(
            line - at <= WINDOW and _same_file(w.lstrip("<"), f)
            for w in ran
            for f, at in pending.items()
        ):
            hits.append(line)
    return hits
