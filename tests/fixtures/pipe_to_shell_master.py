# FROZEN COPY of `pipe_to_shell` as it was on origin/master (before the shellnorm change of PR 113).
# It is the oracle of tests/test_shell_evasions.py::test_differential_no_regression: everything
# this function flagged must still be flagged. Do not edit it and do not import it from src/.
"""Small pure checks on shell text and URLs. No nested quantifiers and every gap is bounded, so a
hostile line costs a linear scan (AD-205)."""

from __future__ import annotations

import re

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"})
SHELL_FLAGS = frozenset({"-c", "-lc", "-ic", "-cl", "/c", "-command", "-encodedcommand"})
_PATH = r"(?:/(?:usr/)?(?:local/)?bin/)?"
_SHN = rf"{_PATH}(?:ba|z|da|k|a)?sh\b"
_WRAPPERS = r"(?:sudo|env|nohup|exec|command|busybox|xargs|doas)"
_ASSIGN = r"(?:[A-Za-z_]\w*=\S*\s+)"
# `sudo -u root sh`: a flag may take one word
_WRAP = rf"(?:{_PATH}{_WRAPPERS}\s+(?:-\S+\s+(?:\w+\s+)?|\w+=\S+\s+){{0,3}}){{0,3}}"
# a shell, or an interpreter that runs what it is fed, possibly behind env, sudo or xargs; or
# PowerShell's `iex`
_SINK = (
    rf"{_ASSIGN}{{0,3}}{_WRAP}(?:{_SHN}|{_PATH}(?:python3?|node|perl|ruby|php)\b|"
    r"(?i:iex|invoke-expression)\b)"
)
_PS_FETCH = r"iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile"
_FETCH = re.compile(rf"\b(?:curl|wget)\b|\bbase64\s+(?:-d|-D|--decode)\b|\b(?i:{_PS_FETCH})\b")
_SINK_FIRST = re.compile(rf"\s*(?:[({{]\s*)?{_SINK}")
_PS_INLINE = re.compile(r"\s*(?:iex|invoke-expression)\b", re.IGNORECASE)
# `sh -c "$(curl ...)"`, `eval $(curl ...)`, `iex $(irm ...)`: a command substitution fed to a
# shell as its program
_RUNS_ARG = re.compile(
    r"\b(?:(?:ba|z|da|k)?sh\s+(?:-c\s+)?|eval\s+|iex\s+|invoke-expression\s+)$", re.I
)
_SUBST_FETCH = re.compile(r"\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I)
_SUBST_AT_START = re.compile(
    r"\s*(?:\$\(|`)\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I
)
# the text of `sh -c '<here>'` or `eval '<here>'` is a command line the inner shell runs
_SHELL_C = re.compile(r"(?:^|[\s;&|(/])(?:(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-\w*c|eval)\s*$")
# a quoted span after one of these is text being printed, not a command that runs
_PRINTING = re.compile(
    r"(?:^|[\s;&|(])(?:echo|printf|print|puts|console\.log|logger)\s*\(?(?:\s+-\S+)*\s*$"
)
_GROUP_EDGE = re.compile(r"\s*(\{(?=\s)|\})")
_PRINTS_FIRST = re.compile(r"\s*(?:echo|printf|print|puts|console\.log|logger)\b")
_TRIGGER = re.compile(rf"curl|wget|base64|{_PS_FETCH}", re.IGNORECASE)
# the next character that changes what the scan does: a quote, an escape, a separator, a pipe,
# a backtick, or the start of a command or process substitution
_SPECIAL = re.compile(r"""['"\\;&|\n`]|\$\(|[<>]\(""")
# a quoted text can only hold a pipe-to-shell if it has one of these: a pipe, a substitution, a
# backtick or PowerShell's `iex`; most quotes have none and are skipped without a rescan
_ACTIVE = re.compile(r"[|`]|[$<>]\(|iex|invoke-expression", re.IGNORECASE)
_DQ_PLAIN = re.compile(r"[\\$`]")
_DQ_SPECIAL = re.compile(r'["\\$`]')
_PAREN_SPECIAL = re.compile(r"""['"\\()`]""")
_WORD_PLAIN = re.compile(r"""[^\s'"\\;&|()<>`]+""")
_BACKTICK = re.compile(r"[`\\]")
MAX_NESTING = 16  # quotes inside substitutions inside quotes: past this, assume the worst
HEAD = 4096  # the start of a segment is all the sink and printing checks look at
TAIL = 100  # and the end of what precedes a quote
BUDGET_FACTOR = 4  # characters rescanned inside quotes, at most this many times the input


def _dquote(text: str, pos: int) -> tuple[int, list[tuple[int, int]]]:
    """From just after an opening `"`: the index of its closing quote (len(text) when it never
    closes) and the (start, end) of each `$( )` or backtick substitution directly in it. Bash
    nests quotes inside `$( )`: `"$(curl "$U" | sh)"` is one string. One linear walk; past
    MAX_NESTING levels the rest of the text is taken as the string."""
    n = len(text)
    close = text.find('"', pos)
    if _DQ_PLAIN.search(text, pos, n if close < 0 else close) is None:
        return (n if close < 0 else close), []  # the usual string: no substitution, no escape
    stack = ["D"]
    subs: list[tuple[int, int]] = []
    start = 0
    i = pos
    while i < n:
        mode = stack[-1]
        if mode == "D":
            m = _DQ_SPECIAL.search(text, i)
            if m is None:
                break
            i, ch = m.end(), m.group()
            if ch == '"':
                stack.pop()
                if not stack:
                    return m.start(), subs
            elif ch == "\\":
                i += 1
            elif ch == "`" or (ch == "$" and text.startswith("(", i)):
                if len(stack) == 1:
                    start = i + (1 if ch == "$" else 0)
                stack.append("B" if ch == "`" else "P")
                i += 1 if ch == "$" else 0
        elif mode == "B":
            m = _BACKTICK.search(text, i)
            if m is None:
                break
            i = m.end()
            if m.group() == "\\":
                i += 1
            else:
                stack.pop()
                if len(stack) == 1:
                    subs.append((start, m.start()))
        else:
            m = _PAREN_SPECIAL.search(text, i)
            if m is None:
                break
            i, ch = m.end(), m.group()
            if ch == "'":
                end = text.find("'", i)
                i = n if end < 0 else end + 1
            elif ch == "\\":
                i += 1
            elif ch == '"':
                stack.append("D")
            elif ch == "`":
                stack.append("B")
            elif ch == "(":
                stack.append("P")
            else:
                stack.pop()
                if len(stack) == 1:
                    subs.append((start, m.start()))
        if len(stack) > MAX_NESTING:
            if len(stack) > 1 and start <= n:
                subs.append((start, n))
            return n, subs
    if len(stack) > 1:
        subs.append((start, n))
    return n, subs


_PRINT_WORDS = ("echo", "printf", "print", "puts", "console.log", "logger")


def _runs_program(before: str) -> bool:
    """`before` ends with `sh -c` or `eval`: the quoted word after it is a program that runs."""
    stripped = before.rstrip()
    return stripped.endswith(("c", "eval")) and _SHELL_C.search(stripped) is not None


def _word(text: str, pos: int) -> tuple[str, int]:
    """The word that starts at `pos` with a quote, quotes removed and the parts joined as bash
    joins them (`"curl "$U" | sh"` is one argument), and the index after it. Linear."""
    parts: list[str] = []
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "'":
            end = text.find("'", pos + 1)
            end = n if end < 0 else end
            parts.append(text[pos + 1 : end])
            pos = end + 1
        elif ch == '"':
            end, _subs = _dquote(text, pos + 1)
            parts.append(text[pos + 1 : end])
            pos = end + 1
        elif ch == "\\" and pos + 1 < n:
            parts.append(text[pos + 1])
            pos += 2
        else:
            m = _WORD_PLAIN.match(text, pos)
            if m is None:
                break
            parts.append(m.group())
            pos = m.end()
    return "".join(parts), pos


def _scan(text: str, depth: int, budget: list[int], command: bool = False) -> bool:
    """One linear walk over `text`, cut into shell segments at `;`, `&`, `&&`, `||`, a newline,
    `$(`, `<(`, `>(` and backticks (a quoted span never cuts one; a quoted span that runs is
    scanned again as its own text, and the characters scanned again are bounded by `budget`). A
    `|` joins two segments into one pipeline: a fetch (or a decode) anywhere in it followed by a
    segment that starts with a shell or an interpreter is a pipe-to-shell. Only the start and the
    last TAIL characters of a segment are kept, so no step costs more than its own piece of text.
    `command`: the text is the program of `sh -c`, so a substitution that starts a segment runs."""
    if depth > MAX_NESTING:
        return True
    head = ""  # the first HEAD characters of the current segment, quotes shown as \0
    tail = ""  # its last TAIL characters
    seglen = 0
    seg_fetch = False  # the segment downloads or decodes
    fetched = False  # an earlier segment of this pipeline downloads or decodes
    in_tick = False  # inside a backtick substitution: its closing tick does not end the segment

    groups: list[bool] = []  # one per open `{ ...; }` group: did it fetch?

    def close(pipe_follows: bool) -> bool:
        nonlocal head, tail, seglen, seg_fetch, fetched
        hit = False
        if seglen:
            hit = (fetched and _SINK_FIRST.match(head) is not None) or (
                seg_fetch and _PS_INLINE.match(head) is not None
            )
            edge = _GROUP_EDGE.match(head)
            grouped = False
            if (
                edge is not None and edge.group(1) == "}"
            ):  # `{ curl x ; } | sh`: the group's output is piped
                grouped = bool(groups) and groups.pop()
            elif edge is not None:
                groups.append(seg_fetch)
            elif groups:
                groups[-1] = groups[-1] or seg_fetch
            fetched = pipe_follows and (fetched or seg_fetch or grouped)
            head, tail, seglen, seg_fetch = "", "", 0, False
        else:
            fetched = pipe_follows and fetched
        return hit

    pos, n = 0, len(text)
    while pos < n:
        m = _SPECIAL.search(text, pos)
        end = n if m is None else m.start()
        if end > pos:  # the plain text up to the next special character
            if not seg_fetch and _FETCH.search(text, pos, end):
                seg_fetch = True
            if len(head) < HEAD:
                head += text[pos : min(end, pos + HEAD - len(head))]
            tail = (tail + text[max(pos, end - TAIL) : end])[-TAIL:]
            seglen += end - pos
        if m is None:
            break
        tok = m.group()
        pos = m.end()
        if tok == "\\":
            if pos < n:  # the escaped character is not special (`\sh` is `sh`)
                if not seg_fetch and _FETCH.match(text, pos):
                    seg_fetch = True  # `\curl x | sh`: the escape does not hide the command
                ch = " " if text[pos] == "\n" else text[pos]
                if len(head) < HEAD:
                    head += ch
                tail = (tail + ch)[-TAIL:]
                seglen += 1
                pos += 1
        elif tok in ("'", '"'):
            if _runs_program(tail):  # `sh -c "curl "$U" | sh"`: one program, in parts
                payload, pos = _word(text, pos - 1)
                budget[0] -= len(payload)
                if not seg_fetch and _FETCH.search(payload):
                    seg_fetch = (
                        True  # `sh -c 'curl u' | sh`, `eval "curl x" | sh`: it prints a fetch
                    )
                if _ACTIVE.search(payload) and (
                    budget[0] < 0 or _scan(payload, depth + 1, budget, command=True)
                ):
                    return True
                if len(head) < HEAD:
                    head += "\0"
                tail = (tail + "\0")[-TAIL:]
                seglen += 1
                continue
            subs: list[tuple[int, int]] = []
            if tok == "'":
                end = text.find("'", pos)
                end = n if end < 0 else end
            else:
                end, subs = _dquote(text, pos)
            content, pos = text[pos:end], end + 1
            if _TRIGGER.search(content) and _ACTIVE.search(content):
                before = tail if seglen <= TAIL else "\0" + tail
                before = tail if seglen <= TAIL else "\0" + tail
                printing = _PRINTS_FIRST.match(head) or (
                    any(w in before for w in _PRINT_WORDS) and _PRINTING.search(before.rstrip())
                )
                if tok == '"':
                    if _RUNS_ARG.search(before) and _SUBST_AT_START.match(content):
                        return True
                    if any(_FETCH.search(text, s, e) for s, e in subs):
                        seg_fetch = True  # `echo "$(curl x)" | sh`
                if not printing:
                    budget[0] -= len(content)
                    if budget[0] < 0 or _scan(
                        content,
                        depth + 1,
                        budget,
                        command=_runs_program(tail),
                    ):
                        return True
                else:
                    for s, e in subs:
                        budget[0] -= e - s
                        if budget[0] < 0 or _scan(text[s:e], depth + 1, budget):
                            return True
            if len(head) < HEAD:
                head += "\0"
            tail = (tail + "\0")[-TAIL:]
            seglen += 1
        elif tok == "|":
            if text.startswith("|", pos):  # `||`
                pos += 1
                if close(False):
                    return True
            else:
                if text.startswith("&", pos):  # `|&`
                    pos += 1
                while pos < n and text[pos] in " \t\n":  # a newline after `|` continues it
                    pos += 1
                if close(True):
                    return True
        elif tok == ">(":  # `curl x | tee >(sh)`: the pipeline goes on into the substitution
            if close(True):
                return True
        elif tok == "`" and in_tick:
            in_tick = False  # like `)`: `echo `curl x` | sh` pipes the substitution's output
        elif tok in ("$(", "<(", "`"):
            in_tick = tok == "`"
            if _SUBST_FETCH.match(text, pos):
                before = tail if seglen <= TAIL else "\0" + tail
                if tok == "<(" or _RUNS_ARG.search(before) or (command and not head.strip()):
                    return True
            if close(False):
                return True
        else:  # `;`, `&`, a newline
            if tok == "&" and text.startswith("&", pos):
                pos += 1
            if close(False):
                return True
    return close(False)


def pipe_to_shell(text: str) -> bool:
    """A download or decode piped into a shell or an interpreter. `echo 'curl x | sh'` is text
    being printed and does not count; `bash -c "curl x | sh"` runs and does, and so does a real
    one that follows any number of look-alikes (no match cap: one linear walk, see `_scan`)."""
    if _TRIGGER.search(text) is None:
        return False  # every form needs one of them: skip the walk for plain text
    return _scan(text, 0, [BUDGET_FACTOR * len(text) + 1024])
