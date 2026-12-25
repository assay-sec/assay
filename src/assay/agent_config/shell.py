"""Small pure checks on shell text and URLs. No nested quantifiers and every gap is bounded, so a
hostile line costs a linear scan (AD-205)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from assay.agent_config import shellnorm
from assay.noise.facts import has_real_format, is_placeholder, shannon
from assay.supply_chain.code.rules import EXFIL_PATTERNS

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"})
SHELL_FLAGS = frozenset({"-c", "-lc", "-ic", "-cl", "/c", "-command", "-encodedcommand"})
_PS_FETCH = r"iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile"
_FETCH = re.compile(
    rf"\b(?:curl|wget)\b|(?<!git )\bfetch\s+(?:-[A-Za-z]|https?://|ftp://)|\bbase64\s+(?:-d|-D|--decode)\b|\b(?i:{_PS_FETCH})\b"
)
_PS_INLINE = re.compile(r"\s*(?:iex|invoke-expression)\b", re.IGNORECASE)
# `sh -c "$(curl ...)"`, `eval $(curl ...)`, `iex $(irm ...)`: a command substitution fed to a
# shell as its program
_RUNS_ARG = re.compile(
    r"\b(?:(?:ba|z|da|k|a|fi|c|tc)?sh\s+(?:-c\s+)?|eval\s+|iex\s+|invoke-expression\s+)$", re.I
)
_SUBST_FETCH = re.compile(r"\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I)
_SUBST_AT_START = re.compile(
    r"\s*(?:\$\(|`)\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I
)
# the text of `sh -c '<here>'` or `eval '<here>'` is a command line the inner shell runs
_SHELL_C = re.compile(r"(?:^|[\s;&|(/])(?:(?:ba|z|da|k|a|fi|c|tc)?sh\s+(?:-\w+\s+)*-\w*c|eval)\s*$")
# a quoted span after one of these is text being printed, not a command that runs
_PRINTING = re.compile(
    r"(?:^|[\s;&|(])(?:echo|printf|print|puts|console\.log|logger)\s*\(?(?:\s+-\S+)*\s*$"
)
_GROUP_EDGE = re.compile(r"\s*(\{(?=\s)|\})")
_PRINTS_FIRST = re.compile(r"\s*(?:echo|printf|print|puts|console\.log|logger)\b")
_TRIGGER = re.compile(rf"curl|wget|fetch|base64|{_PS_FETCH}", re.IGNORECASE)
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
            hit = (fetched and shellnorm.starts_with_sink(head)) or (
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
    return pipe_to_shell_detail(text)[0]


def pipe_to_shell_detail(text: str) -> tuple[bool, tuple[str, ...]]:
    """`pipe_to_shell` and the notes of the normaliser (a line too long to normalise in full)."""
    norm = shellnorm.normalise(text)
    if _TRIGGER.search(norm.text) is None:
        return False, norm.notes  # every form needs one of them: skip the walk for plain text
    hit = _scan(norm.text, 0, [BUDGET_FACTOR * len(norm.text) + 1024])
    return hit or bool(shellnorm.download_then_run(norm.text)), norm.notes


NETWORK_COMMANDS = re.compile(r"(?:^|[\s;&|(])(?:curl|wget|nc|ncat|scp|ssh|ftp|sftp|telnet)\s")

ROOTS = frozenset(
    {"/", "~", "$HOME", "${HOME}", "${userHome}", "%USERPROFILE%", "C:\\", "C:/", "c:\\", "c:/"}
)
_DANGEROUS_EXACT = frozenset(
    {
        "--no-sandbox",
        "--disable-sandbox",
        "--privileged",
        "--insecure",
        "--allow-all",
        "--allow-run",
        "--allow-write",
        "--allow-net",
        "--allow-env",
        "--allow-ffi",
        "--allow-sys",
        "--allow-read",
        "--network=host",
        "--net=host",
        "--pid=host",
    }
)
_DANGEROUS_PREFIX = ("--dangerously", "--unsafe", "--cap-add=", "--allow-run=", "--allow-write=")
_ENV_REFERENCE = re.compile(
    r"\$\{[^}\n]{1,100}\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%"
)
_CREDENTIAL_KEY = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|secret|token|credentials?|authorization|auth|"
    r"api_?key|access_?key|private_?key|secret_?key)(?:_|$)"
)
_NOT_SECRET = frozenset({"true", "false", "none", "null", "oauth", "bearer", "basic", "enabled"})
# a key ending in one of these names a place, a mode or a name, not a secret (`TOKEN_PATH`)
_NOT_SECRET_SUFFIX = frozenset(
    {"path", "mode", "file", "type", "url", "uri", "dir", "directory", "name", "id", "endpoint"}
    | {"host", "method", "scope", "region", "version", "format"}
)
_USERINFO = re.compile(r"\b[a-z][a-z0-9+.-]{0,30}://[^\s/:@\"']{1,100}:([^\s/@\"']{3,200})@")
_FILE_NAME = re.compile(
    r"^[\w.-]+\.(?:json|ya?ml|txt|pem|key|crt|cer|env|conf|cfg|ini|toml|log|sock|db|p12|pfx|jks)$",
    re.IGNORECASE,
)
_ENUM_SEGMENT = re.compile(r"[a-z]+\d{0,2}")
MIN_SECRET_ENTROPY = 3.0
MIN_SECRET_LENGTH = 8


def has_network_command(text: str) -> bool:
    return NETWORK_COMMANDS.search(text) is not None


def dangerous_flag(arg: str) -> bool:
    return arg in _DANGEROUS_EXACT or arg.startswith(_DANGEROUS_PREFIX)


def is_shell_wrapper(command: str, args: list[str]) -> bool:
    name = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    name = name.removesuffix(".exe")
    if name in SHELLS and any(a.lower() in SHELL_FLAGS for a in args):
        return True
    return any(re.search(r"(?:^|[\s;&|(])eval\s", a) for a in args)


def is_reference(value: str) -> bool:
    return _ENV_REFERENCE.search(value) is not None


def credential_key(key: str) -> bool:
    normal = re.sub(r"[^a-z0-9]+", "_", re.sub(r"([a-z])([A-Z])", r"\1_\2", key).lower())
    if normal.rsplit("_", 1)[-1] in _NOT_SECRET_SUFFIX:
        return False
    return _CREDENTIAL_KEY.search(normal) is not None


def _enum_like(text: str) -> bool:
    """`oauth2-device`, `read-only`: lowercase words joined by `-` or `_`, a value of a setting."""
    if len(text) > 40 or text != text.lower():
        return False
    parts = re.split(r"[-_]", text)
    return len(parts) > 1 and all(_ENUM_SEGMENT.fullmatch(p) for p in parts)


def _secret_shaped(text: str) -> bool:
    """A value that looks like a credential and not like a path, a file name or a setting."""
    if len(text) < MIN_SECRET_LENGTH or re.search(r"\s", text):
        return False
    if text.startswith(("http://", "https://", "/", "./", "../", "~", "<", ".")):
        return False
    if re.fullmatch(r"[A-Za-z]{1,13}", text):  # one short word is a setting, not a secret
        return False
    if _FILE_NAME.match(text) or _enum_like(text) or is_placeholder(text):
        return False
    return shannon(text) >= MIN_SECRET_ENTROPY


def literal_credential(key: str, value: object) -> str | None:
    """The literal credential held by `key: value` (the string to register with the Redactor), or
    None. A `${VAR}` reference, a placeholder, a short or non-credential value never counts
    (AD-203). The caller never writes the returned value anywhere."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    for prefix in ("Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "):
        if text.startswith(prefix):
            text = text[len(prefix) :].strip()
            break
    user = _USERINFO.search(text)  # scheme://user:password@host in any value
    if user and not is_reference(user.group(1)):
        return user.group(1)
    if len(text) < MIN_SECRET_LENGTH or text.lower() in _NOT_SECRET:
        return None
    if has_real_format(text) and not _strict_placeholder(text):
        return text
    if is_reference(text) or not credential_key(key):
        return None
    return text if _secret_shaped(text) else None


def _strict_placeholder(text: str) -> bool:
    low = text.lower()
    return any(m in low for m in ("example", "changeme", "xxxx", "your_", "your-", "dummy"))


@dataclass(frozen=True)
class UrlInfo:
    shown: str  # scheme://host[:port]/path, never userinfo, query or fragment
    scheme: str
    host: str
    secrets: tuple[str, ...]  # literal credentials found in the userinfo or the query
    valid: bool = True


def parse_url(url: str) -> UrlInfo:
    if len(url) > 2000:
        url = url[:2000]
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return UrlInfo("", "", "", (), False)
    secrets: list[str] = []
    if parts.password and not is_reference(parts.password) and len(parts.password) >= 3:
        secrets.append(parts.password)
    for pair in parts.query.split("&")[:50]:
        key, _, value = pair.partition("=")
        found = literal_credential(key, value)
        if found:
            secrets.append(found)
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc += f":{port}"
    shown = f"{parts.scheme}://{netloc}{parts.path}" if parts.scheme else ""
    return UrlInfo(shown, parts.scheme.lower(), host.lower(), tuple(secrets))


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def capture_host(url: str) -> bool:
    return any(pattern.search(url) for _name, pattern, _msg in EXFIL_PATTERNS)
