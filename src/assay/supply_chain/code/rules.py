"""Assay's own rules, all ecosystems (door 3, criterion 15). Rule data lives in this file only.

A `FileRule` looks at one file (`applies(path)`, `check(path, text_or_bytes)`) and returns
`Hit`s. `register_rules(ecosystems, rules)` adds a pack for some ecosystems (None: all); the
built-in pack below is for every ecosystem. Rule names start with `assay-`.

Bump `RULES_VERSION` when a rule's behaviour changes; adding or removing a rule already changes
`rules_version()`, and either re-analyses packages held in the cache (door 5)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from assay.runner import Runner
from assay.supply_chain.code.api import (
    AnalyzerResult,
    Job,
    Signal,
    register_analyzer,
)

RULES_VERSION = "2"  # S6 prefilters changed speed only: same hits, so the version stays
MAX_SCAN_BYTES = 2 * 1024 * 1024  # a file is read up to this size
MAX_BINARY_SIGNALS = 20  # per package: a vendored tree of binaries is one story, not 500 findings
EXCERPT_CHARS = 300


@dataclass(frozen=True)
class Hit:
    line: int | None
    message: str
    excerpt: str = ""


@dataclass(frozen=True)
class FileRule:
    name: str
    applies: Callable[[str], bool]  # on the path inside the package
    check: Callable[[str, bytes, bool], list[Hit]]  # (path, content, wheel) -> hits
    wants_content: bool = True  # False: the rule only needs the first bytes


# ---- rule data

CODE_EXTENSIONS = frozenset(
    (  # noqa: SIM905
        "js mjs cjs jsx ts tsx py pyi go rb rs java kt kts gradle swift m mm c h cc cpp hpp php "
        "cs sh bash zsh ps1 bat cmd dart lua pl podspec gemspec rake toml cfg ini"
    ).split()
)
CODE_BASENAMES = frozenset(
    {
        "package.json", "setup.py", "setup.cfg", "pyproject.toml", "Package.swift", "Podfile",
        "Gemfile", "Rakefile", "composer.json", "build.rs", "go.mod", "pubspec.yaml",
    }
)  # fmt: skip

# Trojan Source (CVE-2021-42574): bidirectional controls reorder code on screen
BIDI_CODEPOINTS = frozenset(
    [0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
)
# characters that render as nothing: zero-width, invisible operators, fillers, tag characters
INVISIBLE_CODEPOINTS = frozenset(
    [
        0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x200B, 0x2060, 0x2061, 0x2062,
        0x2063, 0x2064, 0x3164, 0xFFA0, 0xFEFF,
        *range(0xE0000, 0xE0080), *range(0xE0100, 0xE01F0),
    ]
)  # fmt: skip
VARIATION_SELECTORS = frozenset(range(0xFE00, 0xFE10))
VARIATION_RUN = 4  # four in a row hide data (an emoji carries one)


def _class(codepoints: Iterable[int]) -> re.Pattern[str]:
    return re.compile("[" + "".join(re.escape(chr(c)) for c in sorted(codepoints)) + "]")


# Prefilters (scan-speed S6): a file with none of these characters has no hit, so the per-line,
# per-character loop below runs only on the rare file that has one. Same codepoint sets as above.
BIDI_ANY = _class(BIDI_CODEPOINTS)
INVISIBLE_ANY = _class(INVISIBLE_CODEPOINTS | VARIATION_SELECTORS)

EXFIL_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "assay-exfil-discord-webhook",
        re.compile(
            r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+", re.I
        ),
        "Discord webhook URL (a common exfiltration channel)",
    ),
    (
        "assay-exfil-telegram-bot",
        re.compile(r"https?://api\.telegram\.org/bot\d+:[\w-]+", re.I),
        "Telegram bot API URL (a common exfiltration channel)",
    ),
    (
        "assay-exfil-paste-or-capture-host",
        re.compile(
            r"https?://(?:[\w-]+\.)*(?:pastebin\.com/raw|paste\.ee|hastebin\.com|ghostbin\.\w+|"
            r"transfer\.sh|webhook\.site|requestbin\.\w+|pipedream\.net|oast\.(?:pro|live|site|"
            r"online|fun|me)|interact\.sh|burpcollaborator\.net|ngrok(?:-free)?\.(?:io|app|dev)|"
            r"trycloudflare\.com)\b",
            re.I,
        ),
        "URL of a paste or request-capture host",
    ),
)
RAW_IP_URL = re.compile(r"https?://((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?:/|\b)")

# Obfuscation (criterion 15, door 3): generic rules, every ecosystem, so packages with no
# GuardDog coverage (Swift, CocoaPods, pub, Maven, ...) still get a look.
BLOB_MIN = 200  # characters of base64 or hex in one run
BASE64_BLOB = re.compile(rf"[A-Za-z0-9+/]{{{BLOB_MIN},}}={{0,2}}")
HEX_BLOB = re.compile(rf"(?:[0-9a-fA-F]{{2}}){{{BLOB_MIN // 2},}}")
DECODE_CALL = re.compile(
    r"atob\s*\(|b64decode|base64\.(?:decode|b64decode|urlsafe_b64decode)|Base64\.(?:decode|"
    r"getDecoder)|fromBase64|base64_decode|unhexlify|fromhex|from_hex|hex2bin|"
    r"Buffer\.from\([^)]*(?:base64|hex)|Convert\.FromBase64String|NSData\(base64Encoded|"
    r"Data\(base64Encoded|base64Decode|decodeBase64",
    re.I,
)
EXEC_SINK = re.compile(
    r"\beval\s*\(|\bexec(?:Sync|File)?\s*\(|new\s+Function\s*\(|\bFunction\s*\(|"
    r"\bcompile\s*\(|\bsystem\s*\(|popen|subprocess|child_process|spawn|"
    r"Runtime\.getRuntime|\bProcess\(|Process\.run|instance_eval|class_eval|\.run\s*\("
)
EVAL_OF_DECODED = re.compile(
    r"(?:\beval|\bexec|\bFunction|\bcompile|instance_eval|class_eval)\s*\(\s*"
    r"(?:[\w.]+\s*\(\s*)?(?:[^()]{0,60})?(?:atob|b64decode|base64_decode|unhexlify|fromhex|"
    r"decodeBase64|Base64\.decode|Buffer\.from\([^)]*(?:base64|hex)|zlib\.\w+|"
    r"String\.fromCharCode)",
    re.I,
)
HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
LONG_LINE = 10_000  # characters on one line of source
MINIFIED = (".min.js", ".min.mjs", ".min.cjs", ".min.css", ".map")  # long lines are normal there
BINARY_EXEMPT_PARTS = frozenset({"prebuilds", "prebuilt", "prebuild"})  # vendored native addons


# ---- the checks


def _ext(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def is_code(path: str) -> bool:
    return _ext(path) in CODE_EXTENSIONS or path.rsplit("/", 1)[-1] in CODE_BASENAMES


def _excerpt(lines: list[str], idx: int) -> str:
    return lines[idx][:EXCERPT_CHARS]


@lru_cache(maxsize=16)
def _text(content: bytes) -> str:
    """Decoded once per file: the rules of one file share the decoded text (scan-speed S6)."""
    return content.decode("utf-8", errors="replace")


def _decode(content: bytes) -> list[str]:
    return _text(content).splitlines()


@lru_cache(maxsize=16)
def _lower(content: bytes) -> str:
    return _text(content).lower()


def _may_contain(content: bytes, literals: tuple[str, ...]) -> bool:
    """False only when no literal can occur, so a regex that needs one of them cannot match.
    Exact for ASCII text; any other text answers True and lets the regex decide (case folding
    of non-ASCII letters, such as the Kelvin sign, would make a lowercase test unsafe)."""
    text = _text(content)
    if not text.isascii():
        return True
    low = _lower(content)
    return any(lit in low for lit in literals)


# Literals that every match of the rule's regex must contain (checked against the lowercase text)
DECODE_LITERALS = (
    "atob", "b64decode", "base64", "unhexlify", "fromhex", "from_hex", "hex2bin", "buffer.from",
)  # fmt: skip
EXEC_LITERALS = ("eval", "exec", "function", "compile")


def check_unicode(kind: str) -> Callable[[str, bytes, bool], list[Hit]]:
    prefilter = BIDI_ANY if kind == "bidi" else INVISIBLE_ANY

    def check(path: str, content: bytes, wheel: bool) -> list[Hit]:
        hits: list[Hit] = []
        text = _text(content)
        if text.isascii() or not prefilter.search(text):  # no such character in ASCII text
            return hits
        lines = _decode(content)
        for i, line in enumerate(lines):
            if not prefilter.search(line):
                continue
            found: list[int] = []
            run = 0
            for pos, ch in enumerate(line):
                cp = ord(ch)
                if kind == "bidi" and cp in BIDI_CODEPOINTS:
                    found.append(cp)
                elif kind == "invisible":
                    if cp in INVISIBLE_CODEPOINTS and not (cp == 0xFEFF and i == 0 and pos == 0):
                        found.append(cp)
                    if cp in VARIATION_SELECTORS:
                        run += 1
                        if run == VARIATION_RUN:
                            found.append(cp)
                    else:
                        run = 0
            if found:
                names = ", ".join(sorted({f"U+{c:04X}" for c in found}))
                what = "bidirectional control" if kind == "bidi" else "invisible"
                shown = line.encode("unicode_escape").decode("ascii")[:EXCERPT_CHARS]
                hits.append(Hit(i + 1, f"{what} Unicode in code ({names})", shown))
                break  # one signal per file and rule (the id has no line)
        return hits

    return check


def _is_private_or_reserved(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True  # 999.1.1.1: not an address
    return not ip.is_global


def check_exfil(rule: str, pattern: re.Pattern[str], message: str):
    def check(path: str, content: bytes, wheel: bool) -> list[Hit]:
        if not _may_contain(content, ("http",)) or not pattern.search(_text(content)):
            return []
        lines = _decode(content)
        for i, line in enumerate(lines):
            if pattern.search(line):
                return [Hit(i + 1, message, _excerpt(lines, i))]
        return []

    return check


def check_raw_ip(path: str, content: bytes, wheel: bool) -> list[Hit]:
    if not _may_contain(content, ("http",)) or not RAW_IP_URL.search(_text(content)):
        return []
    lines = _decode(content)
    for i, line in enumerate(lines):
        for m in RAW_IP_URL.finditer(line):
            if not _is_private_or_reserved(m.group(1)):
                return [
                    Hit(
                        i + 1,
                        f"URL with a raw public IP address ({m.group(1)})",
                        _excerpt(lines, i),
                    )
                ]
    return []


def check_encoded_blob_exec(path: str, content: bytes, wheel: bool) -> list[Hit]:
    """A long base64 or hex blob in a file that also decodes data and runs something."""
    if not _may_contain(content, DECODE_LITERALS):
        return []
    text = _text(content)
    if not DECODE_CALL.search(text) or not EXEC_SINK.search(text):
        return []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if BASE64_BLOB.search(line) or HEX_BLOB.search(line):
            shown = lines[i][:80] + ("..." if len(lines[i]) > 80 else "")
            return [
                Hit(i + 1, f"long encoded blob with a decode and an execute call ({path})", shown)
            ]
    return []


def check_eval_decoded(path: str, content: bytes, wheel: bool) -> list[Hit]:
    if not _may_contain(content, EXEC_LITERALS) or not _may_contain(
        content, (*DECODE_LITERALS, "zlib.", "string.fromcharcode")
    ):
        return []
    if not EVAL_OF_DECODED.search(_text(content)):
        return []
    lines = _decode(content)
    for i, line in enumerate(lines):
        if EVAL_OF_DECODED.search(line):
            return [Hit(i + 1, "eval/exec/Function applied to decoded data", _excerpt(lines, i))]
    return []


def check_hex_escapes(path: str, content: bytes, wheel: bool) -> list[Hit]:
    if not _may_contain(content, ("\\x",)) or not HEX_ESCAPES.search(_text(content)):
        return []
    lines = _decode(content)
    for i, line in enumerate(lines):
        if HEX_ESCAPES.search(line):
            return [Hit(i + 1, "long string made of \\x escapes", _excerpt(lines, i)[:80])]
    return []


def check_long_line(path: str, content: bytes, wheel: bool) -> list[Hit]:
    if path.lower().endswith(MINIFIED):
        return []
    lines = _decode(content)
    for i, line in enumerate(lines):
        if len(line) >= LONG_LINE:
            return [Hit(i + 1, f"a single source line of {len(line)} characters", line[:80])]
    return []


def binary_kind(head: bytes) -> str | None:
    """ELF, Mach-O (thin and fat) or PE, from the magic bytes only."""
    if head[:4] == b"\x7fELF":
        return "ELF"
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return "Mach-O"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        # a fat Mach-O stores a small architecture count; a Java class stores minor/major (>= 45)
        if int.from_bytes(head[4:8], "big") < 45:
            return "Mach-O"
        return None
    if head[:2] == b"MZ" and len(head) >= 0x40:
        offset = int.from_bytes(head[0x3C:0x40], "little")
        if offset + 4 <= len(head) and head[offset : offset + 4] == b"PE\x00\x00":
            return "PE"
    return None


def check_binary(path: str, content: bytes, wheel: bool) -> list[Hit]:
    if wheel or set(path.split("/")) & BINARY_EXEMPT_PARTS:
        return []
    kind = binary_kind(content[:4096])
    if kind is None:
        return []
    return [Hit(None, f"{kind} executable binary inside a source package", "")]


FILE_RULES: list[tuple[frozenset[str] | None, FileRule]] = []


def register_rules(ecosystems: Iterable[str] | None, rules: Iterable[FileRule]) -> None:
    eco = None if ecosystems is None else frozenset(ecosystems)
    for rule in rules:
        FILE_RULES[:] = [(e, r) for e, r in FILE_RULES if r.name != rule.name]
        FILE_RULES.append((eco, rule))


def rules_version() -> str:
    names = ",".join(sorted(r.name for _, r in FILE_RULES))
    return RULES_VERSION + "-" + hashlib.sha256(names.encode()).hexdigest()[:8]


register_rules(
    None,
    [
        FileRule("assay-bidi-unicode", is_code, check_unicode("bidi")),
        FileRule("assay-invisible-unicode", is_code, check_unicode("invisible")),
        *(
            FileRule(name, is_code, check_exfil(name, pat, msg))
            for name, pat, msg in EXFIL_PATTERNS
        ),
        FileRule("assay-raw-ip-url", is_code, check_raw_ip),
        FileRule("assay-encoded-blob-exec", is_code, check_encoded_blob_exec),
        # PHP has its own, finer rule in `code/php.py` (assay-composer-obfuscated-php)
        FileRule(
            "assay-eval-decoded",
            lambda p: is_code(p) and not p.lower().endswith(".php"),
            check_eval_decoded,
        ),
        FileRule("assay-hex-escape-string", is_code, check_hex_escapes),
        FileRule("assay-long-line", is_code, check_long_line),
        FileRule("assay-executable-binary", lambda p: True, check_binary, wants_content=False),
    ],
)


SignalTuple = tuple[str, str, int | None, str, str]  # rule, file, line, message, excerpt


def scan_files(root: str, files: Sequence[str], ecosystem: str, wheel: bool) -> list[SignalTuple]:
    """Every registered `FileRule` over the extracted `files` of one package, as plain tuples.

    Pure and picklable on purpose (scan-speed-3 S1): a worker process runs it with only these
    arguments, so the pure-Python rule work does not hold the interpreter lock of the stage."""
    rules = [r for eco, r in FILE_RULES if eco is None or ecosystem in eco]
    signals: list[SignalTuple] = []
    binaries = 0
    base = Path(root)
    for rel in files:
        matching = [r for r in rules if r.applies(rel)]
        if not matching:
            continue
        read_limit = MAX_SCAN_BYTES if any(r.wants_content for r in matching) else 4096
        try:
            with open(base / rel, "rb") as fh:
                content = fh.read(read_limit)
        except OSError:
            continue
        for rule in matching:
            for hit in rule.check(rel, content, wheel):
                if rule.name == "assay-executable-binary":
                    binaries += 1
                    if binaries > MAX_BINARY_SIGNALS:
                        continue
                signals.append((rule.name, rel, hit.line, hit.message, hit.excerpt))
    return signals


def to_signals(rows: Iterable[SignalTuple]) -> list[Signal]:
    return [Signal(rule, rel, line, message, excerpt) for rule, rel, line, message, excerpt in rows]


class AssayRules:
    """The analyzer that runs every registered `FileRule` over the extracted files."""

    name = "assay-rules"
    pooled = True  # the stage may run `scan_files` in its process pool (`code.pool`)

    def applies(self, ecosystem: str) -> bool:
        return True

    def version(self, runner: Runner) -> str:
        return rules_version()

    def analyze_pooled(self, job: Job, pool) -> AnalyzerResult:
        rows = pool.scan(str(job.root), job.files, job.dep.ecosystem, job.wheel)
        return AnalyzerResult(to_signals(rows))

    def analyze(self, job: Job) -> AnalyzerResult:
        rows = scan_files(str(job.root), job.files, job.dep.ecosystem, job.wheel)
        return AnalyzerResult(to_signals(rows))


register_analyzer(AssayRules())
