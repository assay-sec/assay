"""sqlmap as a detection-only DAST tool (sqlmap-dast, AD-188). Everything here is pure: the argv
and its allowlist, the choice of targets from the URLs ZAP exported, the parser of sqlmap's text
output, the findings and the PoC. sqlmap itself runs as a separate program in a container
(`assay.dynamic.sqlmap_stage`); this module never imports or copies any of its code (GPL-2.0)."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from assay import severity
from assay.model import Finding, Source, finding_id
from assay.tools.zap import EVIDENCE_MAX, url_path

NAME = "sqlmap"
RULE_ID = "sqlmap-sqli"
PINNED_VERSION = "1.10.11"  # the manifest and requirements file pin the same (a test checks)
PINNED_SERIES = (1, 10)  # the output format this parser was recorded against (sqlmap 1.10.11)
OUTPUT_DIR = "/tmp/assay-sqlmap"  # noqa: S108 (inside the container)
POC_OUTPUT_DIR = "/work/sqlmap-poc"  # the hunter's attack box
REQUEST_PATH = "/tmp/assay-request.txt"  # noqa: S108 (inside the container)
POC_HEADER_VALUE = "$ASSAY_SESSION_HEADER"
TIME_SEC = 5
TIMEOUT_S = 10
RETRIES = 1

# Detection only (decision 1): the closed set of flags an argv may hold. optparse also accepts a
# unique prefix of any option (`--dump-a`), so a denylist is not enough: `check_argv` accepts
# exactly these tokens and nothing else.
VALUE_FLAGS = frozenset(
    {
        "-u",
        "-r",
        "-p",
        "--data",
        "--level",
        "--risk",
        "--threads",
        "--time-sec",
        "--timeout",
        "--retries",
    }
)
BOOL_FLAGS = frozenset(
    {"--batch", "--flush-session", "--ignore-redirects", "--disable-coloring", "--force-ssl"}
)
ALLOWED_FLAGS = VALUE_FLAGS | BOOL_FLAGS | {"--output-dir"}
POC_ONLY_FLAGS = frozenset({"-H"})
FORBIDDEN_FLAGS = (
    "--dump",
    "--dump-all",
    "--os-shell",
    "--os-cmd",
    "--os-pwn",
    "--file-read",
    "--file-write",
    "--passwords",
    "--sql-shell",
    "--priv-esc",
    "--tables",
    "--columns",
    "--search",
    "--dbs",
    "--users",
    "--tamper",
    "--random-agent",
    "--crawl",
    "--forms",
    "--proxy",
    "-m",
    "-g",
)
# A name never starts with `-` (it would be read as an option): such a name is skipped and named.
_PARAM_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\[\]-]{0,63}$")


class ArgvRefused(ValueError):
    """An argv that is not the detection-only one. Nothing runs."""


@dataclass(frozen=True)
class Limits:
    level: int = 1
    risk: int = 1


@dataclass(frozen=True)
class Target:
    url: str  # an empty value already sent as `1`
    params: tuple[str, ...]  # exactly one name: each (path, parameter) is tested alone (AD-192)
    body: str = ""  # openapi-dast (AD-316): a POST body of placeholders; "" for a query target
    discovered: bool = False  # param-xss S2: found by `params` discovery, not in a ZAP URL

    @property
    def path(self) -> str:
        return url_path(self.url)

    def label(self) -> str:
        text = f"{self.path} ({','.join(self.params)})"
        return text + " discovered" if self.discovered else text


def _under(url: str, base_url: str) -> bool:
    """`url` is on the origin of `base_url` and under its path; no user info, no fragment."""
    try:
        u, b = urlsplit(url), urlsplit(base_url)
        port_u, port_b = u.port, b.port
    except ValueError:
        return False
    if u.scheme != b.scheme or u.hostname != b.hostname or port_u != port_b:
        return False
    if "@" in u.netloc or u.fragment:
        return False
    base_path = b.path.rstrip("/")
    return u.path == base_path or u.path.startswith(base_path + "/") or base_path == ""


def build_argv(
    target: Target, limits: Limits, *, session: bool = False, poc: bool = False
) -> list[str]:
    """The sqlmap argv of one target. `session`: the request (with the session header) is the file
    `REQUEST_PATH`, so no host argv holds the header. `poc`: the replay command for the attack box,
    which always names the URL and reads a session header from `$ASSAY_SESSION_HEADER`."""
    argv: list[str] = ["-u", target.url] if (poc or not session) else ["-r", REQUEST_PATH]
    if target.body:
        argv += ["--data", target.body]
    argv += ["-p", ",".join(target.params)]
    argv += ["--batch", "--level", str(limits.level), "--risk", str(limits.risk)]
    argv += ["--threads", "1", "--flush-session", "--ignore-redirects", "--disable-coloring"]
    if session and not poc and urlsplit(target.url).scheme == "https":
        argv.append("--force-ssl")  # `-r` loses the scheme; sqlmap -hh 1.10.11: "Force SSL/HTTPS"
    argv += ["--time-sec", str(TIME_SEC), "--timeout", str(TIMEOUT_S), "--retries", str(RETRIES)]
    if poc and session:
        argv += ["-H", POC_HEADER_VALUE]
    argv.append(f"--output-dir={POC_OUTPUT_DIR if poc else OUTPUT_DIR}")
    return argv


def check_argv(argv: list[str], base_url: str, *, target_url: str | None = None) -> None:
    """Raise `ArgvRefused` unless `argv` is exactly what `build_argv` can produce: only the
    allowlisted flags, as whole tokens, with in-range values, and a URL under `base_url`.
    `target_url` is the URL the `-r` request file was built from."""
    i = 0
    seen_url = False
    while i < len(argv):
        flag = argv[i]
        if flag.startswith("--output-dir="):
            if flag.split("=", 1)[1] not in (OUTPUT_DIR, POC_OUTPUT_DIR):
                raise ArgvRefused(f"--output-dir is fixed, got {flag}")
            i += 1
            continue
        if flag in BOOL_FLAGS:
            i += 1
            continue
        if flag in VALUE_FLAGS or flag in POC_ONLY_FLAGS:
            if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
                raise ArgvRefused(f"{flag} needs a value")
            _check_value(flag, argv[i + 1], base_url)
            seen_url = seen_url or flag in ("-u", "-r")
            i += 2
            continue
        raise ArgvRefused(f"flag not allowed: {flag}")
    if not seen_url:
        raise ArgvRefused("no target (-u or -r)")
    if "-r" in argv and (target_url is None or not _under(target_url, base_url)):
        raise ArgvRefused("the request file's URL is not under the run's base_url")


MAX_DATA = 2048
_FORM = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,64}=1(&[A-Za-z0-9_.\[\]-]{1,64}=1)*$")


def _placeholders(node: object, depth: int = 0) -> bool:
    if depth > 5:
        return False
    if isinstance(node, dict):
        return all(isinstance(k, str) and _placeholders(v, depth + 1) for k, v in node.items())
    if isinstance(node, list):
        return all(_placeholders(v, depth + 1) for v in node)
    return node == "1" or node is True or (node == 1 and not isinstance(node, bool))


def _placeholder_body(value: str) -> bool:
    """`--data` takes a JSON object or a form string whose every leaf is the placeholder `1`."""
    if not value or len(value) > MAX_DATA:
        return False
    if value.startswith("{"):
        try:
            data = json.loads(value)
        except ValueError:
            return False
        return isinstance(data, dict) and bool(data) and _placeholders(data)
    return bool(_FORM.match(value))


def _check_value(flag: str, value: str, base_url: str) -> None:
    ranges = {"--level": (1, 5), "--risk": (1, 3), "--threads": (1, 1)}
    if flag == "-u":
        if not _under(value, base_url):
            raise ArgvRefused(f"URL is not under the run's base_url: {value}")
    elif flag == "--data":
        if not _placeholder_body(value):
            raise ArgvRefused("--data holds more than placeholders (1) of an API body")
    elif flag == "-r":
        if value != REQUEST_PATH:
            raise ArgvRefused(f"-r is fixed, got {value}")
    elif flag == "-p":
        if not value or not all(_PARAM_NAME.match(p) for p in value.split(",")):
            raise ArgvRefused(f"-p holds a name that is not a plain parameter: {value}")
    elif flag in ranges:
        lo, hi = ranges[flag]
        if not value.isdigit() or not lo <= int(value) <= hi:
            raise ArgvRefused(f"{flag} must be {lo}-{hi}, got {value}")
    elif flag in ("--time-sec", "--timeout", "--retries"):
        fixed = {"--time-sec": TIME_SEC, "--timeout": TIMEOUT_S, "--retries": RETRIES}[flag]
        if value != str(fixed):
            raise ArgvRefused(f"{flag} is fixed at {fixed}, got {value}")
    elif flag == "-H" and value != POC_HEADER_VALUE:
        raise ArgvRefused("-H takes only the session placeholder")


# -- targets -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Selection:
    targets: list[Target]
    skipped: list[Target] = field(default_factory=list)  # over `max_targets`, named
    off_origin: int = 0  # URLs of another origin (counted, never tested)
    ignored: int = 0  # same origin, but no query parameter, or a fragment/user info
    unsafe: list[tuple[str, str]] = field(default_factory=list)  # (path, name) not plain: skipped
    duplicates: int = 0  # discovered (path, name) already a ZAP-found target (param-xss S2)


def _query_parts(query: str) -> list[tuple[str, str]]:
    parts = []
    for piece in query.split("&"):
        if not piece:
            continue
        name, _, value = piece.partition("=")
        parts.append((name, value))
    return parts


def discovered_target(base_url: str, path: str, name: str) -> Target | None:
    """`<origin><path>?<name>=1` for a name `params` accepted, only under `base_url`."""
    split = urlsplit(base_url)
    url = f"{split.scheme}://{split.netloc}{path}?{name}=1"
    if not _PARAM_NAME.match(name) or not path.startswith("/") or not _under(url, base_url):
        return None
    return Target(url, (name,), discovered=True)


def select_targets(
    zap_urls: str,
    base_url: str,
    max_targets: int,
    extra: list[tuple[str, str]] | None = None,
) -> Selection:
    """The GET query parameters of the URLs ZAP exported, only on the origin of `base_url`: one
    target per (path, parameter), each tested alone with its own `-p` (so sqlmap's "stop after the
    first injectable parameter" can never leave another parameter untested), sorted by that key,
    the first `max_targets` kept and the rest returned named (never silently dropped). A name that
    is not a plain parameter (it could start with `-`) is skipped and returned in `unsafe`.
    `extra` are the (path, name) pairs hidden-parameter discovery accepted (param-xss, AD-343):
    they come after the ZAP-found ones, sorted by path and name, under the same single cap; one
    that a ZAP URL already has is a `duplicate`, one outside `base_url` is never produced."""
    groups: dict[tuple[str, str], Target] = {}
    unsafe: set[tuple[str, str]] = set()
    off_origin = ignored = 0
    for raw in sorted({line.strip() for line in zap_urls.splitlines() if line.strip()}):
        if not _under_origin(raw, base_url):
            off_origin += 1
            continue
        if not _under(raw, base_url):
            ignored += 1
            continue
        split = urlsplit(raw)
        parts = _query_parts(split.query)
        if not parts:
            ignored += 1
            continue
        query = "&".join(f"{n}={v or '1'}" for n, v in parts)
        url = f"{split.scheme}://{split.netloc}{split.path}?{query}"
        for name in sorted({n for n, _ in parts}):
            if _PARAM_NAME.match(name):
                groups.setdefault((split.path, name), Target(url, (name,)))
            else:
                unsafe.add((split.path, name))
    ordered = [groups[k] for k in sorted(groups)]
    duplicates = 0
    for path, name in sorted(set(extra or [])):
        if (path, name) in groups:
            duplicates += 1
            continue
        found = discovered_target(base_url, path, name)
        if found is not None:
            ordered.append(found)
    return Selection(
        ordered[:max_targets],
        ordered[max_targets:],
        off_origin,
        ignored,
        sorted(unsafe),
        duplicates,
    )


def _under_origin(url: str, base_url: str) -> bool:
    try:
        u, b = urlsplit(url), urlsplit(base_url)
        return (u.scheme, u.hostname, u.port) == (b.scheme, b.hostname, b.port)
    except ValueError:
        return False


def request_file(target: Target, header: str) -> str:
    """The raw HTTP request `-r` reads, with the session header. Built from a checked URL."""
    split = urlsplit(target.url)
    path = split.path + (f"?{split.query}" if split.query else "")
    if target.body:
        ctype = (
            "application/json"
            if target.body.lstrip().startswith(("{", "["))
            else "application/x-www-form-urlencoded"
        )
        return (
            f"POST {path} HTTP/1.1\nHost: {split.netloc}\n{header}\n"
            f"Content-Type: {ctype}\nContent-Length: {len(target.body.encode())}\n"
            f"Accept: */*\n\n{target.body}"
        )
    return f"GET {path} HTTP/1.1\nHost: {split.netloc}\n{header}\nAccept: */*\n\n"


# -- parser ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Technique:
    type: str
    title: str
    payload: str


@dataclass(frozen=True)
class Point:
    parameter: str
    place: str  # GET, POST, Cookie, ...
    techniques: tuple[Technique, ...]


@dataclass(frozen=True)
class Parsed:
    verdict: str  # injectable | not_injectable | incomplete (not injectable, but run was starved)
    points: tuple[Point, ...] = ()
    dbms: str | None = None
    requests: int | None = None
    version: str | None = None
    problems: tuple[str, ...] = ()  # connection errors, throttling, WAF seen during the run


_BANNER = re.compile(r"\{(\d+)\.(\d+)(?:\.[\d.]+)?(?:[#.][0-9A-Za-z]+)?\}")
_STARTING = re.compile(r"^\[\*\] starting @", re.M)
_ENDING = re.compile(r"^\[\*\] ending @", re.M)
_BLOCK = re.compile(
    r"sqlmap identified the following injection point\(s\) with a total of (\d+) HTTP\(s\) "
    r"requests:\n---\n(.*?)\n---\n",
    re.S,
)
_NOT_INJECTABLE = re.compile(r"all tested parameters do not appear to be injectable")
_DBMS = re.compile(r"^back-end DBMS: (.+)$", re.M)
_PARAM_LINE = re.compile(r"^Parameter: (.+?) \((.+)\)$")
_BANNER_VERSION = re.compile(r"\{(\d+\.\d+(?:\.\d+)?[^}]*)\}")


def parse_output(text: str) -> Parsed:
    """The result of one sqlmap run. A text that is not a known sqlmap 1.10 run with a verdict
    (a connection error, an abort, a truncated run, another version) raises `ValueError`: it is
    never read as an empty, clean result."""
    banner = _BANNER.search(text or "")
    if banner is None:
        raise ValueError("unrecognised sqlmap output: no banner with a version")
    series = (int(banner.group(1)), int(banner.group(2)))
    if series != PINNED_SERIES:
        shown = _BANNER_VERSION.search(text)
        raise ValueError(
            f"unrecognised sqlmap output: version {shown.group(1) if shown else '?'}, "
            f"this parser reads {PINNED_SERIES[0]}.{PINNED_SERIES[1]}.x"
        )
    shown = _BANNER_VERSION.search(text)
    version = shown.group(1).split("#")[0] if shown else ""
    if not _STARTING.search(text) or not _ENDING.search(text):
        raise ValueError("unrecognised sqlmap output: the run has no start or end marker")
    block = _BLOCK.search(text)
    if block is not None:
        points = _points(block.group(2))
        if not points:
            raise ValueError("unrecognised sqlmap output: an injection block with no parameter")
        dbms = _DBMS.search(text)
        return Parsed("injectable", points, dbms.group(1).strip() if dbms else None,
                      int(block.group(1)), version, problems(text))  # fmt: skip
    if _NOT_INJECTABLE.search(text):
        seen = problems(text)
        # a run that lost connections, was throttled or hit a WAF before it said "not injectable"
        # was starved of answers: that verdict is not trusted (a false negative is the worst error)
        return Parsed("incomplete" if seen else "not_injectable", version=version, problems=seen)
    raise ValueError("unrecognised sqlmap output: no injection block and no verdict line")


_LOG_LEVEL = re.compile(r"^(?:\[\d\d:\d\d:\d\d\] )?\[(CRITICAL|ERROR)\] (.*)$")
_WAF = re.compile(
    r"possibility that the target \(or WAF/IPS\) is dropping|WAF/IPS identified", re.I
)
_HTTP_CODE = re.compile(r"^(\d{3}) \(.*\) - (\d+) times?$")
# a 500 is how an app answers a broken query (the committed real clean run has 39); these are not
THROTTLE_CODES = frozenset({401, 403, 407, 429})


def problems(text: str) -> tuple[str, ...]:
    """What the run saw that makes a "not injectable" answer unreliable: every `[CRITICAL]` or
    `[ERROR]` line but the verdict itself (connection timed out, unable to connect, ...), a WAF or
    dropped requests, and HTTP error codes that mean throttling, auth or an unavailable server
    (401, 403, 407, 429 and 5xx but 500). Repeated lines are counted once with their number."""
    counts: dict[str, int] = {}

    def add(label: str, n: int = 1) -> None:
        counts[label] = counts.get(label, 0) + n

    in_codes = False
    for line in text.splitlines():
        stripped = line.strip()
        if in_codes:
            code = _HTTP_CODE.match(stripped)
            if code:
                num = int(code.group(1))
                if num in THROTTLE_CODES or (num >= 500 and num != 500):
                    add(f"HTTP {num}", int(code.group(2)))
                continue
            in_codes = False
        if "HTTP error codes detected during run" in stripped:
            in_codes = True
            continue
        level = _LOG_LEVEL.match(stripped)
        if level and not _NOT_INJECTABLE.search(stripped):
            add(level.group(2).split(". ")[0][:80])
        elif _WAF.search(stripped):
            add("target or WAF/IPS dropping requests")
    return tuple(f"{label} (x{n})" if n > 1 else label for label, n in counts.items())


def _points(body: str) -> tuple[Point, ...]:
    points: list[Point] = []
    param: tuple[str, str] | None = None
    techniques: list[Technique] = []
    current: dict[str, str] = {}

    def close_technique() -> None:
        if {"Type", "Title", "Payload"} <= current.keys():
            techniques.append(Technique(current["Type"], current["Title"], current["Payload"]))
        current.clear()

    def close_param() -> None:
        close_technique()
        if param is not None and techniques:
            points.append(Point(param[0], param[1], tuple(techniques)))
        techniques.clear()

    for line in body.splitlines():
        stripped = line.strip()
        head = _PARAM_LINE.match(stripped)
        if head:
            close_param()
            param = (head.group(1), head.group(2))
        elif not stripped:
            close_technique()
        else:
            key, _, value = stripped.partition(": ")
            if key in ("Type", "Title", "Payload"):
                if key == "Type" and current:
                    close_technique()
                current[key] = value
    close_param()
    return tuple(points)


# -- findings ----------------------------------------------------------------------------------

DATA_TECHNIQUES = ("error-based", "UNION query")


def is_confirmed(point: Point) -> bool:
    """sqlmap lists a point only after its own checks. Error-based and UNION are answered by the
    database (not by a page that changes), and two techniques agree: those are `confirmed`.
    Boolean-based blind alone can be a page with dynamic content and time-based blind alone can be
    a slow or loaded target (AD-193): both are `needs_validation`."""
    types = {t.type for t in point.techniques}
    return bool(types & set(DATA_TECHNIQUES)) or len(types) >= 2


def evidence_text(point: Point, dbms: str | None) -> str:
    head = f"param {point.parameter} ({point.place})"
    if dbms:
        head += f"; DBMS {dbms}"
    body = "; ".join(f"{t.type}: {t.payload}" for t in point.techniques)
    return f"{head}; {body}"[:EVIDENCE_MAX]


def poc_path(finding: str) -> str:
    return f"dast/sqlmap/poc-{finding}.sh"


def poc_text(target: Target, limits: Limits, *, session: bool) -> str:
    argv = build_argv(target, limits, session=session, poc=True)
    words = []
    for token in argv:
        words.append('"$ASSAY_SESSION_HEADER"' if token == POC_HEADER_VALUE else shlex.quote(token))
    lines = [
        "#!/bin/sh",
        "# sqlmap detection only (no data is read). Run it inside the attack box",
        "# (assay-attack-box) on the run's internal network: it sends test requests to the target.",
    ]
    if session:
        lines.append(
            "# Export ASSAY_SESSION_HEADER='Name: value' first; the value is never stored."
        )
    lines.append("sqlmap " + " ".join(words))
    return "\n".join(lines) + "\n"


def to_findings(
    parsed: Parsed, target: Target, limits: Limits, *, session: bool = False
) -> tuple[list[Finding], dict[str, str]]:
    """The findings of one tested target and the PoC files (run-dir path -> text)."""
    findings: list[Finding] = []
    artifacts: dict[str, str] = {}
    path = target.path
    for point in parsed.points:
        method = "POST" if (target.body or point.place.upper() == "POST") else "GET"
        fid = finding_id("dast", [method, path, point.parameter, RULE_ID])
        sub = Target(target.url, (point.parameter,), body=target.body)
        where = poc_path(fid)
        artifacts[where] = poc_text(sub, limits, session=session)
        findings.append(
            Finding(
                id=fid,
                kind="dast",
                severity=severity.sqlmap(),
                state="confirmed" if is_confirmed(point) else "needs_validation",
                title="SQL injection (sqlmap)",
                rule_id=RULE_ID,
                sources=[Source(NAME, RULE_ID)],
                location={"method": method, "url": target.url, "param": point.parameter},
                cwe=["CWE-89"],
                evidence=evidence_text(point, parsed.dbms),
                poc={"path": where, "replayed": False},
            )
        )
    return findings, artifacts
