"""dalfox as a detection-only XSS check (param-xss S3, AD-344, AD-345). Everything here is pure:
the argv and its closed allowlist, the choice of targets (the same pairs as sqlmap's), the parser
of dalfox's JSON, the findings and the PoC. dalfox itself (MIT) runs as a separate program in a
container (`assay.dynamic.dalfox_stage`); the flags below were read from the dalfox v3.3.0 source
and docs (`tests/fixtures/dalfox/flags.txt`), never invented."""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, urlsplit

from assay import severity
from assay.config import DalfoxConfig
from assay.model import Finding, Source, finding_id
from assay.tools import sqlmap as sm
from assay.tools.sqlmap import ArgvRefused, Selection, Target
from assay.tools.zap import EVIDENCE_MAX

NAME = "dalfox"
RULE_ID = "dalfox-xss"
PINNED_VERSION = "3.3.0"  # the manifest pins the same (a test checks)
BINARY_PATH = "/opt/dalfox"  # inside the container: the verified binary on a read-only volume
REQUEST_PATH = "/opt/assay-request.txt"  # a raw HTTP request carrying the session header
POC_HEADER_VALUE = sm.POC_HEADER_VALUE
TIMEOUT_S = 10
WORKERS = 5
DELAY_MS = 100
RETRIES = 0
LEVELS = {"V": "verified", "R": "reflected"}  # `A` (AST, DOM) and `I` (info) are not XSS here

# The closed allowlist (door 3). Flags are whole tokens: dalfox's clap accepts abbreviations of
# nothing here, but `--timeout=10` and `--blind-o` are refused all the same.
VALUE_FLAGS = frozenset(
    {"-i", "-f", "-p", "--timeout", "--scan-timeout", "--workers", "--delay", "--retries"}
)
BOOL_FLAGS = frozenset(
    {"-S", "--no-color", "--skip-mining", "--skip-waf-probe", "--skip-ast-analysis"}
)
ALLOWED_FLAGS = VALUE_FLAGS | BOOL_FLAGS
FORBIDDEN_FLAGS = (
    "-b", "--blind", "--blind-oob", "--blind-oob-secret", "--blind-oob-wait",
    "--custom-blind-xss-payload", "--remote-payloads", "--remote-wordlists", "--proxy",
    "--config", "--custom-payload", "--only-custom-payload", "-W", "--mining-dict-word",
    "--analyze-external-js", "--sxss", "--sxss-url", "-d", "--data", "-X", "--method", "-H",
    "--headers", "--cookies", "--cookie-from-raw", "-F", "--follow-redirects", "--include-all",
    "--include-request", "--include-response", "--deep-scan",
)  # fmt: skip


def build_argv(target: Target, cfg: DalfoxConfig, *, session: bool = False) -> list[str]:
    """The dalfox argv of one target. With a session the target is the request file on the
    volume (`-i raw-http`), so no host argv holds the header."""
    (name,) = target.params
    argv = ["scan", "-i", "raw-http" if session else "url", "-f", "json", "-S", "--no-color"]
    argv += ["-p", f"{name}:query", "--skip-mining", "--skip-waf-probe", "--skip-ast-analysis"]
    argv += ["--timeout", str(TIMEOUT_S), "--scan-timeout", str(cfg.target_seconds)]
    argv += ["--workers", str(WORKERS), "--delay", str(DELAY_MS), "--retries", str(RETRIES)]
    argv.append(REQUEST_PATH if session else target.url)
    return argv


def check_argv(argv: list[str], base_url: str, *, target_url: str | None = None) -> None:
    """Raise `ArgvRefused` unless `argv` is exactly what `build_argv` can produce: `scan`, only
    allowlisted flags as whole words with in-range values, one target under `base_url`."""
    if not argv or argv[0] != "scan":
        raise ArgvRefused(f"only `scan` may run, got {argv[0] if argv else 'nothing'}")
    i = 1
    positional: str | None = None
    while i < len(argv):
        word = argv[i]
        if word in FORBIDDEN_FLAGS:
            raise ArgvRefused(f"flag refused: {word}")
        if word in BOOL_FLAGS:
            i += 1
        elif word in VALUE_FLAGS:
            if i + 1 >= len(argv) or (argv[i + 1].startswith("-") and word != "-p"):
                raise ArgvRefused(f"{word} needs a value")
            _check_value(word, argv[i + 1])
            i += 2
        elif word.startswith("-"):
            raise ArgvRefused(f"flag not allowed: {word}")
        else:
            if positional is not None or i != len(argv) - 1:
                raise ArgvRefused("exactly one target, and it comes last")
            positional = word
            i += 1
    if positional is None:
        raise ArgvRefused("no target")
    if positional == REQUEST_PATH:
        if "raw-http" not in argv or target_url is None or not sm._under(target_url, base_url):
            raise ArgvRefused("the request file's URL is not under the run's base_url")
    elif not sm._under(positional, base_url):
        raise ArgvRefused(f"URL is not under the run's base_url: {positional}")


def _check_value(flag: str, value: str) -> None:
    fixed = {
        "--timeout": TIMEOUT_S,
        "--workers": WORKERS,
        "--delay": DELAY_MS,
        "--retries": RETRIES,
    }
    if flag == "-i" and value not in ("url", "raw-http"):
        raise ArgvRefused(f"-i takes url or raw-http, got {value}")
    elif flag == "-f" and value != "json":
        raise ArgvRefused(f"-f is fixed at json, got {value}")
    elif flag == "-p":
        name, sep, place = value.partition(":")
        if not sm._PARAM_NAME.match(name) or (sep and place != "query"):
            raise ArgvRefused(f"-p takes a plain name with :query, got {value}")
        if not sep:
            raise ArgvRefused("-p must carry :query")
    elif flag in fixed and value != str(fixed[flag]):
        raise ArgvRefused(f"{flag} is fixed at {fixed[flag]}, got {value}")
    elif flag == "--scan-timeout" and not (value.isdigit() and 30 <= int(value) <= 900):
        raise ArgvRefused(f"--scan-timeout must be 30-900, got {value}")


def select_targets(
    zap_urls: str,
    base_url: str,
    max_targets: int,
    extra: list[tuple[str, str]] | None = None,
) -> Selection:
    """The same (path, parameter) pairs as sqlmap: ZAP-found first, discovered after, one cap."""
    return sm.select_targets(zap_urls, base_url, max_targets, extra)


def session_problem(header: str) -> str | None:
    """Why the session header cannot travel in the raw request file `-i raw-http` reads (criterion
    38): it is not one `Name: value` line, or it holds a control character that would split or
    break the request. None when it can."""
    name, sep, value = header.partition(":")
    if not sep or not name.strip() or not value.strip() or " " in name.strip():
        return "the session header is not one `Name: value` line"
    if any(ord(c) < 32 or ord(c) == 127 for c in header):
        return "the session header holds a control character"
    return None


def request_file(target: Target, header: str) -> str:
    """The raw HTTP request `-i raw-http` reads, with the session header. dalfox takes the scheme
    from the request target, so an https target is written in absolute form (read from the v3.3.0
    source, not run)."""
    split = urlsplit(target.url)
    if split.scheme == "https":
        return f"GET {target.url} HTTP/1.1\nHost: {split.netloc}\n{header}\nAccept: */*\n\n"
    return sm.request_file(target, header)


# -- parser ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Point:
    url: str
    parameter: str
    payload: str
    level: str  # V (verified by the tool) or R (reflected)
    evidence: str = ""


@dataclass(frozen=True)
class Parsed:
    verdict: str  # vulnerable | clean | incomplete
    points: tuple[Point, ...] = ()
    problems: tuple[str, ...] = field(default_factory=tuple)


def parse_output(text: str, exit_code: int) -> Parsed:
    """dalfox's JSON envelope `{"meta": {...}, "findings": [...]}` (-f json). Exit 0 no findings,
    1 findings, 2 input, config or runtime error (also a run that could not finish cleanly):
    only exit 0 with `meta.incomplete` false and no point is `clean` (criterion 30); another
    major version than the pinned one is unreadable (criterion 31)."""
    if not text or not text.strip():
        raise ValueError("unrecognised dalfox output: empty")
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"unrecognised dalfox output: not JSON ({exc})") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise ValueError("unrecognised dalfox output: no findings list")
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    version = str(meta.get("dalfox_version") or "")
    if version.split(".")[0] != PINNED_VERSION.split(".")[0]:
        raise ValueError(
            f"unrecognised dalfox output: version {version or 'missing'}, "
            f"expected major {PINNED_VERSION.split('.')[0]}"
        )
    points = []
    for item in doc["findings"]:
        if not isinstance(item, dict) or item.get("type") not in LEVELS:
            continue
        points.append(
            Point(
                str(item.get("data") or ""),
                str(item.get("param") or ""),
                str(item.get("payload") or ""),
                item["type"],
                str(item.get("evidence") or ""),
            )
        )
    problems = []
    if meta.get("incomplete"):
        problems.append("dalfox reported an incomplete scan")
    if exit_code == 2:
        problems.append("dalfox exited 2 (input, config or runtime error)")
    if exit_code != 0 and not points and not problems:
        # criterion 30: `clean` only for exit 0; exit 1 says "findings" yet none is an XSS point
        problems.append(f"dalfox exited {exit_code} with no XSS point")
    if problems:
        return Parsed("incomplete", tuple(points), tuple(problems))
    return Parsed("vulnerable" if points else "clean", tuple(points))


# -- findings ----------------------------------------------------------------------------------


def replay_url(target_url: str, param: str, payload: str) -> str:
    """The target URL with `param` set to the percent-encoded payload (the PoC and the replay)."""
    split = urlsplit(target_url)
    pairs = [(k, v) for k, v in parse_qsl(split.query, keep_blank_values=True) if k != param]
    query = "&".join([f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in pairs]
                     + [f"{quote(param, safe='')}={quote(payload, safe='')}"])  # fmt: skip
    return f"{split.scheme}://{split.netloc}{split.path}?{query}"


def poc_path(finding: str) -> str:
    return f"dast/dalfox/poc-{finding}.sh"


def poc_text(target_url: str, param: str, payload: str, *, session: bool) -> str:
    lines = [
        "#!/bin/sh",
        "# Sends one GET request to the target on the run's internal network only.",
    ]
    url = shlex.quote(replay_url(target_url, param, payload))
    head = 'curl -sS -H "$ASSAY_SESSION_HEADER"' if session else "curl -sS"
    lines.append(f"{head} {url}")
    return "\n".join(lines) + "\n"


def evidence_text(point: Point) -> str:
    said = {"V": "dalfox verified the payload", "R": "dalfox saw the payload reflected"}[
        point.level
    ]
    if point.evidence:
        said += f" ({point.evidence.strip()[:120]})"
    return f"param {point.parameter} (GET); {said}; payload: {point.payload}"[:EVIDENCE_MAX]


def to_findings(
    parsed: Parsed, target: Target, *, session: bool = False
) -> tuple[list[Finding], dict[str, str]]:
    """One `needs_validation` finding per distinct parameter (AD-345) and the PoC files."""
    findings: list[Finding] = []
    artifacts: dict[str, str] = {}
    seen: set[str] = set()
    for point in parsed.points:
        param = point.parameter or target.params[0]
        if param in seen:
            continue
        seen.add(param)
        fid = finding_id("dast", ["GET", target.path, param, RULE_ID])
        where = poc_path(fid)
        artifacts[where] = poc_text(target.url, param, point.payload, session=session)
        findings.append(
            Finding(
                id=fid,
                kind="dast",
                severity=severity.dalfox(),
                state="needs_validation",
                title="Cross-site scripting (dalfox)",
                rule_id=RULE_ID,
                sources=[Source(NAME, RULE_ID)],
                location={"method": "GET", "url": target.url, "param": param},
                cwe=["CWE-79"],
                evidence=evidence_text(point),
                poc={"path": where, "replayed": False},
            )
        )
    return findings, artifacts
