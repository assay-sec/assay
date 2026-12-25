"""finding-evidence rules (AD-480): the pure functions that decide what a user sees as proof of a
finding. Which recorded exchange belongs to it, how a query reads once decoded, where the oracle's
signature sits in a body (the patterns of `assay.hunt.oracles` run again, on read), which grounding
gaps apply to a kind, which way a noise signal points, and the caps. No file is read here."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from assay.grounding.applies import applies
from assay.hunt import oracles

BODY_SHOWN = 4_096  # characters of a response body shown unless `full`
BODY_RECORDED = 65_536  # what the recorder keeps
POC_MAX = 65_536
LOG_MAX = 20_000
REQ_BODY_SHOWN = 4_096
MATCH_EXCERPT = 120
MATCHES_MAX = 20
STEP_OUTPUT = 20_000  # characters of one command output in a timeline step
STEP_TEXT = 8_000
STEPS_MAX = 500
CLI_STEPS = 10  # steps `assay finding` prints without --full
PAGE_STEPS = 50  # steps the page shows before "Show more"

NOT_RECORDED = "not_recorded"  # the part says "not recorded in this run"

# Door 3: the gap table lives in `assay.grounding.applies` (one table for every surface).
# The kinds that can have a code excerpt (the assistant chip says "no code excerpt" only for these).
CODE_KINDS = frozenset({"sast", "secret", "iac"})

_HUNT_LABEL = re.compile(r"^[0-9a-f]{16}$")


def valid_finding_id(value: object) -> bool:
    return isinstance(value, str) and _HUNT_LABEL.fullmatch(value) is not None


def cut(text: str, limit: int) -> tuple[str, bool]:
    """`(text up to limit characters, whether it was cut)`."""
    return (text[:limit], True) if len(text) > limit else (text, False)


def decode_query(query: str) -> str:
    """The query as typed: `q=a%27` reads `q=a'` (percent escapes and `+` decoded once)."""
    return unquote_plus(query or "")


def gap_rows(gaps: Iterable[object], kind: str) -> list[dict[str, Any]]:
    """Each stored gap with whether it applies to the finding's kind (door 3)."""
    rows = []
    for gap in gaps:
        code = str(gap)
        rows.append({"code": code, "applies": applies(code, kind)})
    return rows


def signal_rows(signals: Iterable[object]) -> list[dict[str, Any]]:
    """The noise signals with their direction: `real` points to a real finding, `noise` to noise."""
    rows = []
    for sig in signals:
        if not isinstance(sig, Mapping):
            continue
        effect = "real" if sig.get("effect") == "real" else "noise"
        rows.append(
            {
                "code": str(sig.get("code", "")),
                "effect": effect,
                "weight": sig.get("weight") if isinstance(sig.get("weight"), int) else 0,
                "reason": str(sig.get("reason", "")),
            }
        )
    return rows


def at_location(
    records: Iterable[Mapping[str, Any]], method: str, path: str
) -> list[Mapping[str, Any]]:
    """Only the records at the finding's method and path (the oracle's own filter)."""
    return [
        r
        for r in records
        if str(r.get("method", "")).upper() == method.upper() and r.get("path") == path
    ]


def location_of(finding: Mapping[str, Any]) -> tuple[str, str, str | None]:
    """`(method, path, param)` of a dast finding's location."""
    loc = finding.get("location") or {}
    url = urlsplit(str(loc.get("url") or ""))
    return str(loc.get("method") or "GET"), url.path or "/", loc.get("param") or None


def _span_pairs(pattern: re.Pattern[str], body: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in pattern.finditer(body) if m.end() > m.start()]


def signature_spans(
    check: str | None, body: str, query: str = "", param: str | None = None
) -> list[tuple[int, int]]:
    """Where the oracle's own fact sits in a body: every match of the check's pattern, in order.
    `reflected_nonce_unencoded` marks the request values that came back raw; the redirect check
    reads a header, so it has no span in a body."""
    spans: list[tuple[int, int]] = []
    if check == oracles.SQL_ERROR_SIGNATURE:
        for sig in oracles.SQL_SIGNATURES:
            spans += _span_pairs(sig, body)
    elif check == oracles.FILE_CONTENT_SIGNATURE:
        spans += _span_pairs(oracles.PASSWD_LINE, body)
        spans += _span_pairs(oracles.WIN_INI, body)
    elif check == oracles.REFLECTED_NONCE_UNENCODED:
        for key, value in parse_qsl(query, keep_blank_values=True):
            if (not param or key == param) and value and ("<" in value or '"' in value):
                spans += [(m.start(), m.end()) for m in re.finditer(re.escape(value), body)]
    return _merge(spans)


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for start, end in sorted(set(spans)):
        if out and start < out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def match_rows(
    role: str, body: str, spans: list[tuple[int, int]], shown: int
) -> list[dict[str, Any]]:
    """The matches of one body that start inside its first `shown` characters, each with a short
    excerpt; `end` is clipped to what is shown so the page can mark it in place."""
    rows = []
    for start, end in spans:
        if start >= shown:
            break
        rows.append(
            {
                "exchange": role,
                "start": start,
                "end": min(end, shown),
                "excerpt": body[start : min(end, start + MATCH_EXCERPT)],
            }
        )
        if len(rows) == MATCHES_MAX:
            break
    return rows


_SECTION = re.compile(r"^== (?P<title>.+?)(?:: (?P<status>exit -?\d+|timeout|not run))? ==$")
_EXIT = re.compile(r"^exit (-?\d+)$")


def parse_replay_log(text: str) -> dict[str, Any]:
    """The replay log (`hunt/replays/<id>.log`, written by `assay.hunt.replay`) as facts: the
    control run with the target stopped, each PoC run, the benign twin, the verdict and the
    reliability. A part the log does not hold is None."""
    out: dict[str, Any] = {
        "control": None,
        "runs": [],
        "twin": None,
        "verdict": None,
        "reliability": None,
    }
    section: str | None = None
    twin: dict[str, Any] = {}
    for raw in text.splitlines():
        line = raw.rstrip()
        m = _SECTION.match(line)
        if m:
            section = m.group("title")
            status = m.group("status")
            if section == "target stopped":
                out["control"] = _status(status)
            elif re.fullmatch(r"run \d+/\d+", section or ""):
                out["runs"].append({"title": section, **_status(status)})
            elif section.startswith("benign twin"):
                twin = {"benign_value": None, "rewrites": None, **_status(status)}
                if status is None and "not run (" in section:
                    twin["skipped"] = section.split("not run (", 1)[1].rstrip(")")
                out["twin"] = twin
            continue
        if line.startswith("verdict: "):
            out["verdict"] = line[len("verdict: ") :]
        elif line.startswith("reliability: "):
            out["reliability"] = line[len("reliability: ") :]
        elif section == "benign twin" and line.startswith("benign value: "):
            twin["benign_value"] = line[len("benign value: ") :]
        elif section == "benign twin" and line.startswith("rewrites: "):
            digits = line[len("rewrites: ") :]
            twin["rewrites"] = int(digits) if digits.isdigit() else None
        elif section == "benign twin" and line.startswith("twin "):
            twin.update(_status(line[len("twin ") :]))
    return out


def _status(status: str | None) -> dict[str, Any]:
    if status is None or status == "not run":
        return {"exit": None, "timed_out": False, "run": False}
    if status == "timeout":
        return {"exit": None, "timed_out": True, "run": True}
    m = _EXIT.match(status)
    return {"exit": int(m.group(1)) if m else None, "timed_out": False, "run": True}


def control_summary(control: Mapping[str, Any] | None) -> str | None:
    """`target stopped: PoC failed, exit 2` (a PoC that passes with the target stopped proves
    nothing about the target)."""
    if not control or not control.get("run"):
        return None
    if control.get("timed_out"):
        return "target stopped: PoC timed out"
    code = control.get("exit")
    if code is None:
        return "target stopped: no exit code recorded"
    verdict = "PoC passed" if code == 0 else "PoC failed"
    return f"target stopped: {verdict}, exit {code}"


def twin_summary(twin: Mapping[str, Any]) -> str | None:
    """`benign value x, exit 1`; a twin with no exit code says so instead of printing `None`."""
    if twin.get("skipped"):
        return f"not run ({twin['skipped']})"
    code = twin.get("exit")
    tail = f"exit {code}" if code is not None else "no exit code recorded"
    return f"benign value {twin.get('benign_value')}, {tail}"


def steps_of(events: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The steps of a task from its timeline events: each command (or other tool call) with the
    model's text that came before it, its exit code, duration and outputs (each cut at 20 000
    characters, `truncated` says so). Text after the last call is a step of its own. The model's
    candidate and note events are not steps."""
    steps: list[dict[str, Any]] = []
    said: list[str] = []
    for ev in events:
        kind = ev.get("kind")
        if kind == "say":
            said.append(str(ev.get("text") or ""))
        elif kind in ("exec", "call"):
            reasoning, cut_r = cut("\n".join(said), STEP_TEXT)
            said = []
            if kind == "exec":
                out, c1 = cut(str(ev.get("stdout") or ""), STEP_OUTPUT)
                err, c2 = cut(str(ev.get("stderr") or ""), STEP_OUTPUT)
                command, c3 = cut(str(ev.get("command") or ""), STEP_TEXT)
                step = {
                    "command": command,
                    "exit_code": ev.get("exit"),
                    "stdout": out,
                    "stderr": err,
                }
                truncated = c1 or c2 or c3 or bool(ev.get("cut"))
                step["duration_s"] = ev.get("duration")
            else:
                args, c1 = cut(str(ev.get("args") or ""), STEP_TEXT)
                step = {"command": f"{ev.get('name')} {args}".strip(), "exit_code": None}
                step.update({"stdout": "", "stderr": "", "duration_s": None})
                truncated = c1 or bool(ev.get("cut"))
            steps.append({"n": len(steps) + 1, "reasoning": reasoning, **step})
            steps[-1]["truncated"] = truncated or cut_r
        if len(steps) >= STEPS_MAX:
            break
    if said and len(steps) < STEPS_MAX:
        reasoning, was_cut = cut("\n".join(said), STEP_TEXT)
        if reasoning.strip():
            steps.append(
                {
                    "n": len(steps) + 1,
                    "reasoning": reasoning,
                    "command": None,
                    "exit_code": None,
                    "duration_s": None,
                    "stdout": "",
                    "stderr": "",
                    "truncated": was_cut,
                }
            )
    return steps


_TAG = re.compile(r"<[^>]*>")
_URL = re.compile(r"https?://[^\s<>\"']+")


def html_text(value: object) -> str:
    """ZAP writes its descriptions as small HTML (`<p>`): the text, paragraphs on their own lines.
    Tags are dropped and entities decoded; the page shows the result as text only."""
    raw = str(value or "").replace("</p>", "\n").replace("<br>", "\n").replace("<br/>", "\n")
    return html.unescape(_TAG.sub("", raw)).strip()


def reference_urls(value: object) -> list[str]:
    """The URLs a ZAP `reference` names, in order, without repeats (the page links only those on
    the official-link allowlist and shows the rest as text)."""
    seen: list[str] = []
    for url in _URL.findall(html.unescape(str(value or ""))):
        if url not in seen:
            seen.append(url)
    return seen


def sqlmap_facts(evidence: object) -> dict[str, Any]:
    """The payload, type and DBMS of an sqlmap finding, from its `evidence` text
    (`param p (GET); DBMS X; error-based: payload; ...`, written by `assay.tools.sqlmap`)."""
    parts = [p.strip() for p in str(evidence or "").split("; ")]
    out: dict[str, Any] = {"parameter": None, "place": None, "dbms": None, "techniques": []}
    for part in parts:
        head = re.match(r"^param (\S+) \((\w+)\)$", part)
        if head:
            out["parameter"], out["place"] = head.group(1), head.group(2)
        elif part.startswith("DBMS "):
            out["dbms"] = part[len("DBMS ") :]
        elif ": " in part:
            kind, _, payload = part.partition(": ")
            out["techniques"].append({"type": kind, "payload": payload})
    return out


def dalfox_facts(evidence: object) -> dict[str, Any]:
    """verified or reflected, and the payload, of a dalfox finding from its `evidence` text."""
    text = str(evidence or "")
    state = (
        "verified" if "dalfox verified" in text else "reflected" if "reflected" in text else None
    )
    marker = "payload: "
    payload = text[text.index(marker) + len(marker) :] if marker in text else None
    head = re.match(r"^param (\S+) \(", text)
    return {"parameter": head.group(1) if head else None, "state": state, "payload": payload}
