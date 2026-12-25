"""The files besides the HTML page that `assay report --format` writes: plain text, JSON, and what
GitLab and Bitbucket read. Pure: no network, no clock, no file. `text` and `as_json` read the masked
data of the page (`build_report_data`); the others read the written, already masked document. Text
of the target goes through `plain`, so it cannot move the cursor of a terminal."""

from __future__ import annotations

import json
import textwrap
from collections.abc import Iterable, Mapping
from typing import Any

from assay.config import UsageError
from assay.pr_check import plain
from assay.rdjson import is_likely_noise, left_out_reason, left_out_text, recorded_new_ids

HTML, TEXT, JSON = "html", "txt", "json"
GITLAB = "gitlab"
BITBUCKET, BITBUCKET_ANNOTATIONS = "bitbucket", "bitbucket-annotations"
NAMES = {
    HTML: "report.html",
    TEXT: "report.txt",
    JSON: "report.json",
    GITLAB: "gl-code-quality-report.json",
    BITBUCKET: "bitbucket-report.json",
    BITBUCKET_ANNOTATIONS: "bitbucket-annotations.json",
}
FORMATS = tuple(NAMES)

RESULT = {0: "PASSED", 1: "FAILED", 3: "INCOMPLETE"}
WIDTH = 96
PLACES = 10  # places listed per problem in the text; the count is never cut

# https://docs.gitlab.com/ci/testing/code_quality/#code-quality-report-format
GITLAB_SEVERITY = {
    "critical": "blocker",
    "high": "critical",
    "medium": "major",
    "low": "minor",
    "info": "info",
}
# https://developer.atlassian.com/cloud/bitbucket/rest/api-group-reports/
BITBUCKET_SEVERITY = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "LOW",
}
OVER_LIMIT = "over_limit"
BITBUCKET_MAX = 100  # annotations in one request
SUMMARY_CHARS = 450
DETAILS_CHARS = 2_000


def check_formats(values: Iterable[str]) -> tuple[str, ...]:
    """The formats of a `--report html,txt` list, each once."""
    names = tuple(dict.fromkeys(v.strip() for v in values))
    if bad := [n for n in names if n not in NAMES]:
        raise UsageError(f"unknown report format {bad[0]!r}: use one of {', '.join(FORMATS)}")
    return names


def _every(group: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [*group["occurrences"], *group["extra"]]


def _noisy(o: Mapping[str, Any]) -> bool:
    return is_likely_noise(o) and o["severity"] != "critical"  # the rule of the page


def as_json(data: Mapping[str, Any]) -> dict[str, Any]:
    """The report as data: one entry per problem, with every place it is at. `findings.json` stays
    the full record; `finding_ids` join the two."""
    problems = []
    for g in data["groups"]:
        places = _every(g)
        problems.append(
            {
                "key": g["key"],
                "severity": g["severity"],
                "kind": g["kind"],
                "title": g["title"],
                "rule_id": g["rule_id"],
                "tools": g["tools"],
                "cwe": g["cwe"],
                "advisory": g["advisory"],
                "package": g["package"],
                "fix": g["fix"],
                "places": [
                    {
                        "finding_id": o["id"],
                        "title": o["title"],
                        "severity": o["severity"],
                        "state": o["state"],
                        "where": o["where"],
                        "new": o.get("new"),
                        "suppressed": bool(o.get("suppressed")),
                        "likely_noise": _noisy(o),
                    }
                    for o in places
                ],
            }
        )
    head = data["header"]
    return {
        "schema": "assay-report",
        "version": 1,
        "result": RESULT.get(head["exit_code"], "ERROR").lower(),
        "exit_code": head["exit_code"],
        "exit_reason": head["exit_reason"],
        "target": head["target"],
        "commit": head["commit"],
        "date": head["date"],
        "introduced": data.get("introduced"),
        "view_note": data.get("view_note"),
        "counts": data["counts"],
        "upgrades": (data.get("fixes") or {}).get("lines", []),
        "problems": problems,
        "coverage": data["coverage"],
    }


def _wrap(label: str, value: object, indent: str = "    ") -> list[str]:
    lead = f"{indent}{label:<7}"
    flat = plain(value, 1_000)
    return textwrap.wrap(
        flat,
        WIDTH,
        initial_indent=lead,
        subsequent_indent=" " * len(lead),
        break_long_words=False,
        break_on_hyphens=False,
    ) or [lead.rstrip()]


def _places(g: Mapping[str, Any], places: list[dict[str, Any]]) -> list[str]:
    """Where a problem is, what the change introduces first, so the cut never hides it silently. A
    place says its own severity and title when they are not the ones of the group."""
    out: list[str] = []
    for i, o in enumerate(sorted(places, key=lambda o: not o.get("new"))[:PLACES]):
        line = plain(o["where"], 400)
        if o["severity"] != g["severity"]:
            line += f" [{o['severity'].upper()}]"
        if o["title"] != g["title"]:
            line += f" {plain(o['title'], 200)}"
        line += " (new)" if o.get("new") else ""
        line += " (suppressed)" if o.get("suppressed") else ""
        out += _wrap("" if i else "Where", line, " " * 5)
    if len(places) > PLACES:
        out += _wrap("", f"and {len(places) - PLACES} more", " " * 5)
    return out


def _problem(number: int, g: Mapping[str, Any], places: list[dict[str, Any]]) -> list[str]:
    title = f"{number:>3}. [{g['severity'].upper()}] {plain(g['title'], 400)}"
    out = textwrap.wrap(title, WIDTH, subsequent_indent=" " * 5, break_long_words=False)
    out += _wrap("Tool", f"{', '.join(g['tools'])} ({g['kind']})", " " * 5)
    out += _places(g, places)
    out += _wrap("Fix", g["fix"]["text"], " " * 5)
    if g["fix"].get("command"):
        out += _wrap("", g["fix"]["command"], " " * 5)
    return [*out, ""]


def text(data: Mapping[str, Any]) -> str:
    """The report for a terminal, a log or an e-mail. English, like the output of the CLI."""
    head, counts = data["header"], data["counts"]
    out = ["ASSAY SECURITY REPORT", "=" * 21, ""]
    result = RESULT.get(head["exit_code"], "ERROR")
    rows = [
        ("Result", f"{result} (exit {head['exit_code']})"),
        ("Reason", head["exit_reason"]),
        ("Target", head["target"]),
        ("Commit", head["commit"] or "-"),
        ("Date", head["date"]),
    ]
    if data.get("introduced") is not None:
        rows.append(("New", f"{data['introduced']} introduced by this change"))
    for label, value in rows:
        out += _wrap(label, value, "")
    out += ["", "   ".join(f"{k.capitalize()} {n}" for k, n in counts["severity"].items())]
    out += [f"{counts['total']} findings in {len(data['groups'])} problems", ""]
    if data.get("view_note"):
        out += [*textwrap.wrap(plain(data["view_note"], 1_000), WIDTH), ""]
    if data.get("fixes"):
        out += ["FIX FIRST", "---------"]
        out += [*(f"  {plain(line, 300)}" for line in data["fixes"]["lines"]), ""]

    split = [
        (g, [o for o in _every(g) if not _noisy(o)], [o for o in _every(g) if _noisy(o)])
        for g in data["groups"]
    ]
    out += ["PROBLEMS", "--------"]
    shown = [(g, live) for g, live, _ in split if live]
    # what the change introduces first: it is what the gate looked at
    shown.sort(key=lambda item: not any(o.get("new") for o in item[1]))
    for number, (g, places) in enumerate(shown, 1):
        out += _problem(number, g, places)
    if not shown:
        out += ["none", ""]
    noise = [(g, noisy) for g, _, noisy in split if noisy]
    if noise:
        out += [f"LIKELY NOISE ({sum(len(n) for _, n in noise)})", "-" * 12]
        for g, places in noise:
            # the gate counts these too, unless a policy says otherwise: they keep their places
            line = f"[{g['severity'].upper()}] {plain(g['title'], 120)}"
            out += textwrap.wrap(line, WIDTH, initial_indent="  ", subsequent_indent="    ")
            out += _places(g, places)
        out.append("")
    out += ["WHAT RAN", "--------"]
    order = {"failed": 0, "ran": 1}
    for c in sorted(data["coverage"], key=lambda c: order.get(c["status"], 2)):
        reason = f": {plain(c['reason'], 300)}" if c.get("reason") else ""
        out += _wrap(f"{plain(c['status'], 20):<8}", f"{c['tool']} ({c['kind']}){reason}", "  ")
    return "\n".join(line.rstrip() for line in out) + "\n"


def _title(f: Mapping[str, Any], limit: int) -> str:
    return plain(f.get("title") or f.get("rule_id") or f["kind"], limit)


def _line(f: Mapping[str, Any]) -> int | None:
    line = f["location"].get("line")
    return line if type(line) is int and line >= 1 else None


def gitlab(document: Mapping[str, Any]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """GitLab's Code Quality report and the count left out per reason. Old findings too, also in
    a run that was compared with a base: GitLab compares the two branches itself, and would show
    what is missing here as fixed."""
    out, left = [], {}
    for f in document.get("findings", []):
        reason = left_out_reason(f, None)
        if reason is not None:
            left[reason] = left.get(reason, 0) + 1
            continue
        out.append(
            {
                "description": _title(f, 500),
                "check_name": plain(f.get("rule_id") or f["kind"], 200),
                "fingerprint": f["id"],
                "severity": GITLAB_SEVERITY[f["severity"]],
                "location": {
                    "path": f["location"]["path"],
                    "lines": {"begin": _line(f) or 1},
                },
            }
        )
    return out, left


def _bitbucket_live(document: Mapping[str, Any]) -> tuple[list[Mapping[str, Any]], dict[str, int]]:
    new_ids, live, left = recorded_new_ids(document), [], {}
    for f in document.get("findings", []):
        reason = left_out_reason(f, new_ids)
        if reason is None:
            live.append(f)
        else:
            left[reason] = left.get(reason, 0) + 1
    order = list(BITBUCKET_SEVERITY)
    live.sort(key=lambda f: (_noisy(f), order.index(f["severity"]), f["id"]))
    if len(live) > BITBUCKET_MAX:
        left[OVER_LIMIT] = len(live) - BITBUCKET_MAX
    return live[:BITBUCKET_MAX], left


def bitbucket_report(document: Mapping[str, Any]) -> dict[str, Any]:
    """The body of a Code Insights report. In a run with a base it counts what the change adds."""
    run, new_ids = document["run"], recorded_new_ids(document)
    counted = [
        f
        for f in document.get("findings", [])
        if left_out_reason(f, new_ids) in (None, "no_path", "unsafe_path")
    ]
    what = "introduced by this change" if new_ids is not None else "in the repository"
    data = [
        {
            "title": sev.capitalize(),
            "type": "NUMBER",
            "value": sum(1 for f in counted if f["severity"] == sev),
        }
        for sev in BITBUCKET_SEVERITY
    ]
    return {
        "title": "Assay security scan",
        "details": plain(f"{run['exit_reason']}. {len(counted)} findings {what}.", DETAILS_CHARS),
        "report_type": "SECURITY",
        "reporter": "Assay",
        "result": "PASSED" if run["exit_code"] == 0 else "FAILED",
        "data": data,
    }


def bitbucket_annotations(
    document: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The annotations of that report, the most severe first, at most what one request takes."""
    live, left = _bitbucket_live(document)
    out = []
    for f in live:
        item: dict[str, Any] = {
            "external_id": f"assay-{f['id']}",
            "annotation_type": "VULNERABILITY",
            "summary": _title(f, SUMMARY_CHARS),
            "severity": BITBUCKET_SEVERITY[f["severity"]],
            "path": f["location"]["path"],
        }
        if (line := _line(f)) is not None:
            item["line"] = line
        out.append(item)
    return out, left


def render(fmt: str, document: Mapping[str, Any], data: Mapping[str, Any]) -> tuple[str, str]:
    """The text of one file and a note about what it leaves out ("" for nothing)."""
    left: dict[str, int] = {}
    if fmt == TEXT:
        return text(data), ""
    if fmt == JSON:
        body: Any = as_json(data)
    elif fmt == GITLAB:
        body, left = gitlab(document)
    elif fmt == BITBUCKET:
        body = bitbucket_report(document)
    else:
        body, left = bitbucket_annotations(document)
    notes = [left_out_text(left)] if left_out_text(left) else []
    if left.get(OVER_LIMIT):
        notes.append(f"{left[OVER_LIMIT]} over the limit of {BITBUCKET_MAX}")
    return json.dumps(body, indent=2, ensure_ascii=False) + "\n", ", ".join(notes)
