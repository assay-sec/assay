"""finding-evidence S3 (AD-480): the detail a DAST tool kept in the run folder, matched to one
finding: Nuclei's request, response and curl command (`tools/nuclei.out`), ZAP's attack, solution
and references (`tools/zap.out`), the payload and PoC of sqlmap and dalfox. Raw files are opened
through the same confined path check as the rest (no symlink at any component) and read up to
`RAW_MAX`; a file that is gone, too large or holds no matching record leaves the part to say so and
the finding's own stored `evidence` text is shown instead (criterion 17)."""

from __future__ import annotations

import json
import stat
import threading
from collections.abc import Iterator, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from assay import runlog
from assay.config import UsageError
from assay.insight import evidence_rules as rules

RAW_MAX = 64 * 1024 * 1024  # bytes of one raw tool file read
TOOLS = ("nuclei", "zap", "sqlmap", "dalfox")
SAST_TOOLS = ("codeql", "semgrep")
SECRET_TOOLS = ("gitleaks", "trufflehog")
FLOW_MAX = 100
FIELD_MAX = 300


def confined(run_folder: Path, relative: str) -> Path | None:
    """`run_folder/relative` when every component is a real directory and the last a regular file
    (lstat: a symlink anywhere refuses it), else None."""
    current = run_folder
    for part in PurePosixPath(relative).parts:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except OSError:
            return None
        if stat.S_ISLNK(mode):
            return None
    try:
        return current if stat.S_ISREG(current.lstat().st_mode) else None
    except OSError:
        return None


_CACHE: dict[tuple[str, int, int], Any] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 6  # parsed raw files kept: a report asks for the same few files for every finding


def _cached(path: Path, parse: Any) -> Any:
    """`parse(bytes)` of a raw file, remembered by (path, mtime, size) so a report that builds the
    evidence of hundreds of findings reads and parses each tool file once."""
    try:
        st = path.lstat()
    except OSError:
        return None
    key = (str(path), st.st_mtime_ns, st.st_size)
    with _CACHE_LOCK:
        if key in _CACHE:
            return _CACHE[key]
    data = _bytes(path)
    parsed = None if data is None else parse(data)
    with _CACHE_LOCK:
        if len(_CACHE) >= _CACHE_MAX and key not in _CACHE:
            _CACHE.pop(next(iter(_CACHE)))
        _CACHE[key] = parsed
    return parsed


def _parse_json(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return None


def _parse_json_stream(data: bytes) -> list[dict[str, Any]]:
    """Parse one or more concatenated JSON objects (e.g. multi-language CodeQL SARIF or
    multi-ruleset Semgrep fallback outputs)."""
    text = data.decode("utf-8", errors="replace")
    decoder = json.JSONDecoder()
    out: list[dict[str, Any]] = []
    idx, length = 0, len(text)
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except (ValueError, RecursionError):
            break
        if isinstance(obj, dict):
            out.append(obj)
        idx = end
    return out


def _parse_lines(data: bytes) -> list[dict[str, Any]]:
    out = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        if line.startswith("{"):
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                out.append(item)
    return out


def _bytes(path: Path) -> bytes | None:
    try:
        with runlog.open_regular(path) as handle:
            data: bytes = handle.read(RAW_MAX + 1)
    except OSError:
        return None
    return None if len(data) > RAW_MAX else data


def _json_lines(path: Path) -> Iterator[dict[str, Any]]:
    yield from _cached(path, _parse_lines) or []


_TOOL_PRIORITY = {
    "sqlmap": 0,
    "dalfox": 1,
    "trufflehog": 2,
    "nuclei": 3,
    "zap": 4,
    "semgrep": 5,
    "gitleaks": 6,
    "codeql": 7,
}


def tool_of(finding: Mapping[str, Any]) -> str | None:
    """The richest of the finding's sources that is a tool with stored detail."""
    valid = TOOLS + SAST_TOOLS + SECRET_TOOLS
    found = [
        str(source["tool"])
        for source in finding.get("sources") or []
        if isinstance(source, Mapping) and source.get("tool") in valid
    ]
    if not found:
        return None
    return min(found, key=lambda name: _TOOL_PRIORITY.get(name, 99))


def _sized(text: object, full: bool) -> dict[str, Any]:
    shown, was_cut = rules.cut(str(text or ""), rules.BODY_RECORDED if full else rules.BODY_SHOWN)
    return {"head": shown, "len": len(str(text or "")), "cut": was_cut}


def build_tool(run_folder: Path, finding: Mapping[str, Any], full: bool) -> dict[str, Any] | None:
    name = tool_of(finding)
    if name is None:
        return None
    loc = finding.get("location") if isinstance(finding.get("location"), Mapping) else {}
    rule = next(
        (s.get("rule_id") for s in finding["sources"] if s.get("tool") == name),
        finding.get("rule_id"),
    )
    found: dict[str, Any] | None = None
    if name == "nuclei":
        found = _nuclei(run_folder, str(rule or ""), str(loc.get("url") or ""), full)
    elif name == "zap":
        found = _zap(run_folder, str(rule or ""), loc)
    elif name == "sqlmap":
        found = _poc_tool(run_folder, finding, "sqlmap", rules.sqlmap_facts)
    elif name == "dalfox":
        found = _poc_tool(run_folder, finding, "dalfox", rules.dalfox_facts)
    elif name == "semgrep":
        found = _semgrep(run_folder, str(rule or ""), loc)
    elif name in SECRET_TOOLS:
        return _secret(run_folder, finding, name, loc)
    else:  # codeql: its detail is the data flow, apart (`flow`)
        return None
    if found is not None:
        return {"name": name, "matched": True, **found}
    stored = finding.get("evidence")
    return {
        "name": name,
        "matched": False,
        "stored_evidence": stored if isinstance(stored, str) else None,
    }


def _nuclei(run_folder: Path, rule: str, url: str, full: bool) -> dict[str, Any] | None:
    path = confined(run_folder, "findings.run/tools/nuclei.out")
    if path is None:
        return None
    for item in _json_lines(path):
        template = item.get("template-id") or item.get("templateID")
        if template != rule or (item.get("matched-at") or item.get("url")) != url:
            continue
        info = item.get("info") if isinstance(item.get("info"), Mapping) else {}
        return {
            "template_id": template,
            "matcher_name": item.get("matcher-name"),
            "matched_at": item.get("matched-at") or item.get("url"),
            "title": info.get("name"),
            "description": rules.html_text(info.get("description")),
            "request": _sized(item.get("request"), full),
            "response": _sized(item.get("response"), full),
            "curl_command": item.get("curl-command"),
        }
    return None


def _zap(run_folder: Path, rule: str, loc: Mapping[str, Any]) -> dict[str, Any] | None:
    path = confined(run_folder, "findings.run/tools/zap.out")
    doc = _cached(path, _parse_json) if path is not None else None
    if doc is None:
        return None
    method = str(loc.get("method") or "GET").upper()
    param = str(loc.get("param") or "")
    for site in (doc.get("site") or []) if isinstance(doc, dict) else []:
        for alert in site.get("alerts") or []:
            if str(alert.get("pluginid") or alert.get("alertRef") or "") != rule:
                continue
            for inst in alert.get("instances") or [{}]:
                same = (
                    (inst.get("uri") or "") == (loc.get("url") or "")
                    and str(inst.get("param") or "") == param
                    and str(inst.get("method") or "GET").upper() == method
                )
                if same:
                    return {
                        "plugin_id": rule,
                        "attack": inst.get("attack") or "",
                        "evidence": inst.get("evidence") or "",
                        "other_info": rules.html_text(
                            inst.get("otherinfo") or alert.get("otherinfo")
                        ),
                        "description": rules.html_text(alert.get("desc")),
                        "solution": rules.html_text(alert.get("solution")),
                        "references": rules.reference_urls(alert.get("reference")),
                        "confidence": str(alert.get("riskdesc") or "")
                        or str(alert.get("confidence") or ""),
                    }
    return None


def _poc_tool(
    run_folder: Path, finding: Mapping[str, Any], name: str, facts: Any
) -> dict[str, Any] | None:
    """sqlmap and dalfox keep no raw output: their payload comes from the finding's own evidence
    text and their PoC script from `dast/<tool>/poc-<id>.sh`."""
    out = facts(finding.get("evidence"))
    fid = finding.get("id")
    path = None
    if rules.valid_finding_id(fid):
        path = confined(run_folder, f"findings.run/dast/{name}/poc-{fid}.sh")
    script = None
    if path is not None and (data := _bytes(path)) is not None:
        shown, was_cut = rules.cut(data.decode("utf-8", errors="replace"), rules.POC_MAX)
        rel = path.relative_to(run_folder).as_posix()
        script = {"path": rel, "content": shown, "truncated": was_cut}
    if script is None and not any(v for v in out.values()):
        return None
    return {**out, "poc": script}


def _loc_key(loc: Mapping[str, Any]) -> tuple[str, int | None]:
    line = loc.get("line")
    return str(loc.get("path") or ""), line if isinstance(line, int) else None


def _semgrep(run_folder: Path, rule: str, loc: Mapping[str, Any]) -> dict[str, Any] | None:
    path = confined(run_folder, "findings.run/tools/semgrep.out")
    docs = _cached(path, _parse_json_stream) if path is not None else None
    where, line = _loc_key(loc)
    for doc in docs or []:
        for item in doc.get("results") or []:
            check = str(item.get("check_id") or "")
            same = check == rule or check.endswith("." + rule)
            if not (same and str(item.get("path") or "").removeprefix("./") == where):
                continue
            if (item.get("start") or {}).get("line") != line:
                continue
            extra = item.get("extra") if isinstance(item.get("extra"), Mapping) else {}
            lines = extra.get("lines")
            metavars = extra.get("metavars") if isinstance(extra.get("metavars"), Mapping) else {}
            return {
                "rule": check,
                "message": rules.cut(str(extra.get("message") or ""), rules.STEP_TEXT)[0],
                "matched_lines": lines
                if isinstance(lines, str) and lines != "requires login"
                else None,
                "metavariables": {
                    str(k): rules.cut(str((v or {}).get("abstract_content") or ""), FIELD_MAX)[0]
                    for k, v in list(metavars.items())[:20]
                    if isinstance(v, Mapping)
                },
            }
    return None


def _secret(
    run_folder: Path, finding: Mapping[str, Any], name: str, loc: Mapping[str, Any]
) -> dict[str, Any]:
    """Rule, path, line, commit, verification state and error; never the value. Fields are picked
    by name from the raw report (`Description`, `Entropy`, `VerificationError`), never copied."""
    where, line = _loc_key(loc)
    out: dict[str, Any] = {
        "name": name,
        "matched": True,
        "rule": finding.get("rule_id"),
        "path": where or None,
        "line": line,
        "commit": loc.get("commit"),
        "verified": None,  # the tool's own field when it records one, else not recorded
        "verification_error": None,
        "description": None,
        "entropy": None,
    }
    path = confined(run_folder, f"findings.run/tools/{name}.out")
    if path is None:
        return out
    if name == "gitleaks":
        leaks = _cached(path, _parse_json) or []
        for leak in leaks if isinstance(leaks, list) else []:
            if not isinstance(leak, dict) or leak.get("RuleID") != finding.get("rule_id"):
                continue
            if str(leak.get("File", "")).endswith(where) and leak.get("StartLine") == line:
                out["description"] = rules.cut(str(leak.get("Description") or ""), FIELD_MAX)[0]
                entropy = leak.get("Entropy")
                out["entropy"] = entropy if isinstance(entropy, int | float) else None
                break
        return out
    for item in _json_lines(path):
        meta = ((item.get("SourceMetadata") or {}).get("Data") or {}).values()
        found = next(iter(meta), {}) if meta else {}
        if not isinstance(found, dict) or not str(found.get("file", "")).endswith(where):
            continue
        if found.get("line") == line:
            if isinstance(item.get("Verified"), bool):
                out["verified"] = item["Verified"]
            if item.get("VerificationError"):
                out["verification_error"] = rules.cut(str(item["VerificationError"]), FIELD_MAX)[0]
            break
    return out


def _relative_to(uri: str, base_uri: str, base_path: str) -> str:
    """A flow step's path as the finding writes it: the part of the step's URI under the root
    that the finding's own URI shares (`file:///src/app.js` and `app.js` -> root `file:///src/`)."""
    plain = uri.removeprefix("file://")
    root = base_uri.removeprefix("file://")
    if base_path and root.endswith(base_path):
        prefix = root[: len(root) - len(base_path)]
        if prefix and plain.startswith(prefix):
            return plain[len(prefix) :]
    return plain


def codeql_flow(run_folder: Path, finding: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    """The first code flow of the finding's result in `tools/codeql.out` (source to sink): each
    step's path, line and message. None when the SARIF is gone or holds no flow for it."""
    if not any(
        isinstance(s, Mapping) and s.get("tool") == "codeql" for s in finding.get("sources") or []
    ):
        return None
    path = confined(run_folder, "findings.run/tools/codeql.out")
    docs = _cached(path, _parse_json_stream) if path is not None else None
    loc = finding.get("location") if isinstance(finding.get("location"), Mapping) else {}
    where, line = _loc_key(loc)
    for doc in docs or []:
        for run in doc.get("runs") or []:
            for result in run.get("results") or []:
                phys = ((result.get("locations") or [{}])[0]).get("physicalLocation") or {}
                uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
                if result.get("ruleId") != finding.get("rule_id"):
                    continue
                if (phys.get("region") or {}).get("startLine") != line:
                    continue
                if not (uri.removeprefix("file://").endswith(where) or where.endswith(uri)):
                    continue
                return _flow_steps(result, uri, where)
    return None


def _flow_steps(result: Mapping[str, Any], uri: str, where: str) -> list[dict[str, Any]] | None:
    flows = result.get("codeFlows") or []
    threads = (flows[0].get("threadFlows") or []) if flows else []
    steps: list[dict[str, Any]] = []
    for entry in (threads[0].get("locations") or []) if threads else []:
        spot = entry.get("location") or {}
        phys = spot.get("physicalLocation") or {}
        step_uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
        steps.append(
            {
                "path": _relative_to(step_uri, uri, where),
                "line": (phys.get("region") or {}).get("startLine"),
                "message": rules.cut(str((spot.get("message") or {}).get("text") or ""), FIELD_MAX)[
                    0
                ],
            }
        )
        if len(steps) == FLOW_MAX:
            break
    return steps or None


def flow_step_finding(run_folder: Path, finding: Mapping[str, Any], step: str) -> dict[str, Any]:
    """The finding with its location replaced by step `step` of its data flow, for the code
    excerpt route (`?step=N`). The path comes from the run's own SARIF, never from the client;
    the route's read rules still confine it to the repository. UsageError when it is no step."""
    flow = codeql_flow(run_folder, finding)
    if not step.isdigit() or flow is None or int(step) >= len(flow):
        raise UsageError("no such data-flow step")
    spot = flow[int(step)]
    return {**finding, "location": {"path": spot["path"], "line": spot["line"]}}
