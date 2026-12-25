"""finding-evidence (AD-480): everything a run recorded that proves or explains a finding, built on
read from the run folder's own files. Nothing here is written by a scan, and no part changes a
state, a severity, a gate, a noise hint or the grounding. Every file is opened through a confined
reader (no symlink, no client path: the paths are built from the finding id), a missing or
unreadable file leaves that part `None` (the page says "not recorded in this run"), and the caller
masks the whole answer (`assay.insight.finding.build_evidence_detail`).

`evidence` object, `v: 1` (additive): {v, kind, proof?, trajectory?, tool?, flow?, advisory?, gaps,
signals, notes}."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from assay.insight import evidence_rules as rules
from assay.insight.evidence_tools import build_tool, codeql_flow
from assay.intel import view as intel_view
from assay.redact import mask_secrets
from assay.web.hunt_view import PAGE_MAX, _read_tasks, build_timeline, hunt_dir_of

SCHEMA = 1
ACCOUNT_MAX = 8_000
RUN_FILES_MAX = 10
MAX_EVENTS = 1_500


def build_evidence(
    run_folder: Path,
    finding: Mapping[str, Any],
    *,
    full: bool = False,
    today: date | None = None,
    all_steps: bool = False,
) -> dict[str, Any]:
    """The `evidence` object of one finding of the run in `run_folder`. `full` serves each body up
    to what the recorder kept (64 KiB) instead of its first 4 096 characters; the timeline carries
    the last 50 steps (`trajectory.total` says how many exist) unless `all_steps`."""
    kind = str(finding.get("kind"))
    grounding = finding.get("grounding") if isinstance(finding.get("grounding"), Mapping) else {}
    advisory = grounding.get("advisory") if isinstance(grounding.get("advisory"), Mapping) else {}
    noise = finding.get("noise") if isinstance(finding.get("noise"), Mapping) else {}
    out: dict[str, Any] = {"v": SCHEMA, "kind": kind}
    notes: list[str] = []
    if isinstance(finding.get("poc"), Mapping) and rules.valid_finding_id(finding.get("id")):
        out["proof"] = _hunter_proof(run_folder, finding, full, notes)
    tool = build_tool(run_folder, finding, full)
    if tool is not None:
        out["tool"] = tool
    flow = codeql_flow(run_folder, finding)
    if flow:
        out["flow"] = flow
    if "intel" in finding:  # an advisory finding: the whole closed view (criterion 21)
        closed = intel_view.safe(finding["intel"], today)
        if closed is not None:
            out["advisory"] = closed
    if _is_hunter(finding):
        out["trajectory"] = _trajectory(run_folder, finding, all_steps)
    out["gaps"] = rules.gap_rows(advisory.get("gaps") or [], kind)
    out["signals"] = rules.signal_rows(noise.get("signals") or [])
    out["notes"] = notes
    return out


def _is_hunter(finding: Mapping[str, Any]) -> bool:
    sources = finding.get("sources")
    return isinstance(sources, list) and any(
        isinstance(x, Mapping) and x.get("tool") == "hunter" for x in sources
    )


def _hunter_id(finding: Mapping[str, Any]) -> str:
    """The id under which hunt proof/replay/trajectory files are indexed (for merged findings,
    the hunter candidate id rather than the scanner finding id)."""
    poc = finding.get("poc")
    if isinstance(poc, Mapping):
        cid = poc.get("candidate_id")
        if isinstance(cid, str) and cid:
            return cid
        path = poc.get("path")
        if isinstance(path, str) and "/hunt/pocs/" in path and path.endswith(".sh"):
            stem = Path(path).stem
            if stem:
                return stem
    return str(finding.get("id"))


def _trajectory(
    run_folder: Path, finding: Mapping[str, Any], all_steps: bool = False
) -> dict[str, Any]:
    """How the model got to the finding (criteria 11-13): the steps of the task whose `candidates`
    hold the finding id, read from the transcript with the dashboard's own reader. Apart from the
    proof: this is the model's account of its work, not evidence. `task` is None when no task
    recorded this id (a finding merged by `same_problem` keeps another id)."""
    out: dict[str, Any] = {"task": None, "hypothesis": None, "total": 0, "steps": []}
    hunt = hunt_dir_of(run_folder)
    if hunt is None:
        out["reason"] = rules.NOT_RECORDED
        return out
    hid = _hunter_id(finding)
    fids = {str(finding.get("id")), hid}
    task = next(
        (r for r in _read_tasks(hunt) if any(x in (r.get("candidates") or []) for x in fids)),
        None,
    )
    if task is None:
        out["reason"] = "no_task"
        return out
    out["task"] = task["id"]
    hypothesis = task.get("hypothesis")
    out["hypothesis"] = hypothesis if isinstance(hypothesis, str) else None
    events: list[dict[str, Any]] = []
    start = 0
    while len(events) < MAX_EVENTS:
        page = build_timeline(run_folder, task["id"], None, start, PAGE_MAX)
        if page is None:
            break
        events += page["events"]
        if page["next"] is None:
            break
        start = page["next"]
    steps = rules.steps_of(events)
    out["total"] = len(steps)
    out["steps"] = steps if all_steps else steps[-rules.PAGE_STEPS :]
    return out


def _confined(base: Path, relative: str) -> tuple[bytes, bool] | str:
    from assay.supply_chain.triage import read_confined  # imports the model SDKs (scan-speed S5)

    return read_confined(base, relative)


def _read_text(base: Path, relative: str, limit: int) -> tuple[str, bool] | None:
    """A text file under `base`, cut at `limit` characters, or None when it cannot be read."""
    got = _confined(base, relative)
    if isinstance(got, str):
        return None
    return rules.cut(got[0].decode("utf-8", errors="replace"), limit)


def _read_records(base: Path, relative: str) -> list[dict[str, Any]] | None:
    got = _confined(base, relative)
    if isinstance(got, str):
        return None
    out = []
    for line in got[0].decode("utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out


def _hunter_proof(
    run_folder: Path, finding: Mapping[str, Any], full: bool, notes: list[str]
) -> dict[str, Any]:
    poc = finding["poc"]
    fid = _hunter_id(finding)
    hunt = hunt_dir_of(run_folder)
    method, path, param = rules.location_of(finding)
    oracle = poc.get("oracle") if isinstance(poc.get("oracle"), Mapping) else {}
    check = oracle.get("check")
    script = log_text = None
    log_facts: dict[str, Any] = {}
    exchanges: list[dict[str, Any]] = []
    matches: list[dict[str, Any]] = []
    if hunt is None:
        notes.append("the run has no hunt folder")
    else:
        got = _read_text(hunt, f"pocs/{fid}.sh", rules.POC_MAX)
        if got is not None:
            script = {
                "path": f"findings.run/hunt/pocs/{fid}.sh",
                "content": got[0],
                "truncated": got[1],
            }
        got = _read_text(hunt, f"replays/{fid}.log", rules.LOG_MAX)
        if got is not None:
            log_text = {
                "path": f"findings.run/hunt/replays/{fid}.log",
                "content": got[0],
                "truncated": got[1],
            }
            log_facts = rules.parse_replay_log(got[0])
        runs = int(poc["runs"]) if isinstance(poc.get("runs"), int) else 3
        roles = [(f"run{n}", f"{fid}_{n}", f"{fid}:{n}") for n in range(1, min(runs, 10) + 1)]
        roles += [
            ("control", f"control_{fid}", f"control:{fid}"),
            ("twin", f"twin_{fid}", f"twin:{fid}"),
        ]
        for role, stem, label in roles:
            records = _read_records(hunt, f"recordings/{stem}.jsonl")
            for record in rules.at_location(records or [], method, path):
                if record.get("label") not in (None, label):
                    continue
                item = _exchange(role, record, check, param, full)
                exchanges.append(item["exchange"])
                matches += item["matches"]
    twin = _twin(log_facts.get("twin"), exchanges)
    reliability = poc.get("reliability")
    verdict = (
        f"reproduced ({reliability})"
        if poc.get("replayed") and reliability
        else log_facts.get("verdict")
    )
    account = finding.get("evidence")
    proof: dict[str, Any] = {
        "verdict": verdict,
        "replayed": poc.get("replayed") is True,
        "runs": poc.get("runs"),
        "passed": poc.get("passed"),
        "reliability": reliability,
        "control": _control(log_facts.get("control")),
        "twin": twin,
        "oracle": {
            "check": check,
            "result": oracle.get("result"),
            "detail": oracle.get("detail"),
            "matches": matches,
        },
        "quotes": poc.get("quotes"),
        "poc": script,
        "replay_log": log_text,
        "exchanges": exchanges,
        "account": _account(account),
    }
    return proof


def _account(text: object) -> dict[str, Any] | None:
    if not isinstance(text, str) or not text:
        return None
    shown, was_cut = rules.cut(text, ACCOUNT_MAX)
    return {"text": shown, "truncated": was_cut}


def _control(control: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not control or not control.get("run"):
        return None
    return {
        "exit": control.get("exit"),
        "timed_out": control.get("timed_out"),
        "summary": rules.control_summary(control),
    }


def _twin(twin: Mapping[str, Any] | None, exchanges: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The benign twin from the log, with `signature`: `absent` or `present` read from its recorded
    body, None when its exchange was not recorded."""
    if not twin:
        return None
    seen = next((e for e in exchanges if e["role"] == "twin"), None)
    signature = None
    if seen is not None:
        signature = "present" if seen["resp_body"]["matches"] else "absent"
    return {
        "benign_value": twin.get("benign_value"),
        "exit": twin.get("exit"),
        "rewrites": twin.get("rewrites"),
        "skipped": twin.get("skipped"),
        "signature": signature,
        "summary": rules.twin_summary(twin),
    }


def _exchange(
    role: str, record: Mapping[str, Any], check: object, param: str | None, full: bool
) -> dict[str, Any]:
    """One recorded exchange as shown, and the oracle's matches inside its shown body."""
    state = str(record.get("resp_body_state") or "readable")
    decoded = record.get("resp_body_decoded")
    raw = decoded if isinstance(decoded, str) else str(record.get("resp_body_head") or "")
    body = mask_secrets(raw) if state == "readable" else ""
    shown = rules.BODY_RECORDED if full else rules.BODY_SHOWN
    head, was_cut = rules.cut(body, shown)
    query = str(record.get("query") or "")
    spans = rules.signature_spans(str(check) if check else None, body, query, param)
    found = rules.match_rows(role, body, spans, len(head))
    length = record.get("resp_body_len")
    req_head, req_cut = rules.cut(mask_secrets(str(record.get("req_body_head") or "")), 4_096)
    exchange = {
        "role": role,
        "method": str(record.get("method", "")),
        "path": str(record.get("path", "")),
        "query": query,
        "query_decoded": rules.decode_query(query),
        "status": record.get("status"),
        "req_body_head": req_head,
        "req_body_truncated": req_cut,
        "req_has_credentials": record.get("req_has_credentials") is True,
        "resp_headers": record.get("resp_headers")
        if isinstance(record.get("resp_headers"), dict)
        else {},
        "resp_body": {
            "head": head,
            "len": length if isinstance(length, int) else None,
            "truncated": record.get("resp_body_truncated") is True,
            "state": state,
            "cut": was_cut,
            "matches": len(spans),
        },
    }
    return {"exchange": exchange, "matches": found}
