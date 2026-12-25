"""Everything the page shows, as one JSON-able dict (S1). The scan data is read here and masked;
the page script only turns this dict into DOM nodes with `textContent`."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from assay import suppress
from assay.attack.words import WORDS as ATTACK_WORDS
from assay.attackmap import matrix as attack_matrix
from assay.controls import view as controls_view
from assay.grounding.words import GAP_WORDS
from assay.hunt import taskview as task_view
from assay.intel import view as intel_view
from assay.noise_labels import overlay
from assay.osvscan import remedy
from assay.output import run_dir_for
from assay.redact import Redactor, mask_query_secrets
from assay.report.evidence import attach_evidence
from assay.report.groups import MAX_OCCURRENCES, build_groups, counts
from assay.report.i18n import NOISE_UI, UI
from assay.report.i18n_evidence import EVIDENCE_UI
from assay.tools import canary

POC_MAX_BYTES = 64 * 1024
LINES = 20  # suppressed lines on the page, like the terminal summary


def _coverage_row(c: Mapping[str, Any]) -> dict[str, Any]:
    row = {k: c.get(k) for k in ("tool", "kind", "status", "reason", "notes")}
    if c.get("tool") == canary.NAME:  # oob-canary S4: a canary that did not run is said so
        row["reason"] = canary.not_run_text(c.get("status"), c.get("reason")) or row["reason"]
    return row


def load_findings(path: Path) -> dict[str, Any]:
    """The findings document, validated against findings.v1 (UsageError otherwise)."""
    from assay.hunt.run import load_document  # lazy: keeps `assay --help` fast (scan-speed S5)

    return load_document(path)


def make_redactor(env: Mapping[str, str] | None = None) -> Redactor:
    """Values that must never reach the page: the model and tool keys of the environment. The
    scan's own secrets are already masked in findings.json (gate criterion 6)."""
    from assay.hunt.run import SECRET_ENV

    source = os.environ if env is None else env
    return Redactor(source.get(k) for k in SECRET_ENV)


def _read_poc(base: Path, path: str) -> str | None:
    """The PoC script, read from the folder of findings.json and confined to it."""
    from assay.supply_chain.triage import read_confined

    got = read_confined(base, path)
    if isinstance(got, str):
        return None
    return got[0][:POC_MAX_BYTES].decode("utf-8", errors="replace")


def _attach_poc_content(groups: list[dict[str, Any]], base: Path) -> None:
    for g in groups:
        for o in g["occurrences"] + g["extra"]:
            if "poc" in o:
                o["poc"]["content"] = _read_poc(base, o["poc"]["path"])


def _run_day(document: Mapping[str, Any]) -> date | None:
    stamp = (document.get("run") or {}).get("finished_at")
    try:
        return date.fromisoformat(str(stamp)[:10])
    except ValueError:
        return None


def attach_intel(
    groups: list[dict[str, Any]], findings: list[Mapping[str, Any]], today: date | None
) -> list[dict[str, Any]]:
    """cve-enrichment S2 (criteria 26, 27): each occurrence whose finding has `intel` carries its
    closed view; returns the rows of findings that report one advisory on one package@version
    (`same_as`). Nothing is added for a document without intel, and no count changes."""
    occ_by_id: dict[str, list[dict[str, Any]]] = {}
    for g in groups:
        for o in (*g["occurrences"], *g["extra"]):
            occ_by_id.setdefault(o["id"], []).append(o)
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f in findings:
        block = intel_view.safe(f.get("intel"), today)
        if block is None:
            continue
        for o in occ_by_id.get(f["id"], ()):
            o["intel"] = block
        if not block["same_as"]:
            continue
        loc = f.get("location") or {}
        package = str(loc.get("package") or "")
        version = str(loc.get("version") or loc.get("installed_version") or "")
        row = rows.setdefault(
            (block["canonical"], package, version),
            {
                "canonical": block["canonical"],
                "links": block["links"][:1],
                "package": package,
                "version": version,
                "findings": [],
                "tools": [],
            },
        )
        row["findings"].append({"id": f["id"], "severity": f["severity"]})
        for s in f.get("sources") or []:
            if s.get("tool") and s["tool"] not in row["tools"]:
                row["tools"].append(s["tool"])
    return [r for r in rows.values() if len(r["findings"]) > 1]


HUNT_COVERAGE_ROWS = 200  # criterion 37


def hunt_coverage_view(findings_path: Path) -> dict[str, Any] | None:
    """AD-325, criterion 37: the counts and the `not_attempted` rows of `hunt/coverage.json`,
    capped at 200 rows with the number cut; None when the run has no hunt coverage."""
    try:
        matrix = json.loads(
            (run_dir_for(findings_path) / "hunt" / "coverage.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError):
        return None
    if not isinstance(matrix, dict) or not isinstance(matrix.get("rows"), list):
        return None
    missed = [
        r["path"] for r in matrix["rows"] if r.get("known") and r.get("status") == "not_attempted"
    ]
    return {
        "recorded": bool(matrix.get("recorded")),
        "url_list": bool(matrix.get("url_list")),
        "known": int(matrix.get("known") or 0),
        "attempted": int(matrix.get("attempted") or 0),
        "not_attempted": int(matrix.get("not_attempted") or 0),
        "paths": len(matrix["rows"]),
        "rows": missed[:HUNT_COVERAGE_ROWS],
        "cut": max(0, len(missed) - HUNT_COVERAGE_ROWS),
    }


HUNT_TASK_ROWS = 200  # criterion 57


def hunt_tasks_view(findings_path: Path) -> dict[str, Any] | None:
    """hunt-tasks criteria 57 and 58: the rows of `hunt/tasks.json`, capped at 200 with the number
    cut; None when the file is missing, malformed or has another schema."""
    doc = task_view.read(run_dir_for(findings_path) / "hunt")
    if doc is None:
        return None
    rows = []
    for r in doc["tasks"][:HUNT_TASK_ROWS]:
        target = r.get("target") or {}
        spent = r.get("spent") or {}
        rows.append(
            {
                "id": r["id"],
                "class": r.get("class"),
                "target": " ".join(
                    str(x)
                    for x in (target.get("method"), target.get("path") or target.get("finding"))
                    if x
                ),
                "state": r.get("state"),
                "reason": r.get("reason"),
                "cost": spent.get("usd"),
                "requests": spent.get("requests"),
                "evidence": list(r.get("evidence") or []),
            }
        )
    return {
        **task_view.counts(doc),
        "rows": rows,
        "cut": max(0, len(doc["tasks"]) - HUNT_TASK_ROWS),
    }


def hunt_egress_view(document: Mapping[str, Any], findings_path: Path) -> dict[str, Any] | None:
    """Criterion 32: the hunter ledger's `egress` block and the hosts of `hunt/egress.json`;
    None when the ledger has no `egress` (an older hunt)."""
    entry = next((c for c in document["coverage"] if c.get("tool") == "hunter"), None)
    block = entry.get("egress") if entry else None
    if not isinstance(block, dict):
        return None
    hosts: list[str] = []
    try:
        saved = json.loads(
            (run_dir_for(findings_path) / "hunt" / "egress.json").read_text(encoding="utf-8")
        )
        if isinstance(saved.get("hosts"), list):
            hosts = [str(h) for h in saved["hosts"]][:20]
    except (OSError, ValueError, AttributeError):
        pass
    return {
        "self_test": block.get("self_test"),
        "probes": block.get("probes"),
        "blocked": block.get("blocked"),
        "attempts_blocked": block.get("attempts_blocked"),
        "hosts": hosts,
    }


def access_view(document: Mapping[str, Any]) -> dict[str, Any] | None:
    """access-probes (criterion 29): the access findings with rule, URL path, state and the replay
    file, and the tested and not-tested lines of the run notes. None when there is neither."""
    from assay.controls.probes.accesslib import ACCESS_RULES

    items = []
    for f in document.get("findings") or []:
        if f.get("rule_id") not in ACCESS_RULES:
            continue
        poc = f.get("poc") if isinstance(f.get("poc"), Mapping) else {}
        loc = f.get("location") if isinstance(f.get("location"), Mapping) else {}
        items.append(
            {
                "rule": f["rule_id"],
                "path": str(loc.get("url") or ""),
                "state": f.get("state"),
                "replay": poc.get("path"),
            }
        )
    notes = [
        str(n)
        for c in document.get("coverage") or []
        if c.get("tool") == "controls"
        for n in c.get("notes") or []
        if str(n).startswith("access-probes:")
    ]
    notes = list(dict.fromkeys(notes))
    if not items and not notes:
        return None
    return {"items": items[:LINES], "more": max(0, len(items) - LINES), "notes": notes[:LINES]}


def build_report_data(
    document: Mapping[str, Any],
    findings_path: Path,
    lang: str = "en",
    guides: Mapping[str, Any] | None = None,
    guide_errors: Mapping[str, str] | None = None,
    redactor: Redactor | None = None,
    notes: Mapping[str, Mapping[str, Any]] | None = None,
    labels: Mapping[str, Mapping[str, Any]] | None = None,
    *,
    include_evidence: bool = True,
) -> dict[str, Any]:
    """`guides` maps a group key to its rendered guide blocks (S3); `guide_errors` maps a group key
    to the reason it has none; `notes` maps a finding id to the user's note (web-mode S2);
    `labels` maps a finding id to the user's noise label (the shown hint moves, the recorded
    signals do not; false-positive-reduction S3)."""
    from assay.rdjson import recorded_new_ids  # lazy: it imports this module back

    redactor = redactor or make_redactor()
    findings = document["findings"]
    groups = build_groups(overlay(findings, labels or {}), lang)
    _attach_poc_content(groups, findings_path.parent)
    if notes:
        for g in groups:
            for o in g["occurrences"] + g["extra"]:
                if o["id"] in notes:
                    o["note"] = {k: notes[o["id"]].get(k) for k in ("status", "text", "at")}
    for g in groups:
        if guides and g["key"] in guides:
            g["guide"] = guides[g["key"]]
        elif guide_errors and g["key"] in guide_errors:
            g["guide_error"] = guide_errors[g["key"]]
    run, target = document["run"], document["target"]
    new_ids = recorded_new_ids(document)
    if new_ids is not None:  # a run compared with a base: the gate covered only these
        for g in groups:
            for o in g["occurrences"] + g["extra"]:
                o["new"] = o["id"] in new_ids
    marked = [f for f in findings if suppress.mark_state(f) is not None]
    held = (
        {
            **suppress.block(marked),
            "items": [
                {
                    "status": f["suppression"].get("status"),
                    "severity": f["severity"],
                    "id": f["id"],
                    "title": f["title"],
                    "reason": f["suppression"].get("reason"),
                    "until": f["suppression"].get("until"),
                    "state": f["suppression"].get("state"),
                }
                for f in marked[:LINES]
            ],
            "more": max(0, len(marked) - LINES),
        }
        if marked
        else None
    )
    data = {
        "lang": lang,
        "ui": {
            **UI[lang],
            **{f"gap_{k}": v for k, v in GAP_WORDS[lang].items()},
            **(
                NOISE_UI[lang] if any(isinstance(f.get("noise"), Mapping) for f in findings) else {}
            ),
            # exploit-narrative S3: only a run that carries an `attack` block gets its words
            **(ATTACK_WORDS[lang] if any("attack" in f for f in findings) else {}),
        },
        "limit": MAX_OCCURRENCES,
        "header": {
            "target": target["source"],
            "commit": target.get("commit"),
            "ref": target.get("ref"),
            "date": run["finished_at"],
            "exit_code": run["exit_code"],
            "exit_reason": run["exit_reason"],
        },
        "counts": counts(findings),
        "coverage": [_coverage_row(c) for c in document["coverage"]],
        "groups": groups,
    }
    if new_ids is not None:
        # what the report lists: a suppressed one, or one a view left out, is not counted
        data["introduced"] = sum(
            1
            for f in findings
            if f["id"] in new_ids and f["state"] != "rejected" and not suppress.is_suppressed(f)
        )
    if held is not None:
        data["suppressed"] = held
    hunted = hunt_coverage_view(findings_path)
    if hunted is not None and any(c.get("tool") == "hunter" for c in document["coverage"]):
        data["hunt_coverage"] = hunted
    tasked = hunt_tasks_view(findings_path)
    if tasked is not None and any(c.get("tool") == "hunter" for c in document["coverage"]):
        data["hunt_tasks"] = tasked
    egress = hunt_egress_view(document, findings_path)
    if egress is not None:
        data["hunt_egress"] = egress
    # app-controls S3c: the section is always there; no block says "not run", never zero counts
    shown = controls_view.view(document.get("controls"))
    data["controls"] = shown if shown is not None else {"not_run": True, "flag": controls_view.FLAG}
    access = access_view(document)
    if access is not None:
        data["access"] = access
    upgrades = [i for i in document.get("remediation") or [] if isinstance(i, Mapping)]
    if upgrades:  # osv-native S3: one line per item, in the order of the run
        data["fixes"] = {
            "header": remedy.header(upgrades),
            "lines": [remedy.line(i).strip() for i in upgrades],
        }
    if any(f.get("attack_techniques") for f in document.get("findings") or []):
        shown = attack_matrix.build_matrix(document["findings"])  # attack-map S2: none without it
        data["attack"] = {
            "tactics": [
                {
                    "tactic": x["tactic"],
                    "name": x["name"],
                    "techniques": [
                        {"id": t["id"], "name": t["name"], "count": t["count"]}
                        for t in x["techniques"]
                    ],
                }
                for x in shown["tactics"]
            ],
            "unmapped": shown["unmapped"],
            "no_cwe": shown["no_cwe"],
        }
    same = attach_intel(groups, findings, _run_day(document))
    if same:
        data["same_advisory"] = same
    if include_evidence:
        dropped = attach_evidence(groups, findings, findings_path.parent, _run_day(document))
        if dropped is not None:
            data["evidence_note"] = dropped
        if dropped is not None or any(
            "evidence_detail" in o for g in groups for o in g["occurrences"] + g["extra"]
        ):  # the header note is worded from the same table, even when every block was left out
            data["ui"].update(EVIDENCE_UI[lang])
    return _mask(data, redactor)


def _mask(data: Any, redactor: Redactor) -> Any:
    """Mask registered secrets and query-string secrets in one pass without JSON round-tripping."""
    walked = redactor.walk(data)

    def _walk_query(value: Any) -> Any:
        if isinstance(value, str):
            return mask_query_secrets(value) if ("?" in value or "&" in value) else value
        if isinstance(value, dict):
            return {
                (
                    mask_query_secrets(k) if isinstance(k, str) and ("?" in k or "&" in k) else k
                ): _walk_query(v)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [_walk_query(v) for v in value]
        return value

    return _walk_query(walked)
