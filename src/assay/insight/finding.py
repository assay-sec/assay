"""The detail of one finding (web-redesign door 5): the masked finding, the other findings of the
same run with the same rule, and its history across the most recent runs. Pure rules; the web
route and `assay finding` call the same functions."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from assay.attack import view as attack_view
from assay.attackmap import store as attackmap_store
from assay.attackmap import view as attackmap_view
from assay.cli_clean import clean
from assay.config import UsageError
from assay.grounding.applies import applicable
from assay.grounding.compute import evidence_line
from assay.insight import priority
from assay.insight.cache import DOCS
from assay.insight.evidence import build_evidence
from assay.insight.evidence_render import evidence_lines as evidence_text_lines
from assay.insight.trends import MAX_RUNS
from assay.intel import view as intel_view
from assay.intel.store import Store
from assay.model import SEVERITY_RANK
from assay.noise.triage import collapses, uncollapses
from assay.noise_labels import effective, labels_of
from assay.redact import Redactor, mask_query_secrets, mask_secrets_walk
from assay.report.data import make_redactor
from assay.retest import view as retest_view
from assay.runs import _brief, is_scoped, resolve_run, run_ids
from assay.tools import canary

MAX_OCCURRENCES = 20
EVIDENCE_CHARS = 500


class UnknownFinding(UsageError):
    """The id is not a finding of the run (HTTP 404, CLI exit 2)."""


def mask_payload(value: Any, redactor: Redactor | None = None) -> Any:
    """The redactor, Assay's own masking and the URL query pass, as `run_view` does."""
    walked = mask_secrets_walk((redactor or make_redactor()).walk(value))
    return json.loads(mask_query_secrets(json.dumps(walked)))


def occurrences_of(doc: Mapping[str, Any], finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Up to 20 other findings of the run with the same `kind` and `rule_id`, by severity (worst
    first) then id. A finding without a `rule_id` has none."""
    rule = finding.get("rule_id")
    if not rule:
        return []
    same = [
        f
        for f in doc.get("findings", [])
        if f["id"] != finding["id"]
        and f.get("kind") == finding["kind"]
        and f.get("rule_id") == rule
    ]
    same.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["id"]))
    return [_brief(f) for f in same[:MAX_OCCURRENCES]]


def history_of(repo: Path, finding_id: str) -> list[dict[str, Any]]:
    """One row per run among the 50 most recent readable ones, oldest first."""
    rows: list[dict[str, Any]] = []
    for run_id in run_ids(repo):  # newest first
        if len(rows) == MAX_RUNS:
            break
        path = resolve_run(repo, run_id)
        if path is None:
            continue
        try:
            doc = DOCS.read(path)
        except UsageError:
            continue
        if is_scoped(doc):  # triggers: absent from a partial run does not mean fixed
            continue
        hit = next((f for f in doc.get("findings", []) if f.get("id") == finding_id), None)
        rows.append(
            {
                "run": run_id,
                "date": (doc.get("run") or {}).get("finished_at"),
                "present": hit is not None,
                "severity": hit["severity"] if hit else None,
                "state": hit["state"] if hit else None,
            }
        )
    rows.reverse()
    return rows


def build_finding_detail(
    repo: Path,
    findings_path: Path,
    finding_id: str,
    redactor: Redactor | None = None,
    *,
    with_evidence: bool = False,
    full: bool = False,
    all_steps: bool = False,
) -> dict[str, Any]:
    """`FindingDetail`; UsageError when findings.json cannot be read, UnknownFinding when the id
    is not in the run. The evidence is cut to 500 characters before it is masked. `with_evidence`
    adds the `evidence` object (finding-evidence door 2; the web page asks for it on its own
    route), with each body up to 64 KiB when `full`."""
    doc = DOCS.read(findings_path)
    hit = next((f for f in doc.get("findings", []) if f.get("id") == finding_id), None)
    if hit is None:
        raise UnknownFinding(f"unknown finding {finding_id!r} in run {findings_path.parent.name}")
    finding = dict(hit)
    block = finding.get("noise")
    mark = labels_of(repo).get(finding_id)
    if isinstance(block, Mapping) and (
        mark is not None or collapses(finding) or uncollapses(finding)
    ):
        # the user's own label (from ~/.assay only) and a model verdict that collapses (S6)
        finding["noise"] = effective(block, mark, finding)
    if isinstance(finding.get("evidence"), str):
        finding["evidence"] = finding["evidence"][:EVIDENCE_CHARS]
    shown = canary.display_evidence(finding)  # oob-canary S4: the explanation comes first
    if shown is not None:
        finding["evidence"] = shown
    if "intel" in finding:  # cve-enrichment S2: the closed view, links rebuilt from the ids
        finished = str((doc.get("run") or {}).get("finished_at") or "")[:10]
        try:
            today = date.fromisoformat(finished)
        except ValueError:
            today = None
        closed = intel_view.safe(finding["intel"], today)
        if closed is None:
            del finding["intel"]
        else:
            finding["intel"] = closed
    if "attack" in finding:  # exploit-narrative S3: the closed view, or nothing
        closed_attack = attack_view.safe(finding["attack"])
        if closed_attack is None:
            del finding["attack"]
        else:
            finding["attack"] = closed_attack
    if "attack_techniques" in finding:  # attack-map S1: the closed view, or nothing
        techniques = attackmap_view.safe(finding["attack_techniques"])
        if techniques:
            finding["attack_techniques"] = techniques
        else:
            del finding["attack_techniques"]
    note = attackmap_view.note_for(finding, attackmap_store.load(Store()))
    finished = str((doc.get("run") or {}).get("finished_at") or "")[:10]
    try:
        scored_on: date | None = date.fromisoformat(finished)
    except ValueError:
        scored_on = None
    detail = {
        "run": findings_path.parent.name,
        "finding": finding,
        "priority": priority.priority(hit, None, scored_on),  # AD-293: report time, not stored
        "occurrences": occurrences_of(doc, hit),
        "history": history_of(repo, finding_id),
    }
    if note is not None:  # attack-map: an installed map that links nothing says so
        detail["attack_map"] = note
    retests = retest_view.read_results(repo, finding_id)  # criterion 21: advisory, apart
    if retests:
        detail["retests"] = retests
    if with_evidence:
        detail["evidence"] = build_evidence(
            findings_path.parent, hit, full=full, today=scored_on, all_steps=all_steps
        )
    return mask_payload(detail, redactor)


def _run_day(doc: Mapping[str, Any]) -> date | None:
    try:
        return date.fromisoformat(str((doc.get("run") or {}).get("finished_at") or "")[:10])
    except ValueError:
        return None


def build_evidence_detail(
    findings_path: Path,
    finding_id: str,
    redactor: Redactor | None = None,
    *,
    full: bool = False,
    all_steps: bool = False,
) -> dict[str, Any]:
    """`{run, id, kind, evidence}` for the evidence route (door 1), masked; UsageError when
    findings.json cannot be read, UnknownFinding when the id is not in the run."""
    doc = DOCS.read(findings_path)
    hit = next((f for f in doc.get("findings", []) if f.get("id") == finding_id), None)
    if hit is None:
        raise UnknownFinding(f"unknown finding {finding_id!r} in run {findings_path.parent.name}")
    answer = {
        "run": findings_path.parent.name,
        "id": finding_id,
        "kind": hit.get("kind"),
        "evidence": build_evidence(
            findings_path.parent, hit, full=full, today=_run_day(doc), all_steps=all_steps
        ),
    }
    return mask_payload(answer, redactor)


def evidence_lines(f: Mapping[str, Any]) -> list[str]:
    """The advisory evidence block as text (grounding S4, criterion 43); never read by a gate."""
    line = evidence_line(f)
    if line == "evidence: not computed":
        return [line]
    head, _, gaps = line.partition("; ")
    out = [f"{head} (advisory)"]
    if gaps:  # only the gaps that apply to the kind (door 3), as the page lists them
        keep = applicable(gaps.removeprefix("gaps: ").split(", "), str(f.get("kind")))
        if keep:
            out.append("gaps: " + ", ".join(keep))
    return out


def triage_lines(f: Mapping[str, Any]) -> list[str]:
    """The model verdict as text (false-positive-reduction S6, criterion 55): advisory, beside the
    signals and never in place of them."""
    block = f.get("triage")
    if not isinstance(block, Mapping) or not block.get("verdict"):
        return []
    lines = [f"Model verdict (advisory): {block.get('verdict')}, {block.get('model')}"]
    codes = block.get("reason_codes")
    if isinstance(codes, list) and codes:
        lines.append(
            f"  reasons: {', '.join(str(c) for c in codes)}; confidence {block.get('confidence')}"
        )
    return lines


def noise_lines(f: Mapping[str, Any]) -> list[str]:
    """The noise block as text (false-positive-reduction S3, criterion 32): the hint, the user's
    label, each signal with its reason, and the twin finding."""
    block = f.get("noise")
    if not isinstance(block, Mapping):
        return []
    head = f"noise: {block.get('hint')} (score {block.get('score')})"
    if block.get("floor"):
        head += f", never grouped as noise: {block['floor']}"
    lines = [head]
    label = block.get("label")
    if isinstance(label, Mapping) and label.get("label"):
        lines.append(
            f"  marked {label['label']} by you (recorded hint: {block.get('recorded_hint')})"
        )
    for sig in block.get("signals", []):
        lines.append(f"  {sig.get('effect')}: {sig.get('code')} - {sig.get('reason')}")
    if block.get("duplicate_of"):
        lines.append(f"  also reported as finding {block['duplicate_of']}")
    return lines


def intel_lines(f: Mapping[str, Any]) -> list[str]:
    """The intel block as text lines, from its closed view; none for a finding without one."""
    block = intel_view.safe(f.get("intel"))
    if block is None:
        return []
    lines = [f"advisory: {block['canonical']} ({block['status']}, as of {block['as_of']})"]
    lines += [f"  {link['url']}" for link in block["links"]]
    for c in block["cvss"]:
        lines.append(f"  cvss {c['score'] if c['score'] is not None else 'n/a'} {c['vector']}")
    if block["kev"]:
        lines.append(f"  KEV, due {block['kev']['due']}")
    if block["epss"]:
        lines.append(f"  EPSS {block['epss']['score']}")
    for fix in block["fixed_in"]:
        lines.append(f"  fixed in {', '.join(fix['versions'])}")
    lines.append(f"  affected: {block['affected_check']}")
    if block.get("published"):
        lines.append(f"  published {block['published']}, modified {block.get('modified') or '-'}")
    for src in block.get("sources") or []:
        lines.append(f"  source {src['name']} fetched {src.get('fetched') or '-'}")
    return lines


def priority_lines(block: Mapping[str, Any] | None) -> list[str]:
    """The advisory score and its factor table (AD-290); never read by the gate."""
    if not block:
        return []
    lines = [f"priority: {block['score']} ({block['band']}) - advisory, not the gate"]
    lines += [f"  {w['points']:+d} {w['factor']}: {w['text']}" for w in block["why"]]
    return lines


def render_finding(detail: Mapping[str, Any], full: bool = False) -> str:
    """Title, severity, location, evidence, occurrences and history, as text."""
    f = detail["finding"]
    loc = f.get("location") or {}
    where = ":".join(str(loc[k]) for k in ("path", "url", "file", "line") if loc.get(k)) or "-"
    tools = ", ".join(sorted({s["tool"] for s in f.get("sources", [])})) or "-"
    lines = [
        f"{f['title']}",
        f"id {f['id']}  run {detail['run']}",
        f"severity: {f['severity']}  state: {f['state']}  kind: {f['kind']}",
        f"rule: {f.get('rule_id') or '-'}  tools: {tools}",
        f"location: {where}",
    ]
    if f.get("evidence"):
        lines.append(f"evidence: {f['evidence']}")
    lines += priority_lines(detail.get("priority"))
    if detail.get("retests"):
        lines += retest_view.line(detail["retests"][0])
    lines += evidence_lines(f)
    lines += noise_lines(f)
    lines += triage_lines(f)
    lines += attack_view.lines(f.get("attack"))
    lines += attackmap_view.lines(f.get("attack_techniques"))
    unlinked = attackmap_view.note_text(detail.get("attack_map"))
    if unlinked:
        lines.append(unlinked)
    lines += intel_lines(f)
    lines += evidence_text_lines(detail.get("evidence"), full)
    lines.append(f"occurrences ({len(detail['occurrences'])}):")
    for o in detail["occurrences"]:
        lines.append(f"  {o['severity']:<9}{o['id']}  {o['title']} ({o['where']})")
    if not detail["occurrences"]:
        lines.append("  none")
    lines.append("history:")
    previous = None
    for row in detail["history"]:
        if not row["present"]:
            what = "absent"
        else:
            what = f"{row['severity']} ({row['state']})"
            if previous and previous != row["severity"]:
                what = f"{previous} -> {row['severity']} ({row['state']})"
            previous = row["severity"]
        lines.append(f"  {row['run']}  {what}")
    return clean("\n".join(lines))
