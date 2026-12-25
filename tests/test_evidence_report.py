"""finding-evidence S6 (criteria 27, 28): the evidence block in report.html."""

from __future__ import annotations

import json
from pathlib import Path

from assay.report import evidence as rep
from assay.report.data import build_report_data
from assay.report.render import render_html
from tests.evidence_support import RUN, hunter_finding, make_hunt_repo
from tests.js_support import run_node
from tests.web_support import document


def data_of(tmp_path: Path) -> dict:
    f = hunter_finding()
    repo = make_hunt_repo(tmp_path, [f])
    doc = document([f])
    return build_report_data(doc, repo / ".assay" / "runs" / RUN / "findings.json")


def occurrences(data: dict) -> list[dict]:
    return [o for g in data["groups"] for o in g["occurrences"] + g["extra"]]


def test_occurrence_carries_collapsed_evidence(tmp_path: Path) -> None:  # criterion 27
    data = data_of(tmp_path)
    detail = occurrences(data)[0]["evidence_detail"]
    assert detail["proof"]["verdict"] and "ev_block" in data["ui"]
    html = render_html(data)
    assert "evidence-block" in html and "ev_proof" in html


def test_bodies_cut_at_4096(tmp_path: Path) -> None:  # criterion 27
    detail = occurrences(data_of(tmp_path))[0]["evidence_detail"]
    for e in detail["proof"]["exchanges"]:
        assert len(e["resp_body"]["head"]) <= 4096


def test_over_cap_drops_timelines_first(tmp_path: Path, monkeypatch) -> None:  # criterion 28
    monkeypatch.setattr(rep, "REPORT_MAX", 1)
    data = data_of(tmp_path)
    note = data["evidence_note"]
    assert note.get("timelines") is True
    for o in occurrences(data):
        assert "trajectory" not in o.get("evidence_detail", {})


def test_mcp_finding_get_carries_masked_evidence(tmp_path: Path) -> None:  # criterion 29
    from assay.insight.evidence import build_evidence
    from assay.insight.finding import mask_payload

    f = hunter_finding()
    repo = make_hunt_repo(tmp_path, [f])
    folder = repo / ".assay" / "runs" / RUN
    ev = mask_payload(build_evidence(folder, f))
    assert ev["v"] == 1 and ev["proof"]["exchanges"]


def test_mcp_manager_returns_evidence(tmp_path: Path) -> None:  # criterion 29
    from types import SimpleNamespace

    from assay.mcp_server import ScanManager

    f = hunter_finding()
    repo = make_hunt_repo(tmp_path, [f])
    folder = repo / ".assay" / "runs" / RUN
    manager = ScanManager(lambda: None)  # type: ignore[arg-type]
    manager.runs["r1"] = SimpleNamespace(out=folder / "findings.json")  # type: ignore[assignment]
    manager._document = lambda _r: document([f])  # type: ignore[method-assign]
    got = manager.finding("r1", f["id"])
    assert got["evidence"]["v"] == 1 and got["evidence"]["proof"]["verdict"]


def _cases(tmp_path: Path, monkeypatch) -> Path:
    """The report data of the juice-shop SQL injection as the three Node cases read it: complete,
    in pt-BR, and with a cap just above its Proof sections (so only the timeline goes)."""
    f = hunter_finding()
    repo = make_hunt_repo(tmp_path, [f])
    path = repo / ".assay" / "runs" / RUN / "findings.json"
    full = build_report_data(document([f]), path)
    detail = occurrences(full)[0]["evidence_detail"]
    assert detail["trajectory"]["steps"] and detail["proof"]["exchanges"]
    kept = {k: v for k, v in detail.items() if k != "trajectory"}
    cap = rep._size(kept) + 50
    assert rep._size(detail) > cap
    monkeypatch.setattr(rep, "REPORT_MAX", cap)
    capped = build_report_data(document([f]), path)
    monkeypatch.undo()
    pt = build_report_data(document([f]), path, lang="pt-BR")
    out = tmp_path / "cases.json"
    out.write_text(json.dumps({"full": full, "pt": pt, "capped": capped}), encoding="utf-8")
    return out


def test_report_js_prints_the_proof_it_is_given(
    tmp_path: Path, monkeypatch
) -> None:  # criterion 27
    monkeypatch.setenv("ASSAY_REPORT_CASES", str(_cases(tmp_path, monkeypatch)))
    run_node("report_evidence.test.mjs", "report evidence shows|pt-BR")


def test_report_keeps_every_proof_and_drops_timelines_first(  # criterion 28
    tmp_path: Path, monkeypatch
) -> None:
    cases = json.loads(_cases(tmp_path, monkeypatch).read_text(encoding="utf-8"))
    capped = cases["capped"]
    assert capped["evidence_note"] == {"timelines": True}  # nothing else was dropped
    for o in occurrences(capped):
        assert "trajectory" not in o["evidence_detail"]
        assert o["evidence_detail"]["proof"]["exchanges"] and o["evidence_detail"]["proof"]["poc"]
    monkeypatch.setenv("ASSAY_REPORT_CASES", str(tmp_path / "cases.json"))
    run_node("report_evidence.test.mjs", "over the cap")


def test_later_tiers_are_each_stated_in_the_header(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(rep, "REPORT_MAX", 1)
    data = data_of(tmp_path)
    note, ui = data["evidence_note"], data["ui"]
    assert note.get("timelines") and note.get("details") and note.get("omitted") == 1
    assert ui["ev_dropped_timelines"] and ui["ev_dropped_details"] and "{n}" in ui["ev_omitted"]


def test_report_gaps_follow_the_kind(tmp_path: Path) -> None:  # door 3
    gaps = occurrences(data_of(tmp_path))[0]["grounding"]["advisory"]["gaps"]
    assert gaps == ["single_tool"]  # the hunter finding is dast: no_source does not apply
