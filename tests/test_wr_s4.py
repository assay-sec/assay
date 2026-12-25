"""web-redesign S4 (criteria 52-63): the finding page, `GET /api/runs/<run>/findings/<id>` and
`assay finding`. Written from the plan's criteria and values. The pure rules are proved in Node
(`tests/js/finding.test.mjs`); the page code is scanned for the hooks the criteria name. No
browser, no model."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.cli import app
from assay.insight import build_finding_detail
from assay.web.app import STATIC, STATIC_FILES
from assay.web.i18n import UI
from tests.js_support import run_node
from tests.web_support import RUN_A, document, fid, finding, make_client, write_run

runner = CliRunner()
PAGE = (STATIC / "finding-page.js").read_text(encoding="utf-8")
DASH = (STATIC / "dashboard.js").read_text(encoding="utf-8")
CHAT = (STATIC / "chat.js").read_text(encoding="utf-8")


def run_id(day: int) -> str:
    return f"2026-11-{day:02d}T10-00-00Z"


def repo_with(tmp_path: Path, runs: dict[str, list[dict[str, Any]]]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    for rid, findings in runs.items():
        write_run(repo, rid, document(findings))
    return repo


def path_of(repo: Path, rid: str) -> Path:
    return repo / ".assay" / "runs" / rid / "findings.json"


# -- C58: the route and its shapes -----------------------------------------------------------------


def test_finding_detail_route(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, {run_id(1): [finding(1, "high"), finding(2, "low")]})
    client, _ = make_client(repo)
    res = client.get(f"/api/runs/{run_id(1)}/findings/{fid(1)}")
    assert res.status_code == 200
    body = res.json()
    assert set(body) == {"run", "finding", "occurrences", "history", "priority"}
    assert body["run"] == run_id(1) and body["finding"]["id"] == fid(1)
    assert [o["id"] for o in body["occurrences"]] == [fid(2)]
    assert set(body["occurrences"][0]) == {"id", "severity", "kind", "title", "where"}
    assert client.get(f"/api/runs/{run_id(9)}/findings/{fid(1)}").status_code == 404
    assert client.get(f"/api/runs/{run_id(1)}/findings/nope").status_code == 404
    path_of(repo, run_id(1)).write_text("{not json", encoding="utf-8")
    bad = client.get(f"/api/runs/{run_id(1)}/findings/{fid(1)}")
    assert bad.status_code == 422 and str(repo) not in bad.text


def test_finding_detail_occurrences_and_history(tmp_path: Path) -> None:
    # present in 3 of 5 runs: 5 history rows, 2 with present false
    runs = {
        run_id(1): [finding(1, "high")],
        run_id(2): [],
        run_id(3): [finding(1, "medium")],
        run_id(4): [],
        run_id(5): [finding(1, "medium", state="confirmed")],
    }
    repo = repo_with(tmp_path, runs)
    detail = build_finding_detail(repo, path_of(repo, run_id(5)), fid(1))
    rows = detail["history"]
    assert [r["run"] for r in rows] == [run_id(d) for d in range(1, 6)]  # oldest first
    assert [r["present"] for r in rows] == [True, False, True, False, True]
    assert rows[1]["severity"] is None and rows[1]["state"] is None
    assert rows[0]["severity"] == "high" and rows[4]["state"] == "confirmed"
    # a rule_id null has no occurrences
    lone = repo_with(
        tmp_path / "lone", {run_id(1): [finding(1, rule_id=None), finding(2, rule_id=None)]}
    )
    assert build_finding_detail(lone, path_of(lone, run_id(1)), fid(1))["occurrences"] == []
    # 30 findings with the same rule: 20, by severity then id, without itself
    many = [finding(i, "low" if i % 2 else "high") for i in range(1, 31)]
    big = repo_with(tmp_path / "big", {run_id(1): many})
    occ = build_finding_detail(big, path_of(big, run_id(1)), fid(1))["occurrences"]
    assert len(occ) == 20 and fid(1) not in [o["id"] for o in occ]
    keys = [(0 if o["severity"] == "high" else 1, o["id"]) for o in occ]
    assert keys == sorted(keys)
    # another kind with the same rule is not an occurrence
    mixed = repo_with(tmp_path / "mixed", {run_id(1): [finding(1), finding(2, kind="iac")]})
    assert build_finding_detail(mixed, path_of(mixed, run_id(1)), fid(1))["occurrences"] == []


def test_finding_detail_history_caps_at_50_runs(tmp_path: Path) -> None:
    runs = {f"2026-10-{d:02d}T10-00-00Z": [finding(1)] for d in range(1, 29)}
    runs.update({f"2026-11-{d:02d}T10-00-00Z": [finding(1)] for d in range(1, 29)})
    repo = repo_with(tmp_path, runs)
    rows = build_finding_detail(repo, path_of(repo, "2026-11-28T10-00-00Z"), fid(1))["history"]
    assert len(rows) == 50 and rows[-1]["run"] == "2026-11-28T10-00-00Z"
    assert rows[0]["run"] == sorted(runs)[-50]


def test_finding_detail_evidence_is_cut_to_500(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, {run_id(1): [finding(1, evidence="e" * 900)]})
    detail = build_finding_detail(repo, path_of(repo, run_id(1)), fid(1))
    assert len(detail["finding"]["evidence"]) == 500


def test_finding_unknown_id_carries_history_elsewhere(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, {run_id(1): [finding(1)], run_id(2): [finding(2)]})
    client, _ = make_client(repo)
    res = client.get(f"/api/runs/{run_id(2)}/findings/{fid(1)}")
    assert res.status_code == 404
    assert [r["run"] for r in res.json()["history"]] == [run_id(1)]
    nowhere = client.get(f"/api/runs/{run_id(2)}/findings/{fid(7)}")
    assert nowhere.status_code == 404 and "history" not in nowhere.json()


# -- C61: the CLI ------------------------------------------------------


def test_cli_finding(tmp_path: Path) -> None:
    repo = repo_with(
        tmp_path,
        {
            run_id(1): [finding(1, "high", evidence="the evidence"), finding(2)],
            run_id(2): [finding(1, "medium"), finding(2)],
        },
    )
    res = runner.invoke(app, ["finding", fid(1), "--repo", str(repo), "--json"])
    assert res.exit_code == 0
    js = json.loads(res.stdout)
    assert js["run"] == run_id(2)  # the latest run by default
    assert [r["severity"] for r in js["history"]] == ["high", "medium"]
    older = runner.invoke(
        app, ["finding", fid(1), "--run", run_id(1), "--repo", str(repo), "--json"]
    )
    assert json.loads(older.stdout)["run"] == run_id(1)
    text = runner.invoke(app, ["finding", fid(1), "--repo", str(repo)])
    assert text.exit_code == 0
    for wanted in ("title 1", "medium", "src/f1.py:1", "occurrences (1)", "high -> medium"):
        assert wanted in text.stdout
    assert "the evidence" not in text.stdout  # run 2 has none; run 1 is not the one shown
    ev = runner.invoke(app, ["finding", fid(1), "--run", run_id(1), "--repo", str(repo)])
    assert "evidence: the evidence" in ev.stdout
    for args in (
        [fid(9), "--repo", str(repo)],
        [fid(1), "--run", "nope", "--repo", str(repo)],
    ):
        assert runner.invoke(app, ["finding", *args]).exit_code == 2
    empty = tmp_path / "none"
    empty.mkdir()
    assert runner.invoke(app, ["finding", fid(1), "--repo", str(empty)]).exit_code == 2


def test_cli_finding_text_replaces_control_characters(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, {run_id(1): [finding(1, title="bad\x1b[31m t", evidence="e\x07v")]})
    out = runner.invoke(app, ["finding", fid(1), "--repo", str(repo)]).stdout
    assert "\x1b" not in out and "\x07" not in out


# -- C52-C57, C59, C60, C62, C63: the page code and its wiring ----------


def test_finding_page_files_are_served_and_strings_exist() -> None:
    for name in ("finding-page.js", "finding-model.js", "finding.css"):
        assert name in STATIC_FILES
    for key in (
        "finding_ask", "sec_details", "sec_evidence", "sec_code", "sec_fix", "sec_refs",
        "sec_notes", "sec_occ", "sec_history", "refs_none", "code_none", "fix_generate",
        "nf_title", "history_absent", "note_gate",
    ):  # fmt: skip
        assert UI["en"][key] and UI["pt-BR"][key], key
    assert UI["en"]["nf_title"] == "Finding not found in this run"
    assert UI["en"]["refs_none"] == "No references"
    assert UI["en"]["code_none"] == "This finding has no code excerpt"
    assert UI["en"]["fix_generate"] == "Generate fix guide"
    assert UI["en"]["back_to_findings"] == "Back to findings"
    assert "finding.css" in (STATIC / "index.html").read_text(encoding="utf-8")


def test_finding_page_sections() -> None:
    for key in (
        "sec_details", "sec_evidence", "sec_code", "sec_fix", "sec_refs", "sec_notes",
        "sec_occ", "sec_history", "back_to_findings",
    ):  # fmt: skip
        assert f"'{key}'" in PAGE, key
    assert "badge-sev" in PAGE and "'state-chip state-'" in PAGE and "badge-rule" in PAGE
    assert "ctx.back()" in PAGE
    assert "backToList" in DASH and "listMemory" in DASH and "scrollTop" in DASH


def test_finding_page_fields_and_evidence() -> None:
    assert "factsOf(f)" in PAGE and "evidenceText(f.evidence)" in PAGE
    model = (STATIC / "finding-model.js").read_text(encoding="utf-8")
    assert "EVIDENCE_MAX = 500" in model and "fact_chain" in model
    assert "fp-evidence mono" in PAGE and "<pre" not in PAGE


def test_finding_page_code_block() -> None:
    assert "/code?context=10" in PAGE and "excerptLines" in PAGE
    assert "'code-line' + (line.hit ? ' hit' : '')" in PAGE and "code-no" in PAGE
    lookup = (STATIC / "code-lookup-model.js").read_text(encoding="utf-8")
    assert (
        "codeFailure(e, 'code_none')" in PAGE and "e.status" not in PAGE.split("codeCard")[1][:2500]
    )
    assert "status === 422" in lookup and "code_failed" in lookup


def test_finding_page_fix_block() -> None:
    assert "group.fix.text" in PAGE and "group.guide" in PAGE and "guide_error" in PAGE
    assert "'/fix-guide'" in PAGE and "'fix_generate'" in PAGE and "ctx.follow(" in PAGE
    assert "fix_generating" in PAGE and "ctx.afterTask" in PAGE
    assert "follow," in DASH and "afterTask: finishTask" in DASH


def test_finding_page_references() -> None:
    assert "refs_none" in PAGE and "referenceList" in PAGE
    for forbidden in (".href", "setAttribute('href'", "createElement('a')", "h('a'"):
        assert forbidden not in PAGE, forbidden


def test_finding_page_note_editor() -> None:
    assert "'PUT', '/api/notes/'" in PAGE and "'accepted', 'false_positive'" in PAGE
    assert "msg.textContent = e.message" in PAGE  # the server message for an empty text
    assert "occ.note = note" in PAGE and "note_gate" in PAGE
    # the old card editor left the dashboard with the move to the page
    assert "function noteEditor" not in DASH


def test_note_put_does_not_change_state_or_gate(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, {run_id(1): [finding(1, "high")]})
    client, _ = make_client(repo)
    before = client.get(f"/api/runs/{run_id(1)}/findings/{fid(1)}").json()["finding"]
    res = client.put(
        f"/api/notes/{fid(1)}",
        json={"status": "accepted", "text": "ok for now"},
        headers={"Origin": "http://127.0.0.1:41234"},
    )
    assert res.status_code == 200
    empty = client.put(
        f"/api/notes/{fid(1)}",
        json={"status": "accepted", "text": ""},
        headers={"Origin": "http://127.0.0.1:41234"},
    )
    assert empty.status_code == 422 and empty.json()["error"]
    after = client.get(f"/api/runs/{run_id(1)}/findings/{fid(1)}").json()["finding"]
    assert after == before  # state and severity unchanged
    run = client.get("/api/runs").json()["runs"][0]
    assert run["exit_code"] == 1 and run["gate"] == "failed"


def test_finding_page_occurrences_and_timeline() -> None:
    assert "ctx.go('finding', { id: o.id })" in PAGE and "'item-link'" in PAGE
    assert "timelineRows" in PAGE and "r.change" in PAGE and "history_absent" in PAGE
    assert "fp-tl-row" in PAGE and "history_current" in PAGE


def test_finding_page_chat_chip() -> None:
    assert "ctx.chip.attach(chip)" in PAGE and "ctx.onLeave(() => ctx.chip.drop(chip))" in PAGE
    assert "ctx.focusAssistant()" in PAGE and "'finding_ask'" in PAGE
    assert "quiet: true" in DASH and "function focusAssistant" in DASH and "onContextDrop" in DASH
    assert "fromPage" in CHAT and "function detach" in CHAT and "waiting" in CHAT
    # a quiet attach never focuses the field; the 💬 button does
    attach = CHAT.split("function attach(chip, opts)")[1].split("function detach")[0]
    assert "if (!quiet) input.focus()" in attach and "same.fromPage = false" in attach


def test_finding_page_not_found() -> None:
    assert "'nf_title'" in PAGE and "e.data" not in PAGE and "missing.history" in PAGE
    assert "'open_latest'" in PAGE and "nf_elsewhere" in PAGE
    assert "e.status === 404" in DASH and "missing: e.data" in DASH


def test_finding_page_keyboard() -> None:
    run_node("finding.test.mjs", "finding keyboard")
    assert "isBackKey" in PAGE and "ctx.overlayOpen()" in PAGE
    assert PAGE.count("tabIndex = 0") == 1 and "function scrollBox" in PAGE
    for scroller in ("fp-evidence mono", "fp-code", "fp-pre mono", "fp-tl-scroll"):
        assert f"scrollBox('{scroller}')" in PAGE, scroller
    assert "longTimeline(rows)" in PAGE


def test_node_finding_rules() -> None:
    for pattern in ("finding evidence", "finding facts", "finding code", "finding references"):
        run_node("finding.test.mjs", pattern)
    for pattern in ("finding history", "finding group"):
        run_node("finding.test.mjs", pattern)


def test_finding_page_safe_dom() -> None:
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        ".style",
        "setAttribute('style'",
    ):
        assert forbidden not in PAGE, forbidden
    assert "textContent" in PAGE
    assert re.search(r"\.href\s*=", PAGE) is None
    assert RUN_A  # the helper constant stays imported for the other slices
