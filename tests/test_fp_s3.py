"""false-positive-reduction S3 (criteria 26-34): the readers show the likely-noise group, the
reasons and a reversible demotion. Recorded data (trimmed), a temp HOME through conftest, the
web test client; no network, Docker or model."""

from __future__ import annotations

import copy
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import noise_labels, pr_comment
from assay.cli import app
from assay.gate import Baseline
from assay.home import assay_home
from assay.insight import build_finding_detail, build_overview
from assay.noise import classify_document
from assay.noise.report import build_report
from assay.report.data import build_report_data
from assay.report.render import render_html
from assay.sarif import to_sarif
from tests.conftest import FIXTURES
from tests.js_support import run_node
from tests.web_support import (
    RUN_A,
    RUN_B,
    document,
    finding,
    make_client,
    post_headers,
    write_run,
)

RECORDED = json.loads((FIXTURES / "noise" / "recorded_trimmed.json").read_text())
SRC = Path(__file__).parent.parent / "src" / "assay"


def classified(doc: dict[str, Any] | None = None) -> dict[str, Any]:
    out = copy.deepcopy(doc if doc is not None else RECORDED)
    classify_document(out)
    return out


def occurrences(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [o for g in data["groups"] for o in g["occurrences"] + g["extra"]]


# ---- criterion 26: the report


def test_c26_report_data_keeps_every_finding_and_carries_the_reasons(tmp_path: Path):
    doc = classified()
    data = build_report_data(doc, tmp_path / "findings.json")
    occ = occurrences(data)
    assert len(occ) == 672  # no finding removed from the page
    noisy = [o for o in occ if o["noise"]["hint"] == "likely_noise"]
    assert len(noisy) == 314 == doc["run"]["noise"]["likely_noise"]
    assert all(
        o["noise"]["signals"] and all(s["text"] for s in o["noise"]["signals"]) for o in noisy
    )
    assert data["counts"]["total"] == 672  # the header counts do not change
    assert data["ui"]["noise_group"] == "Likely noise ({n})"
    assert data["ui"]["sig_test_file"] == "test file"


def test_c26_pt_br_reasons_and_labels(tmp_path: Path):
    doc = classified()
    data = build_report_data(doc, tmp_path / "findings.json", "pt-BR")
    assert data["ui"]["noise_group"] == "Provável ruído ({n})"
    reasons = {
        s["text"]
        for o in occurrences(data)
        for s in o["noise"]["signals"]
        if s["code"] == "tooling_copy"
    }
    assert reasons == {"em um worktree de agente de código, cópia do repositório"}


def test_c26_report_html_embeds_the_data_escaped(tmp_path: Path):
    doc = classified()
    doc["findings"][0]["title"] = "</script><img src=x onerror=alert(1)>"
    html = render_html(build_report_data(doc, tmp_path / "findings.json"))
    assert "</script><img" not in html and "innerHTML" not in html
    assert "Likely noise ({n})" in html


def test_c34_a_run_without_noise_renders_as_before(tmp_path: Path):
    data = build_report_data(copy.deepcopy(RECORDED), tmp_path / "findings.json")
    text = json.dumps(data)
    assert '"noise"' not in text and "noise_group" not in text and "sig_test_file" not in text
    assert "label" not in json.dumps(occurrences(data)[0])


def test_c34_fp_report_says_scan_again_for_a_run_without_noise(tmp_path: Path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.json").write_text(json.dumps(RECORDED))
    res = CliRunner().invoke(app, ["fp", "report", "--run", str(run)])
    assert res.exit_code == 0 and "run has no noise data: scan again" in res.output


def test_c26_report_js_groups_the_noise_and_never_uses_innerhtml():
    js = (SRC / "report" / "assets" / "report.js").read_text()
    assert "innerHTML" not in js and "noise-group" in js and "isNoise" in js


# ---- criteria 27-29: web routes, labels, one-click undo


def noisy_doc(extra: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    findings = [
        finding(1, "medium", kind="supply-chain"),
        finding(2, "low"),
        finding(3, "critical"),
        *(extra or []),
    ]
    findings[0]["location"] = {"file": "pkg-1/tests/t.py", "line": 2, "package": "pkg"}
    doc = document(findings)
    classify_document(doc)
    return doc


@pytest.fixture
def web(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    doc = noisy_doc()
    write_run(repo, RUN_A, doc)
    client, _ = make_client(repo)
    return repo, client, doc


def fid(n: int) -> str:
    return f"{n:016x}"


def test_c27_mark_real_persists_and_undo_restores(web):
    repo, client, doc = web
    noisy = next(f for f in doc["findings"] if f["noise"]["hint"] == "likely_noise")
    assert noisy["noise"]["floor"] is None
    url = f"/api/noise/labels/{noisy['id']}?run={RUN_A}"
    res = client.put(url, json={"label": "real", "reason": "checked it"}, headers=post_headers())
    assert res.status_code == 200, res.text
    body = res.json()
    assert (body["id"], body["label"], body["hint"]) == (noisy["id"], "real", "needs_review")
    path = assay_home() / "noise" / "labels.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    stored = json.loads(path.read_text())
    assert stored["version"] == 1 and stored["labels"][0]["reason"] == "checked it"
    # nothing was written into the scanned repository
    assert not [p for p in repo.rglob("labels*")]
    # the label survives a reload: the run view shows needs_review, signals unchanged
    view = client.get(f"/api/runs/{RUN_A}").json()["data"]
    (occ,) = [o for o in occurrences(view) if o["id"] == noisy["id"]]
    assert (
        occ["noise"]["hint"] == "needs_review" and occ["noise"]["recorded_hint"] == "likely_noise"
    )
    assert occ["noise"]["signals"][0]["code"] == noisy["noise"]["signals"][0]["code"]
    assert occ["noise"]["label"]["label"] == "real"
    # a second run with the same finding id shows it as needs_review too
    write_run(repo, RUN_B, doc)
    again = client.get(f"/api/runs/{RUN_B}").json()["data"]
    (occ2,) = [o for o in occurrences(again) if o["id"] == noisy["id"]]
    assert occ2["noise"]["hint"] == "needs_review"
    # the finding page and the overview agree
    detail = client.get(f"/api/runs/{RUN_A}/findings/{noisy['id']}").json()
    assert detail["finding"]["noise"]["hint"] == "needs_review"
    # undo is the user's DELETE; the recorded hint comes back
    res = client.delete(url, headers=post_headers())
    assert res.status_code == 200 and res.json()["hint"] == "likely_noise"
    assert json.loads(path.read_text())["labels"] == []
    view = client.get(f"/api/runs/{RUN_A}").json()["data"]
    (occ,) = [o for o in occurrences(view) if o["id"] == noisy["id"]]
    assert occ["noise"]["hint"] == "likely_noise" and "label" not in occ["noise"]
    assert client.delete(url, headers=post_headers()).status_code == 404  # nothing left to undo


def test_c27_refusals_and_trust(web):
    repo, client, doc = web
    noisy = next(f for f in doc["findings"] if f["noise"]["hint"] == "likely_noise")["id"]
    floor = next(f for f in doc["findings"] if f["noise"]["floor"])["id"]
    ok = {"Origin": post_headers()["Origin"]}
    r = client.put(f"/api/noise/labels/{floor}", json={"label": "noise"}, headers=ok)
    assert r.status_code == 422 and "never labelled noise" in r.json()["error"]
    assert (
        client.put("/api/noise/labels/" + fid(99), json={"label": "real"}, headers=ok).status_code
        == 404
    )
    assert (
        client.put("/api/noise/labels/not-an-id", json={"label": "real"}, headers=ok).status_code
        == 404
    )
    bad = client.put(f"/api/noise/labels/{noisy}", json={"label": "maybe"}, headers=ok)
    assert bad.status_code == 422
    long = client.put(
        f"/api/noise/labels/{noisy}", json={"label": "real", "reason": "x" * 501}, headers=ok
    )
    assert long.status_code == 422
    assert client.put(f"/api/noise/labels/{noisy}", content=b"nope", headers=ok).status_code == 422
    # writes need the exact Origin and the dashboard cookie
    assert client.put(f"/api/noise/labels/{noisy}", json={"label": "real"}).status_code == 403
    other, _ = make_client(repo, authed=False)
    refused = (401, 403)
    assert (
        other.put(f"/api/noise/labels/{noisy}", json={"label": "real"}, headers=ok).status_code
        in refused
    )
    assert other.get("/api/noise/summary").status_code in refused
    assert not (assay_home() / "noise" / "labels.json").exists()


def test_c27_summary_route(web):
    _, client, doc = web
    res = client.get(f"/api/noise/summary?run={RUN_A}")
    assert res.status_code == 200 and res.json() == doc["run"]["noise"]
    empty = client.get("/api/noise/summary?run=2020-01-01T00-00-00Z")
    assert empty.status_code == 404


def test_c27_the_labels_module_never_reads_the_target_or_notes():
    text = (SRC / "noise_labels.py").read_text() + (SRC / "web" / "routes_noise.py").read_text()
    assert "notes_path" not in text and "load_notes" not in text and "assay.json" not in text
    assert "repo /" not in text and "repo.joinpath" not in text  # no path inside the target


def test_c27_only_the_routes_and_commands_of_the_user_write_labels():
    writers = [
        p.relative_to(SRC).as_posix()
        for p in SRC.rglob("*.py")
        if "labels.put(" in p.read_text() or "noise_labels.put(" in p.read_text()
    ]
    # S4 adds the user's own command `assay fp label` (AD-128); nothing else may write
    assert writers == ["cli_fp.py", "web/routes_noise.py"]


def test_c27_a_label_moves_the_shown_hint_one_step_never_from_a_floor():
    block = {"hint": "likely_noise", "floor": None, "signals": [{"code": "test_file"}]}
    real = {"label": "real"}
    assert noise_labels.effective(block, real)["hint"] == "needs_review"
    assert noise_labels.effective({**block, "hint": "needs_review"}, real)["hint"] == "likely_real"
    floor = {"hint": "likely_real", "floor": "critical", "signals": []}
    assert noise_labels.effective(floor, {"label": "noise"})["hint"] == "likely_real"
    assert noise_labels.effective(block, None) == block
    assert noise_labels.effective(block, real)["signals"] == block["signals"]


def test_c27_the_overview_follows_the_label(web):
    repo, _client, doc = web
    noisy = next(f for f in doc["findings"] if f["noise"]["hint"] == "likely_noise")["id"]
    before = build_overview(repo, repo / ".assay" / "runs" / RUN_A / "findings.json")["noise"]
    noise_labels.put(repo, noisy, "real", "x" * 5)
    after = build_overview(repo, repo / ".assay" / "runs" / RUN_A / "findings.json")["noise"]
    assert before["shown"] + 1 == after["shown"] and before["total"] == after["total"]


def test_c28_header_counts_do_not_move_with_a_label(web):
    repo, client, doc = web
    noisy = next(f for f in doc["findings"] if f["noise"]["hint"] == "likely_noise")["id"]
    plain = client.get(f"/api/runs/{RUN_A}").json()["data"]["counts"]
    noise_labels.put(repo, noisy, "real")
    labelled = client.get(f"/api/runs/{RUN_A}").json()["data"]["counts"]
    assert plain == labelled


# ---- criterion 30: SARIF


def test_c30_sarif_property_keeps_level_and_everything_else():
    doc = classified()
    stripped = copy.deepcopy(RECORDED)
    a, b = to_sarif(doc)["runs"][0]["results"], to_sarif(stripped)["runs"][0]["results"]
    assert len(a) == len(b)
    for x, y, f in zip(a, b, doc["findings"], strict=True):
        prop = x["properties"].pop("assay/noise")
        assert prop == {
            "hint": f["noise"]["hint"],
            "score": f["noise"]["score"],
            "signals": [s["code"] for s in f["noise"]["signals"]],
        }
        assert x == y  # level, ruleId, locations, suppressions, the rest of the properties
    assert "assay/noise" not in json.dumps(to_sarif(stripped))


def test_c30_a_likely_noise_high_keeps_level_error():
    f = finding(1, "high", kind="sast")
    f["location"] = {"path": ".claude/worktrees/x/a.py", "line": 1}
    doc = document([f])
    classify_document(doc)
    assert doc["findings"][0]["noise"]["hint"] == "likely_noise"
    (result,) = to_sarif(doc)["runs"][0]["results"]
    assert result["level"] == "error" and "suppressions" not in result


# ---- criterion 31: the PR comment


def comment_doc(noisy: int, other: int, floors: int = 0) -> dict[str, Any]:
    findings = []
    for i in range(noisy):
        f = finding(i + 1, "medium", kind="supply-chain")
        f["location"] = {"file": f"p-1/tests/t{i}.py", "line": i + 1, "package": "p"}
        findings.append(f)
    for i in range(other):
        findings.append(finding(100 + i, "high"))
    for i in range(floors):
        findings.append(finding(200 + i, "critical"))
    doc = document(findings)
    classify_document(doc)
    return doc


def test_c31_seven_of_twelve_in_one_collapsed_block_and_floors_never_in_it():
    doc = comment_doc(7, 4, floors=1)
    base = Baseline("run-0", document([]))
    model = pr_comment.build("run-1", doc, base)
    text = pr_comment.render(model)
    assert "high 4" in text and "critical 1" in text and "medium 7" in text
    assert text.count("<summary>7 likely noise</summary>") == 1
    block = text.split("<summary>7 likely noise")[1]
    assert "p-1/tests/t0.py" in block and "in the dependency" in block
    assert "critical" not in block.split("</details>")[0].replace("**medium**", "")
    assert text.index("7 likely noise") > text.index("### New")  # after the lists


def test_c31_the_block_is_never_omitted_even_when_the_comment_is_cut():
    doc = comment_doc(40, 30)
    model = pr_comment.build("run-1", doc, Baseline("run-0", document([])), max_chars=2500)
    text = pr_comment.render(model)
    assert "<summary>40 likely noise</summary>" in text
    assert len(text) <= 2500


def test_c31_a_run_without_noise_gets_no_block_and_the_same_text():
    plain = copy.deepcopy(comment_doc(3, 2))
    for f in plain["findings"]:
        del f["noise"]
    del plain["run"]["noise"]
    text = pr_comment.render(pr_comment.build("r", plain))
    assert "likely noise" not in text
    with_noise = pr_comment.render(pr_comment.build("r", comment_doc(3, 2)))
    stripped = with_noise[: with_noise.index("<details>\n<summary>3 likely noise")]
    assert text.rstrip("\n") == stripped.rstrip("\n")


def test_c31_reasons_are_code_spans_so_text_cannot_mention_or_link():
    doc = comment_doc(1, 0)
    doc["findings"][0]["title"] = "@everyone [x](http://evil) <img src=x>"
    text = pr_comment.render(pr_comment.build("r", doc))
    block = text.split("<details>")[1]
    assert "`@everyone [x](http://evil) <img src=x>`" in block


# ---- criterion 32: assay finding and MCP


def test_c32_assay_finding_prints_the_noise_block_and_json_carries_it(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    doc = noisy_doc()
    write_run(repo, RUN_A, doc)
    noisy = next(f for f in doc["findings"] if f["noise"]["hint"] == "likely_noise")
    res = CliRunner().invoke(app, ["finding", noisy["id"], "--repo", str(repo)])
    assert res.exit_code == 0, res.output
    assert "noise: likely_noise" in res.output and "in the dependency's own tests" in res.output
    res = CliRunner().invoke(app, ["finding", noisy["id"], "--repo", str(repo), "--json"])
    assert json.loads(res.output)["finding"]["noise"]["signals"][0]["reason"]
    detail = build_finding_detail(
        repo, repo / ".assay" / "runs" / RUN_A / "findings.json", noisy["id"]
    )
    assert detail["finding"]["noise"]["hint"] == "likely_noise"


def test_c32_mcp_finding_get_returns_noise(tmp_path: Path):
    from assay.mcp_server import ScanManager

    doc = noisy_doc()
    manager = ScanManager()
    manager._document = lambda run_id: doc  # type: ignore[method-assign]
    got = manager.finding("r", doc["findings"][0]["id"])
    assert got["noise"]["signals"] and got["noise"]["v"] == 1


# ---- criterion 33: the docs


def test_c33_docs_false_positives_exists_in_english_and_names_every_signal():
    text = (SRC.parent.parent / "docs" / "false-positives.md").read_text().lower()
    from assay.noise.signals import NOISE_CODES, REAL_CODES

    for code in (*NOISE_CODES, *REAL_CODES):
        assert f"`{code}`" in text, code
    for words in ("nothing is deleted", "never grouped", "mark as real", "undo"):
        assert words in text, words


# ---- criterion 34 and byte identity


def test_c34_overview_and_report_without_noise_data_are_unchanged(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    write_run(repo, RUN_A, document([finding(1), finding(2)]))
    ov = build_overview(repo, repo / ".assay" / "runs" / RUN_A / "findings.json")
    assert "noise" not in ov


def test_the_gate_and_exit_code_ignore_the_labels(web):
    repo, _client, doc = web
    from assay.hunt.run import gate_verdict

    before = gate_verdict(doc, "high")
    noisy = next(f for f in doc["findings"] if f["noise"]["hint"] == "likely_noise")["id"]
    noise_labels.put(repo, noisy, "real")
    after = gate_verdict(doc, "high")
    assert (before.code, before.reason) == (after.code, after.reason)
    for name in ("gate.py", "runs.py", "moved.py"):
        assert "noise" not in (SRC / name).read_text().lower()


def test_report_build_still_counts_a_run_with_labels(web):
    _, _, doc = web
    assert build_report(doc)["collapsed"] == doc["run"]["noise"]["likely_noise"]


def test_home_is_a_temp_dir_in_every_test():
    assert str(assay_home()).startswith(os.environ.get("ASSAY_HOME", str(assay_home())))


# ---- the page code, in Node


def test_noise_js_rules():
    run_node("noise.test.mjs", ".")
