"""finding-evidence S1 (criteria 1-10): the proof of a replayed hunter finding, from the files the
run recorded. Values are those of the plan (juice-shop run, finding 5fbda7ce27e02e07)."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from tests.evidence_support import (
    RUN,
    SQLI,
    hunt_dir,
    hunter_finding,
    make_hunt_repo,
    write_recording,
)
from tests.web_support import make_client

URL = f"/api/runs/{RUN}/findings/{SQLI}/evidence"


def get(repo: Path, query: str = "") -> dict:
    client, _ = make_client(repo)
    res = client.get(URL + query)
    assert res.status_code == 200, res.text
    return res.json()["evidence"]


def test_proof_summary_values(tmp_path: Path) -> None:  # criterion 1
    proof = get(make_hunt_repo(tmp_path))["proof"]
    assert proof["verdict"] == "reproduced (full)"
    assert (proof["passed"], proof["runs"]) == (3, 3)
    assert proof["oracle"]["check"] == "sql_error_signature"
    assert proof["oracle"]["result"] == "corroborated"
    assert proof["control"]["summary"] == "target stopped: PoC failed, exit 2"
    assert proof["twin"]["benign_value"] == "b17d9ccb3c069"
    assert proof["twin"]["exit"] == 1


def test_exchanges_roles_query_and_headers(tmp_path: Path) -> None:  # criterion 2
    repo = make_hunt_repo(tmp_path)
    ex = get(repo)["proof"]["exchanges"]
    assert [e["role"] for e in ex] == ["run1", "run2", "run3", "control", "twin"]
    first = ex[0]
    assert first["method"] == "GET" and first["path"] == "/rest/products/search"
    assert first["query"] == "q=a%27" and first["query_decoded"] == "q=a'"
    assert first["status"] == 500
    assert first["resp_headers"]["content-type"] == "text/html; charset=utf-8"
    assert ex[4]["query_decoded"] == "q=b17d9ccb3c069"


def test_records_of_other_paths_are_not_shown(tmp_path: Path) -> None:  # criterion 2, filter
    repo = make_hunt_repo(tmp_path)
    path = hunt_dir(repo) / "recordings" / f"{SQLI}_1.jsonl"
    other = {
        "label": f"{SQLI}:1",
        "method": "GET",
        "path": "/api/Users",
        "query": "",
        "status": 200,
    }
    verb = {"label": f"{SQLI}:1", "method": "POST", "path": "/rest/products/search", "status": 200}
    path.write_text(
        path.read_text() + json.dumps(other) + "\n" + json.dumps(verb) + "\n", encoding="utf-8"
    )
    ex = get(repo)["proof"]["exchanges"]
    assert [e["role"] for e in ex] == ["run1", "run2", "run3", "control", "twin"]
    assert all(e["path"] == "/rest/products/search" and e["method"] == "GET" for e in ex)


def long_body(repo: Path, size: int = 10_000) -> None:
    body = "x" * 5_000 + "SQLITE_ERROR: boom" + "y" * (size - 5_018)
    record = {
        "label": f"{SQLI}:1",
        "method": "GET",
        "path": "/rest/products/search",
        "query": "q=a%27",
        "status": 500,
        "resp_headers": {},
        "resp_body_head": body,
        "resp_body_len": 210_000,
        "resp_body_truncated": True,
        "resp_body_state": "readable",
    }
    write_recording(repo, f"{SQLI}_1.jsonl", [record])


def test_body_cut_at_4096_and_full(tmp_path: Path) -> None:  # criterion 3
    repo = make_hunt_repo(tmp_path)
    long_body(repo)
    body = get(repo)["proof"]["exchanges"][0]["resp_body"]
    assert len(body["head"]) == 4_096 and body["cut"] is True
    assert body["len"] == 210_000 and body["truncated"] is True and body["state"] == "readable"
    full = get(repo, "?full=1")["proof"]["exchanges"][0]["resp_body"]
    assert len(full["head"]) == 10_000 and full["cut"] is False


def test_complete_body_reports_its_length(tmp_path: Path) -> None:  # criterion 3
    body = get(make_hunt_repo(tmp_path))["proof"]["exchanges"][0]["resp_body"]
    assert body["len"] == 994 and body["truncated"] is False and body["cut"] is False


def test_signature_matches_and_twin_absent(tmp_path: Path) -> None:  # criterion 4
    proof = get(make_hunt_repo(tmp_path))["proof"]
    mine = [m for m in proof["oracle"]["matches"] if m["exchange"] == "run1"]
    body = proof["exchanges"][0]["resp_body"]["head"]
    assert len(mine) == 2  # the title and the heading of the error page both print it
    for m in mine:
        assert body[m["start"] : m["end"]] == "SQLITE_ERROR" == m["excerpt"]
    assert not [m for m in proof["oracle"]["matches"] if m["exchange"] == "twin"]
    assert proof["twin"]["signature"] == "absent"


def test_match_inside_the_shown_part_only(tmp_path: Path) -> None:  # criterion 4 with criterion 3
    repo = make_hunt_repo(tmp_path)
    long_body(repo)  # the signature sits at 5 000, after the 4 096 shown
    assert get(repo)["proof"]["oracle"]["matches"] == [
        m for m in get(repo)["proof"]["oracle"]["matches"] if m["exchange"] != "run1"
    ]
    full = get(repo, "?full=1")["proof"]["oracle"]["matches"]
    assert [(m["start"], m["end"]) for m in full if m["exchange"] == "run1"] == [(5_000, 5_012)]


def test_poc_and_replay_log(tmp_path: Path) -> None:  # criterion 5
    proof = get(make_hunt_repo(tmp_path))["proof"]
    assert "curl -s" in proof["poc"]["content"] and proof["poc"]["truncated"] is False
    assert "verdict: reproduced (full)" in proof["replay_log"]["content"]


def test_poc_and_log_caps(tmp_path: Path) -> None:  # criterion 5
    repo = make_hunt_repo(tmp_path)
    (hunt_dir(repo) / "pocs" / f"{SQLI}.sh").write_text("#" * 70_000, encoding="utf-8")
    (hunt_dir(repo) / "replays" / f"{SQLI}.log").write_text("l" * 25_000, encoding="utf-8")
    proof = get(repo)["proof"]
    assert len(proof["poc"]["content"]) == 65_536 and proof["poc"]["truncated"] is True
    assert len(proof["replay_log"]["content"]) == 20_000 and proof["replay_log"]["truncated"]


def test_quotes_not_found_and_account(tmp_path: Path) -> None:  # criterion 6
    proof = get(make_hunt_repo(tmp_path))["proof"]
    assert proof["quotes"]["items"][0]["state"] == "not_found"
    assert proof["account"]["text"].startswith("The q parameter")


def test_missing_files_leave_parts_none(tmp_path: Path) -> None:  # criterion 9
    repo = make_hunt_repo(tmp_path)
    (hunt_dir(repo) / "pocs" / f"{SQLI}.sh").unlink()
    shutil.rmtree(hunt_dir(repo) / "recordings")
    proof = get(repo)["proof"]
    assert proof["poc"] is None and proof["exchanges"] == []
    assert proof["replay_log"] is not None and proof["verdict"] == "reproduced (full)"


def test_no_hunt_folder_is_not_a_500(tmp_path: Path) -> None:  # criterion 9
    repo = make_hunt_repo(tmp_path)
    shutil.rmtree(hunt_dir(repo))
    proof = get(repo)["proof"]
    assert proof["poc"] is None and proof["replay_log"] is None and proof["exchanges"] == []
    assert proof["control"] is None and proof["twin"] is None


def test_symlinked_file_is_not_followed(tmp_path: Path) -> None:  # safety
    repo = make_hunt_repo(tmp_path)
    secret = tmp_path / "outside.txt"
    secret.write_text("TOP-SECRET-OUTSIDE", encoding="utf-8")
    poc = hunt_dir(repo) / "pocs" / f"{SQLI}.sh"
    poc.unlink()
    os.symlink(secret, poc)
    assert get(repo)["proof"]["poc"] is None


def test_secret_in_a_body_is_masked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = make_hunt_repo(tmp_path)  # criterion 10
    registered = "zz-registered-value-0123456789"
    monkeypatch.setenv("ANTHROPIC_API_KEY", registered)
    token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    record = {
        "label": f"{SQLI}:1",
        "method": "GET",
        "path": "/rest/products/search",
        "query": "q=a%27",
        "status": 500,
        "resp_headers": {},
        "resp_body_head": f"SQLITE_ERROR token {token} and {registered}",
        "resp_body_len": 80,
        "resp_body_state": "readable",
    }
    write_recording(repo, f"{SQLI}_1.jsonl", [record])
    client, _ = make_client(repo)
    text = client.get(URL).text
    assert token not in text and registered not in text
    assert "SQLITE_ERROR" in text
    out = CliRunner().invoke(app, ["finding", SQLI, "--repo", str(repo), "--json"])
    assert out.exit_code == 0
    assert token not in out.output and registered not in out.output


def test_route_answers(tmp_path: Path) -> None:
    repo = make_hunt_repo(tmp_path)
    client, _ = make_client(repo)
    assert client.get(URL).json()["kind"] == "dast"
    assert client.get(f"/api/runs/{RUN}/findings/{'0' * 16}/evidence").status_code == 404
    assert client.get(f"/api/runs/2026-01-01T00-00-00Z/findings/{SQLI}/evidence").status_code == 404
    anon, _ = make_client(repo, authed=False)
    assert anon.get(URL).status_code == 401


def test_cli_text_sections_and_json(tmp_path: Path) -> None:  # criterion 8
    repo = make_hunt_repo(tmp_path)
    long_body(repo)
    run = CliRunner()
    text = run.invoke(app, ["finding", SQLI, "--repo", str(repo)])
    assert text.exit_code == 0
    for needle in (
        "proof:",
        "verdict: reproduced (full), 3/3 runs",
        "oracle: sql_error_signature -> corroborated",
        "control: target stopped: PoC failed, exit 2",
        "twin: benign value b17d9ccb3c069, exit 1, signature absent",
        "exchanges:",
        "query as typed: q=a'",
        "poc (findings.run/hunt/pocs/",
        "replay log (findings.run/hunt/replays/",
        "--full shows up to what was recorded",
    ):
        assert needle in text.output, needle
    assert "x" * 5_000 not in text.output
    full = run.invoke(app, ["finding", SQLI, "--repo", str(repo), "--full"])
    assert "x" * 5_000 in full.output
    data = json.loads(run.invoke(app, ["finding", SQLI, "--repo", str(repo), "--json"]).output)
    assert data["evidence"]["v"] == 1 and data["evidence"]["proof"]["oracle"]["result"]


def test_state_is_not_changed_by_the_proof(tmp_path: Path) -> None:  # criterion 7, AD-324
    repo = make_hunt_repo(tmp_path)
    client, _ = make_client(repo)
    detail = client.get(f"/api/runs/{RUN}/findings/{SQLI}").json()
    assert detail["finding"]["state"] == "needs_validation"
    assert "evidence" not in detail  # the route of door 1 carries it, not this one
    assert get(repo)["proof"]["replayed"] is True
    assert hunter_finding()["state"] == "needs_validation"


def _kind_gaps(tmp_path: Path, kind: str, location: dict, gaps: list[str]) -> list[str]:
    finding = hunter_finding(
        kind=kind,
        location=location,
        poc=None,
        grounding={
            "v": 1,
            "advisory": {"status": "insufficient", "confidence": "low", "gaps": gaps},
        },
    )
    del finding["poc"]
    repo = make_hunt_repo(tmp_path, [finding])
    return [g["code"] for g in get(repo)["gaps"] if g["applies"]]


ALL_GAPS = ["no_poc_replay", "single_tool", "no_source"]


def test_gaps_listed_only_where_they_apply(tmp_path: Path) -> None:  # criterion 22
    dast = {"method": "GET", "url": "http://t/x", "param": "q"}
    assert _kind_gaps(tmp_path / "a", "dast", dast, ALL_GAPS) == ["no_poc_replay", "single_tool"]
    image = {"image": "i:1", "package": "p"}
    assert _kind_gaps(tmp_path / "b", "image", image, ALL_GAPS) == ["single_tool"]
    sast = {"path": "a.py", "line": 3}
    assert _kind_gaps(tmp_path / "c", "sast", sast, ["single_tool", "no_source"]) == [
        "single_tool",
        "no_source",
    ]
    hunter = hunter_finding()["grounding"]["advisory"]["gaps"]
    assert _kind_gaps(tmp_path / "d", "dast", dast, hunter) == ["single_tool"]


def test_gap_rows_keep_the_hidden_ones_marked(tmp_path: Path) -> None:  # door 3
    from assay.insight.evidence_rules import gap_rows

    rows = gap_rows(["no_source"], "image")
    assert rows == [{"code": "no_source", "applies": False}]


def test_signals_carry_their_direction() -> None:  # criterion 23
    from assay.insight.evidence_rules import signal_rows

    rows = signal_rows(
        [
            {"code": "no_fix_available", "effect": "noise", "weight": 10, "reason": "r"},
            {"code": "critical_severity", "effect": "real", "weight": 25, "reason": "r"},
        ]
    )
    assert [(r["code"], r["effect"], r["weight"]) for r in rows] == [
        ("no_fix_available", "noise", 10),
        ("critical_severity", "real", 25),
    ]
