"""retest S3 (criteria 21-25): `assay finding` and `assay history` show the newest retest, apart
from the run. Result files are untrusted input: signed, schema 1, closed lists."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.insight.history import build_history
from assay.retest import store
from tests import test_rt_s1 as s1
from tests.test_rt_s1 import FID, RUN_A, retest

repo = s1.repo
plan = s1.plan
runner = CliRunner()


def invoke(repo_dir: Path, *args: str) -> tuple[int, str]:
    out = runner.invoke(app, [*args, "--repo", str(repo_dir)])
    return out.exit_code, out.output


def hand_made(repo_dir: Path, stamp: str, **over: Any) -> Path:
    doc = {
        "schema": 1,
        "finding": FID,
        "run": RUN_A,
        "result": "fixed",
        "reason": None,
        "detail": "",
        "runs": 3,
        "passed": 0,
        "poc_sha256": "0" * 64,
        "target": {"commit": None, "run_commit": None, "same_commit": None},
        "at": "2026-12-06T10:00:00+00:00",
        "seconds": 1,
    }
    doc.update(over)
    folder = repo_dir / ".assay" / "retests" / FID / stamp
    folder.mkdir(parents=True)
    (folder / "result.json").write_text(json.dumps(doc))
    return folder / "result.json"


def signed(repo_dir: Path, stamp: str, **over: Any) -> Path:
    path = hand_made(repo_dir, stamp, **over)
    doc = json.loads(path.read_text())
    store.sign(doc)
    path.write_text(json.dumps(doc))
    return path


def test_c21_c22_finding_json_and_text_carry_the_newest_retest(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["runs"] = [(0, False)] * 3
    retest(repo)
    plan["runs"] = []
    retest(repo)  # newest: fixed
    code, out = invoke(repo, "finding", FID, "--json")
    rows = json.loads(out)["retests"]
    assert code == 0 and [r["result"] for r in rows] == ["fixed", "still_reproducible"]
    assert set(rows[0]) == {"result", "reason", "runs", "passed", "at", "same_commit"}
    _, text = invoke(repo, "finding", FID)
    assert "retest: fixed (0 of 3 runs, " in text
    assert "(not a scan: findings.json is unchanged)" in text


def test_c21_a_finding_without_retests_has_no_key_and_no_line(repo: Path) -> None:
    _, out = invoke(repo, "finding", FID, "--json")
    assert "retests" not in json.loads(out)
    assert "retest:" not in invoke(repo, "finding", FID)[1]


def test_c21_at_most_five_newest_first(repo: Path) -> None:
    for n in range(7):
        signed(repo, f"2026-12-06T10-00-0{n}Z", at=f"2026-12-06T10:00:0{n}+00:00")
    rows = json.loads(invoke(repo, "finding", FID, "--json")[1])["retests"]
    assert len(rows) == 5 and rows[0]["at"].endswith("10:00:06+00:00")


def test_c22_a_still_reproducible_line_has_no_not_a_scan_note(
    repo: Path, plan: dict[str, Any]
) -> None:
    plan["runs"] = [(0, False)] * 3
    retest(repo)
    text = invoke(repo, "finding", FID)[1]
    assert "retest: still_reproducible (3 of 3 runs, " in text and "not a scan" not in text


def test_c23_history_shows_the_retest_and_the_status_does_not_move(repo: Path) -> None:
    s1.make_run(repo, "2026-12-02T10-00-00Z", [])  # a later run without it: unverified or fixed
    before = [r["status"] for r in build_history(repo)["findings"]]
    signed(repo, "2026-12-06T10-00-00Z")
    rows = build_history(repo)["findings"]
    assert [r["status"] for r in rows] == before
    assert rows[0]["retest"] == {
        "result": "fixed",
        "reason": None,
        "at": "2026-12-06T10:00:00+00:00",
    }
    code, out = invoke(repo, "history")
    assert code == 0 and out.splitlines()[-1].endswith(" retest:fixed")
    assert (
        json.loads(invoke(repo, "history", "--json")[1])["findings"][0]["retest"]["result"]
        == "fixed"
    )


@pytest.mark.parametrize(
    "over",
    [
        {"result": "pwned"},
        {"schema": 2},
        {"finding": "aaaaaaaaaaaaaaaa"},
        {"result": "cannot_confirm", "reason": "because"},
        {"result": "fixed", "reason": "timeout"},
        {"runs": "3"},
        {"at": "yesterday"},
    ],
)
def test_c24_a_signed_file_outside_the_closed_lists_is_skipped(repo: Path, over: dict) -> None:
    signed(repo, "2026-12-06T10-00-00Z", **over)
    assert "retests" not in json.loads(invoke(repo, "finding", FID, "--json")[1])


def test_c24_unreadable_files_are_skipped(repo: Path) -> None:
    folder = repo / ".assay" / "retests" / FID / "2026-12-06T10-00-00Z"
    folder.mkdir(parents=True)
    (folder / "result.json").write_text("{not json")
    code, out = invoke(repo, "finding", FID, "--json")
    assert code == 0 and "retests" not in json.loads(out)


def test_c24a_a_file_without_a_mac_or_with_a_wrong_one_is_skipped(repo: Path) -> None:
    hand_made(repo, "2026-12-06T10-00-00Z")  # result fixed, no mac
    assert "retest:" not in invoke(repo, "finding", FID)[1]
    path = signed(repo, "2026-12-06T11-00-00Z")
    assert "retest: fixed" in invoke(repo, "finding", FID)[1]
    doc = json.loads(path.read_text())
    doc["result"], doc["reason"] = "cannot_confirm", "timeout"  # edited after signing
    path.write_text(json.dumps(doc))
    assert "retest:" not in invoke(repo, "finding", FID)[1]
    doc["mac"] = "0" * 64
    path.write_text(json.dumps(doc))
    assert "retest:" not in invoke(repo, "finding", FID)[1]


def test_c24a_a_mac_does_not_move_to_another_finding(repo: Path) -> None:
    path = signed(repo, "2026-12-06T10-00-00Z")
    other = repo / ".assay" / "retests" / "aaaaaaaaaaaaaaaa" / "2026-12-06T10-00-00Z"
    other.mkdir(parents=True)
    doc = json.loads(path.read_text())
    (other / "result.json").write_text(json.dumps(doc))
    assert store.verified(doc)
    from assay.retest.view import read_results

    assert read_results(repo, "aaaaaaaaaaaaaaaa") == []


def test_c24a_without_a_key_nothing_is_shown(repo: Path, _assay_home: Path) -> None:
    signed(repo, "2026-12-06T10-00-00Z")
    (_assay_home / "chat.key").unlink()
    assert "retest:" not in invoke(repo, "finding", FID)[1]


def test_c24a_the_command_signs_what_it_writes(repo: Path, plan: dict[str, Any]) -> None:
    retest(repo)
    assert "mac" in s1.saved(repo)
    assert "retest: fixed" in invoke(repo, "finding", FID)[1]


def test_c25_findings_json_and_gate_inputs_are_unchanged_by_a_retest(
    repo: Path, plan: dict[str, Any]
) -> None:
    path = repo / ".assay" / "runs" / RUN_A / "findings.json"
    before = path.read_bytes()
    plan["runs"] = [(0, False)] * 3
    retest(repo)
    assert path.read_bytes() == before
    detail = json.loads(invoke(repo, "finding", FID, "--json")[1])
    assert detail["finding"]["state"] == "needs_validation"


def test_c24a_a_non_ascii_mac_is_skipped_not_a_crash(repo: Path) -> None:
    path = hand_made(repo, "2026-12-06T10-00-00Z")
    doc = json.loads(path.read_text())
    doc["mac"] = "\u00e9" * 64
    path.write_text(json.dumps(doc))
    code, out = invoke(repo, "finding", FID)
    assert code == 0 and "retest:" not in out
    assert store.verified(doc) is False
