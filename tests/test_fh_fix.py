"""findings-history fix pass (review P1-P5): the chain rules the first build got wrong. Written
from the review's repros and the plan's Fix pass line."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay.insight.history import build_history
from tests.web_support import document, fid, finding, make_client, write_run

R = [f"2026-11-1{d}T10-00-00Z" for d in range(1, 8)]
RAN = [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}]
FAILED = [{"tool": "semgrep", "kind": "sast", "status": "failed", "reason": "boom"}]


def run(
    repo: Path, i: int, findings: list[dict[str, Any]], coverage: Any = RAN, **extra: Any
) -> None:
    doc = document(findings)
    doc["coverage"] = coverage
    doc.update(extra)
    write_run(repo, R[i], doc)


def at(n: int, line: int, **kw: Any) -> dict[str, Any]:
    return finding(n, snippet_fp="abc", location={"path": "a.py", "line": line}, **kw)


def test_moved_finding_links_its_id_in_the_last_run(tmp_path: Path) -> None:
    run(tmp_path, 0, [at(1, 10)])
    run(tmp_path, 1, [at(9, 14)])
    row = build_history(tmp_path)["findings"][0]
    assert row["id"] == fid(1) and row["last_id"] == fid(9)  # chain id stays the first one
    client, _ = make_client(tmp_path)
    assert client.get(f"/api/runs/{R[1]}/findings/{row['last_id']}").status_code == 200
    assert client.get(f"/api/runs/{R[1]}/findings/{row['id']}").status_code == 404


def test_id_reuse_never_drops_a_live_finding(tmp_path: Path) -> None:
    run(tmp_path, 0, [at(1, 10)])
    run(tmp_path, 1, [at(9, 14)])
    run(tmp_path, 2, [at(9, 14), at(1, 10)])  # the old code is pasted back: A, B, then A and B
    h = build_history(tmp_path)
    assert h["runs"][2]["total"] == 2
    assert sorted(f["presence"] for f in h["findings"]) == ["001", "111"]
    assert h["runs"][2]["delta"]["new"] == 1 and h["runs"][2]["delta"]["persistent"] == 1
    for i, r in enumerate(h["runs"]):  # total (live) equals the rows present in that run
        assert r["total"] + r["rejected"] == sum(f["presence"][i] == "1" for f in h["findings"])


def test_every_id_of_every_run_is_listed(tmp_path: Path) -> None:
    run(tmp_path, 0, [finding(1), finding(2), at(3, 5)])
    run(tmp_path, 1, [finding(2), at(4, 9), finding(5, state="rejected")])
    run(tmp_path, 2, [at(3, 5), finding(1), at(4, 9), finding(6)])
    h = build_history(tmp_path)
    listed = {f["id"] for f in h["findings"]} | {f["last_id"] for f in h["findings"]}
    assert {fid(n) for n in (1, 2, 3, 4, 5, 6)} <= listed
    for i, r in enumerate(h["runs"]):
        assert r["total"] + r["rejected"] == sum(f["presence"][i] == "1" for f in h["findings"])


def test_fixed_counts_in_the_first_run_that_rechecks_it(tmp_path: Path) -> None:
    run(tmp_path, 0, [finding(1)])
    run(tmp_path, 1, [], coverage=FAILED)  # semgrep did not run: not re-checked
    run(tmp_path, 2, [])  # semgrep ran and it is still gone: fixed here
    run(tmp_path, 3, [])
    h = build_history(tmp_path)
    assert [r["delta"]["fixed"] for r in h["runs"][1:]] == [0, 1, 0]
    assert [r["delta"]["unverified"] for r in h["runs"][1:]] == [1, 0, 0]
    assert h["findings"][0]["status"] == "fixed"
    assert sum(r["delta"]["fixed"] for r in h["runs"][1:]) == 1  # one fixed finding, one count


def test_returning_after_a_run_that_did_not_check_is_persistent(tmp_path: Path) -> None:
    run(tmp_path, 0, [finding(1)])
    run(tmp_path, 1, [], coverage=FAILED)
    run(tmp_path, 2, [finding(1)])
    h = build_history(tmp_path)
    d = h["runs"][2]["delta"]
    assert (d["new"], d["persistent"], d["fixed"]) == (0, 1, 0)
    assert h["findings"][0]["reappeared"] is True and h["findings"][0]["status"] == "open"


def test_returning_after_a_verified_fix_is_new(tmp_path: Path) -> None:
    run(tmp_path, 0, [finding(1)])
    run(tmp_path, 1, [])
    run(tmp_path, 2, [finding(1)])
    d = build_history(tmp_path)["runs"][2]["delta"]
    assert (d["new"], d["persistent"]) == (1, 0)


def test_rejected_finding_with_a_moved_line_is_one_chain(tmp_path: Path) -> None:
    run(tmp_path, 0, [at(1, 10)])
    run(tmp_path, 1, [at(9, 14, state="rejected")])
    h = build_history(tmp_path)
    assert [(f["status"], f["presence"]) for f in h["findings"]] == [("rejected", "11")]
    d = h["runs"][1]["delta"]
    assert (d["fixed"], d["new"]) == (0, 0)


def test_unreadable_findings_are_counted_and_never_look_fixed(tmp_path: Path) -> None:
    run(tmp_path, 0, [finding(1), finding(2)])
    bad = finding(3)
    bad["severity"] = "bogus"  # clean_document drops it and counts it
    run(tmp_path, 1, [finding(2), bad])
    h = build_history(tmp_path)
    assert [r["skipped_findings"] for r in h["runs"]] == [0, 1]
    assert h["runs"][1]["delta"]["fixed"] == 0 and h["runs"][1]["delta"]["unverified"] == 1
    assert {f["id"]: f["status"] for f in h["findings"]}[fid(1)] == "unverified"


def test_masked_result_is_memoised_until_a_run_changes(tmp_path: Path) -> None:
    secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    run(tmp_path, 0, [finding(1, title=f"leaked {secret}")])
    first = build_history(tmp_path)
    assert secret not in str(first) and build_history(tmp_path) is first
    run(tmp_path, 1, [finding(1, title=f"leaked {secret}")])
    second = build_history(tmp_path)
    assert second is not first and len(second["runs"]) == 2 and secret not in str(second)


def test_history_route_runs_off_the_event_loop() -> None:
    import inspect

    from assay.web import app

    source = inspect.getsource(app)
    assert "def history(request: Request)" in source and "async def history(" not in source
