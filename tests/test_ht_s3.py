"""hunt-tasks S3 (criteria 43-52): `clean` only with recorded evidence. The verdict is a pure
function of the task, how its driver ended and the recorder's exchanges; no model, no Docker."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.hunt import recorder, taskrun, tasks
from assay.output import run_dir_for
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt
from tests.test_h1_hunt_session import scan as scan
from tests.test_ht_s1 import Traffic, seed, tasks_json


def task(
    cls: str = "sqli",
    method: str = "GET",
    path: str = "/search",
    param: str = "q",
    kind: str = "endpoint",
    tid: str = "T-a1",
) -> tasks.Task:
    return tasks.Task(tid, kind, cls, method, path, param, "", "h", None, "p")


def ex(path: str, status: int = 200, method: str = "GET", body: str = "") -> dict[str, Any]:
    return recorder.build_exchange("task:T-a1", method, path, status, [], b"ok", [], body.encode())


def rec(t: tasks.Task, ended: str = "finished", candidates: list[str] | None = None):
    r = taskrun.Record(t, ended=ended)
    r.candidates = candidates or []
    return r


def verdict(t: tasks.Task, exchanges: list[dict[str, Any]], **kw: Any) -> tuple[str, str | None]:
    return taskrun.verdict(rec(t, **kw), True, exchanges)


def test_c44_three_counting_requests_and_no_candidate_is_clean_with_evidence() -> None:
    t = task()
    xs = [ex("/search?q=1")] * 3
    assert verdict(t, xs) == ("clean", None)
    assert taskrun.evidence_ids(t, xs) == ["task:T-a1#1", "task:T-a1#2", "task:T-a1#3"]
    assert verdict(t, xs[:2]) == ("tested", "too_few_requests")
    assert verdict(t, [ex("/other?q=1")] * 5) == ("not_tested", "no_requests")


def test_c44_evidence_is_the_first_five_counting_exchanges_by_position() -> None:
    t = task()
    xs = [ex("/search?q=1"), ex("/x"), *[ex("/search?q=2")] * 6]
    assert taskrun.evidence_ids(t, xs) == [f"task:T-a1#{n}" for n in (1, 3, 4, 5, 6)]


def test_c45_templates_ids_and_uuids_share_a_template() -> None:
    assert taskrun.template("/files/0f8fad5b-d35e-4f5a-9d66-6a6a6a6a6a6a") == "/files/{id}"
    assert taskrun.template("/files/12?x=1") == "/files/{id}"
    assert taskrun.template("/a/0123456789abcdef/b") == "/a/{id}/b"
    assert taskrun.template("/a/0123456789abcde/b") == "/a/0123456789abcde/b"  # 15 hex: no


def test_c45_access_control_counts_other_ids_and_401_but_sqli_does_not() -> None:
    ac = task("access_control", "GET", "/api/orders/7", "")
    xs = [ex("/api/orders/8"), ex("/api/orders/9"), ex("/api/orders/7")]
    assert verdict(ac, xs) == ("clean", None)
    unauth = [ex("/api/orders/8", 401), ex("/api/orders/9", 403), ex("/api/orders/7", 401)]
    assert verdict(ac, unauth) == ("clean", None)
    sq = task()
    assert verdict(sq, [ex("/search?q=1", 401)] * 3) == ("tested", "too_few_requests")
    assert verdict(sq, [ex("/search?q=1", 407)] * 3) == ("tested", "too_few_requests")
    assert verdict(ac, [ex("/api/orders/7", 407)] * 3) == ("tested", "too_few_requests")


def test_c45_the_parameter_the_method_and_the_status_decide() -> None:
    t = task()
    assert verdict(t, [ex("/search")] * 3) == ("tested", "too_few_requests")  # no q
    assert verdict(t, [ex("/search?q=1", 500)] * 3) == ("tested", "too_few_requests")
    assert verdict(t, [ex("/search?q=1", 499)] * 3) == ("clean", None)
    assert verdict(t, [ex("/search?q=1", 500)] * 3 + [ex("/search?q=1", 200)] * 2) == (
        "tested",
        "too_few_requests",
    )
    assert verdict(t, [ex("/search?q=1", method="POST")] * 3) == ("tested", "too_few_requests")
    post = task(method="POST")
    body = [ex("/search", method="POST", body="q=1&z=2")] * 3
    assert verdict(post, body) == ("clean", None)
    js = [ex("/search", method="POST", body='{"q": "1"}')] * 3
    assert verdict(post, js) == ("clean", None)
    assert verdict(post, [ex("/search", method="POST", body="z=2")] * 3) == (
        "tested",
        "too_few_requests",
    )


def test_c46_a_candidate_in_the_task_or_naming_its_path_and_class_is_never_clean() -> None:
    t = task()
    xs = [ex("/search?q=1")] * 4
    assert taskrun.verdict(rec(t, candidates=["f-1"]), True, xs) == ("tested", "finding")
    assert taskrun.verdict(rec(t), True, xs, [("/search", "sqli")]) == ("tested", "finding")
    assert taskrun.verdict(rec(t), True, xs, [("/search", "xss_reflected")]) == ("clean", None)
    assert taskrun.verdict(rec(t), True, xs, [("/other", "sqli")]) == ("clean", None)
    ac = task("access_control", "GET", "/o/7", "")
    assert taskrun.verdict(rec(ac), True, [ex("/o/7")] * 3, [("/o/9", "access_control")]) == (
        "tested",
        "finding",
    )


def test_c47_a_ceiling_or_interrupt_is_tested_whatever_the_count() -> None:
    xs = [ex("/search?q=1")] * 9
    assert verdict(task(), xs, ended="ceiling") == ("tested", "cut_short")
    assert verdict(task(), xs, ended="interrupted") == ("tested", "interrupted")


def test_c48_no_matching_path_is_no_requests_and_few_is_too_few() -> None:
    assert verdict(task(), []) == ("not_tested", "no_requests")
    assert verdict(task(), [ex("/search?q=1")]) == ("tested", "too_few_requests")
    assert verdict(task(), [ex("/search?q=1", 500)] * 4) == ("tested", "too_few_requests")


def test_c49_a_finding_task_is_never_clean() -> None:
    ft = task(kind="finding", path="/search", param="")
    assert verdict(ft, [ex("/search")] * 9) == ("tested", "no_candidate")
    assert verdict(ft, []) == ("not_tested", "no_requests")
    free = tasks.free_task()
    assert verdict(free, [ex("/x")] * 9) == ("tested", "no_candidate")


def test_c43_c52_the_verdict_reads_only_its_arguments_and_an_unrecorded_run_is_not_clean() -> None:
    r = rec(task())
    assert taskrun.verdict(r, False, [ex("/search?q=1")] * 3) == ("tested", "not_recorded")
    import inspect

    src = inspect.getsource(taskrun.verdict) + inspect.getsource(taskrun.counting)
    for word in ("oracle", "commands.log", "poc", "model"):
        assert word not in src.lower().replace("no model text", "").replace("no oracle", "")


def test_c50_the_clean_row_and_the_summary_carry_the_n_and_the_disclaimer() -> None:
    r = rec(task())
    r.state, r.requests, r.provisional = "clean", 3, False
    text = "no flaw seen in 3 recorded requests; not a proof of absence"
    assert taskrun.row(r)["note"] == text
    assert text in taskrun.summary_line([r])
    r.provisional = True
    assert "note" not in taskrun.row(r)


def run_focus(scan: Path, plan: list[list[tuple[str, str]]], **kw: Any) -> list[dict[str, Any]]:
    seed(scan)
    docker = HuntDocker()
    deps, _ = deps_for(docker, Traffic(docker, plan))
    code, out, _ = hunt(scan, deps, focus=["sqli"], **kw)
    assert code == 0, out
    return tasks_json(scan)["tasks"]


def test_c44_c51_a_run_writes_clean_with_ids_that_exist_in_the_recording(scan: Path) -> None:
    every = [("GET", "/search?q=1")] * 3 + [("GET", "/other")] * 3  # /other has no parameter
    rows = run_focus(scan, [every])
    sqli = next(r for r in rows if r["target"]["path"] == "/search")
    assert sqli["state"] == "clean" and sqli["provisional"] is False
    assert sqli["spent"]["requests"] == 3 and len(sqli["evidence"]) == 3
    lines = (
        (run_dir_for(scan) / "hunt" / "recordings" / f"task_{sqli['id']}.jsonl")
        .read_text()
        .splitlines()
    )
    for ident in sqli["evidence"]:
        label, n = ident.split("#")
        assert label == f"task:{sqli['id']}"
        item = json.loads(lines[int(n) - 1])
        assert item["path"] == "/search" and "q=1" in item["query"]
    others = [r for r in rows if r["id"] != sqli["id"]]
    assert others and all(r["state"] != "clean" for r in others)
