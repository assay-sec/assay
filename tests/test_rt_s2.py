"""retest S2 (criteria 16-20): `fixed` only with proof that the target answered. The verdict is a
pure function, so most of this is a table; two cases go through the command."""

from __future__ import annotations

from typing import Any

import pytest

from assay.retest import reasons as R
from assay.retest.verdict import Control, RunIn, verdict
from tests import test_rt_s1 as s1
from tests.test_rt_s1 import FID, LOC, retest, saved

repo = s1.repo  # the fixtures of S1
plan = s1.plan
LOCATION = dict(LOC)
OFF = Control(1, False)


def ex(run: int, status: int, path: str = "/rest/products/search", method: str = "GET") -> dict:
    return {"label": f"{FID}:{run}", "method": method, "path": path, "status": status}


def run_in(rc: int = 1, n: int = 1, timed_out: bool = False, marked: bool = True) -> RunIn:
    return RunIn(rc, timed_out, f"{FID}:{n}", marked)


def three(rc: int = 1) -> list[RunIn | None]:
    return [run_in(rc, n) for n in (1, 2, 3)]


def answers(status: int = 200) -> list[dict]:
    return [ex(n, status) for n in (1, 2, 3)]


CASES: list[tuple[str, Any, tuple[str, str | None]]] = [
    ("fixed", (OFF, three(), answers(), 3), (R.FIXED, None)),
    ("still, 3 of 3", (OFF, three(0), answers(), 3), (R.STILL_REPRODUCIBLE, None)),
    (
        "still, flaky",
        (OFF, [run_in(0, 1), run_in(1, 2), run_in(1, 3)], [], 3),
        (R.STILL_REPRODUCIBLE, None),
    ),
    (
        "still, a pass and a run that did not execute",
        (OFF, [run_in(0, 1), None, None], [], 3),
        (R.STILL_REPRODUCIBLE, None),
    ),
    (
        "control passes",
        (Control(0, False), three(0), answers(), 3),
        (R.CANNOT_CONFIRM, R.POC_PASSES_WITHOUT_TARGET),
    ),
    (
        "control timeout first",
        (Control(0, True), three(1), answers(), 3),
        (R.CANNOT_CONFIRM, R.TIMEOUT),
    ),
    (
        "a run times out",
        (OFF, [run_in(1, 1), run_in(124, 2, True), run_in(1, 3)], answers(), 3),
        (R.CANNOT_CONFIRM, R.TIMEOUT),
    ),
    (
        "nothing ready",
        (OFF, [None, None, None], answers(), 3),
        (R.CANNOT_CONFIRM, R.TARGET_NOT_READY),
    ),
    ("budget spent", (OFF, [], answers(), 3), (R.CANNOT_CONFIRM, R.TIME_LIMIT)),
    ("exit 127", (OFF, three(127), answers(), 3), (R.CANNOT_CONFIRM, R.POC_ERROR)),
    (
        "exit 2 among 1s",
        (OFF, [run_in(1, 1), run_in(2, 2), run_in(1, 3)], answers(), 3),
        (R.CANNOT_CONFIRM, R.POC_ERROR),
    ),
    ("no exchange", (OFF, three(), [], 3), (R.CANNOT_CONFIRM, R.NO_RESPONSE_SEEN)),
    ("not recorded", (OFF, three(), None, 3), (R.CANNOT_CONFIRM, R.NO_RESPONSE_SEEN)),
    (
        "5xx only",
        (OFF, three(), [ex(1, 502), ex(2, 503), ex(3, 502)], 3),
        (R.CANNOT_CONFIRM, R.TARGET_ERROR),
    ),
    ("404 only", (OFF, three(), answers(404), 3), (R.CANNOT_CONFIRM, R.UNEXPECTED_STATUS)),
    (
        "fewer than N",
        (OFF, [None, run_in(1, 2), run_in(1, 3)], answers(), 3),
        (R.CANNOT_CONFIRM, R.INCOMPLETE),
    ),
]


@pytest.mark.parametrize(("name", "args", "want"), CASES, ids=[c[0] for c in CASES])
def test_c20_the_table(name: str, args: tuple, want: tuple[str, str | None]) -> None:
    control, runs, exchanges, planned = args
    got = verdict(control, runs, exchanges, LOCATION, planned)
    assert (got.result, got.reason) == want


def test_c20_every_reason_and_both_other_results_are_covered_once() -> None:
    wanted = {c[2] for c in CASES}
    assert {r for _, r in wanted if r} == set(R.REASONS) - {R.POC_MISSING}
    assert {res for res, _ in wanted} == set(R.RESULTS)


def test_c20_the_order_a_pass_beats_everything_after_a_failed_control() -> None:
    runs = [run_in(0, 1), run_in(124, 2, True), run_in(127, 3)]
    assert verdict(OFF, runs, [], LOCATION, 3).result == R.STILL_REPRODUCIBLE


def test_c7_a_control_timeout_with_a_passing_run_is_still_reproducible() -> None:
    for control in (Control(0, True), Control(124, True)):
        got = verdict(control, [run_in(0, 1), run_in(1, 2), run_in(1, 3)], [], LOCATION, 3)
        assert (got.result, got.reason) == (R.STILL_REPRODUCIBLE, None)


def test_c20_incomplete_comes_after_the_exchange_checks() -> None:
    got = verdict(OFF, [None, run_in(1, 2), run_in(1, 3)], [], LOCATION, 3)
    assert got.reason == R.NO_RESPONSE_SEEN


def one(status: int, path: str = "/rest/products/search", method: str = "GET") -> str | None:
    got = verdict(OFF, [run_in(1, 1)], [ex(1, status, path, method)], LOCATION, 1)
    return got.reason if got.result != R.FIXED else None


# -- criterion 16 and 16a --------------------------------------------------------------------


@pytest.mark.parametrize("status", [200, 201, 302, 399, 400, 401, 403, 405, 422])
def test_c16_a_fixed_app_answer_counts(status: int) -> None:
    assert one(status) is None


@pytest.mark.parametrize("status", [404, 429, 408, 409, 418, 451])
def test_c16a_other_4xx_is_unexpected_status_and_the_detail_lists_it(status: int) -> None:
    assert one(status) == R.UNEXPECTED_STATUS
    got = verdict(OFF, [run_in(1, 1)], [ex(1, status)], LOCATION, 1)
    assert str(status) in got.detail


def test_c16_the_statuses_are_recorded_in_the_detail_of_a_fixed_result() -> None:
    got = verdict(OFF, three(), [ex(1, 200), ex(2, 403), ex(3, 200)], LOCATION, 3)
    assert got.result == R.FIXED and "200" in got.detail and "403" in got.detail


def test_c16_one_answer_among_failures_is_enough_for_that_run() -> None:
    exchanges = [ex(1, 502), ex(1, 200), ex(2, 404), ex(2, 403), ex(3, 200)]
    assert verdict(OFF, three(), exchanges, LOCATION, 3).result == R.FIXED


# -- criteria 17 to 19 -----------------------------------------------------------------------


def test_c17_not_recorded_has_the_detail() -> None:
    assert verdict(OFF, three(), None, LOCATION, 3).detail == "not_recorded"


def test_c17_a_run_whose_label_never_marked_has_no_answer() -> None:
    got = verdict(OFF, [run_in(1, 1, marked=False)], [ex(1, 200)], LOCATION, 1)
    assert got.reason == R.NO_RESPONSE_SEEN


def test_c17_an_exchange_of_another_run_does_not_count() -> None:
    got = verdict(OFF, [run_in(1, 2)], [ex(1, 200)], LOCATION, 1)
    assert got.reason == R.NO_RESPONSE_SEEN


def test_c18_one_200_and_one_500_counts_only_502_503_is_target_error() -> None:
    got = verdict(OFF, [run_in(1, 1)], [ex(1, 200), ex(1, 500)], LOCATION, 1)
    assert got.result == R.FIXED
    assert one(503) == R.TARGET_ERROR


def test_c19_another_path_or_method_does_not_count_and_a_trailing_slash_does() -> None:
    assert one(200, "/") == R.NO_RESPONSE_SEEN
    assert one(200, method="POST") == R.NO_RESPONSE_SEEN
    assert one(200, "/rest/products/search/") is None


def test_c19_a_code_location_counts_an_answer_at_any_path() -> None:
    got = verdict(OFF, [run_in(1, 1)], [ex(1, 200, "/anything")], {"path": "a.js", "line": 3}, 1)
    assert got.result == R.FIXED


# -- through the command ---------------------------------------------------------------------


def test_c16a_the_command_says_cannot_confirm_for_a_404(repo, plan) -> None:  # type: ignore[no-untyped-def]
    plan["exchanges"] = [{"method": "GET", "path": "/rest/products/search", "status": 404}]
    code, out, _ = retest(repo)
    assert code == 3 and "reason unexpected_status" in out and "404" in saved(repo)["detail"]


def test_c17_the_command_over_an_https_target_is_never_fixed(repo, plan) -> None:  # type: ignore[no-untyped-def]
    plan["not_recorded"] = True
    code, out, _ = retest(repo)
    assert code == 3 and "reason no_response_seen" in out
    assert saved(repo)["detail"] == "not_recorded"


def test_c16_the_command_is_fixed_with_a_recorded_answer(repo, plan) -> None:  # type: ignore[no-untyped-def]
    code, out, _ = retest(repo)
    assert code == 0 and "fixed" in out and "200" in saved(repo)["detail"]
