"""hunt-proof S1 (criteria 1-10): closed discard reasons end to end. Fake Docker, no model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import reasons
from assay.hunt.candidate import replay_verdict
from assay.hunt.replay import replay_all
from assay.hunt.tools import HuntLog, HuntTools
from assay.output import run_dir_for
from assay.output import validate as schema_validate
from assay.redact import Redactor
from tests.test_h1_hunt_session import deps_for, hunt, ledger
from tests.test_h2_hunt_replay import (
    BASE,
    PocDocker,
    args,
    doc,
    mixed_handler,
    report_all,
)
from tests.test_h2_hunt_replay import scan as scan

TEN = (
    "invalid_candidate",
    "invalid_snippet",
    "duplicate",
    "candidate_limit",
    "passes_with_target_stopped",
    "not_reproduced",
    "timeout",
    "target_not_ready",
    "time_limit",
    "poc_failed_in_box",  # AD-461 amends criterion 1: nine codes became ten
)


# -- criterion 1 -----------------------------------------------------------------------------


def test_c1_the_ten_codes_and_no_others() -> None:
    assert reasons.CODES == TEN
    for code in TEN:
        assert reasons.Reason(code).code == code
    for bad in ("oracle_contradicts", "", "Timeout", "passes without target"):
        with pytest.raises(ValueError):
            reasons.Reason(bad)


# -- criterion 4 -----------------------------------------------------------------------------


def test_c4_detail_is_cut_at_200_characters() -> None:
    assert len(reasons.Reason("timeout", "x" * 500).detail) == 200


# -- criterion 2 -----------------------------------------------------------------------------


class _NoSession:
    pass


def make_tools(tmp_path: Path) -> HuntTools:
    return HuntTools(_NoSession(), HuntLog(tmp_path / "hunt", Redactor()), 99, base_url=BASE)  # type: ignore[arg-type]


def test_c2_report_time_refusals_carry_a_code_and_a_detail(tmp_path: Path) -> None:
    t = make_tools(tmp_path)
    t.report_finding(**args(kind="cats"))
    t.report_finding(**args(location={"method": "GET", "url": "http://evil:80/x", "param": "q"}))
    t.report_finding(**args(), snippet="select 1")  # a snippet needs a code location
    assert "accepted" in t.report_finding(**args())
    assert t.report_finding(**args())["rejected"] == "duplicate"
    assert [(r.code, r.detail) for r in t.rejections] == [
        ("invalid_candidate", "kind"),
        ("invalid_candidate", "location"),
        ("invalid_snippet", "snippet"),
        ("duplicate", "duplicate"),
    ]


def test_c2_the_21st_accepted_candidate_is_candidate_limit(tmp_path: Path) -> None:
    t = make_tools(tmp_path)
    for n in range(21):
        loc = {"method": "GET", "url": f"http://web:80/p{n}", "param": "q"}
        t.report_finding(**args(location=loc))
    assert len(t.candidates) == 20
    assert [r.code for r in t.rejections] == ["candidate_limit"]


# -- criterion 3 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stopped", "stopped_to", "clean", "clean_to", "code"),
    [
        (0, False, 0, False, "passes_with_target_stopped"),
        (124, True, None, False, "timeout"),
        (137, True, None, False, "timeout"),
        (1, False, 124, True, "timeout"),
        (1, False, 137, True, "timeout"),
        (2, False, None, False, "target_not_ready"),
        (1, False, 1, False, "not_reproduced"),
        (0, True, 0, True, "timeout"),  # both: the order of replay_verdict
    ],
)
def test_c3_verdict_codes(stopped, stopped_to, clean, clean_to, code) -> None:  # type: ignore[no-untyped-def]
    v = replay_verdict(stopped, stopped_to, clean, clean_to)
    assert (v.reproduced, v.reason) == (False, code)


class FakeSession:
    def __init__(self, ready: str = "ready") -> None:
        self.ready = ready

    def stop_target(self) -> None:
        pass

    def run_poc(self, script: str, timeout_s: int, name: str) -> tuple[int, str, bool]:
        return 1, "", False

    def restart(self) -> str:
        return self.ready


def cand(n: int):  # type: ignore[no-untyped-def]
    from assay.hunt.candidate import Candidate

    return Candidate(f"c{n}", f"t{n}", "dast", "high", "CWE-89", {}, "d", "x")


def test_c3_not_ready_and_time_limit_codes_and_the_detail(tmp_path: Path) -> None:
    secret = "s3cr3t-token-value"
    result = replay_all(
        FakeSession(f"failed: {secret} " + "y" * 400),
        [cand(1)],
        tmp_path / "hunt",
        "run",
        Redactor([secret]),
    )
    assert [(c.id, code) for c, code in result.discarded] == [("c1", "target_not_ready")]
    detail = result.details["c1"]
    assert secret not in detail and len(detail) <= 200
    late = replay_all(
        FakeSession(), [cand(2)], tmp_path / "h2", "run", Redactor(), remaining_s=lambda: 0.0
    )
    assert [code for _, code in late.discarded] == ["time_limit"]


# -- criteria 5, 6, 7, 8 end to end ------------------------------------------------------------


def loc(n: int) -> dict[str, Any]:
    return {"method": "GET", "url": f"http://web:80/p{n}", "param": "q"}


def mixed_run(scan: Path, **flags: Any):  # type: ignore[no-untyped-def]
    docker = PocDocker(mixed_handler)
    good = args(location=loc(1), poc="curl $TARGET_URL/p1 | grep -q x")
    always = args(location=loc(2), poc="exit 0")
    never = args(location=loc(3), poc="exit 1")
    slow = args(location=loc(4), poc="sleep 200")
    bad = args(kind="cats")

    def script(t: HuntTools) -> None:
        report_all(good, always, never, slow)(t)
        t.report_finding(**bad)
        t.report_finding(**bad)

    deps, _ = deps_for(docker, script)
    return hunt(scan, deps, **flags)


def test_c5_c8_outcomes_json_and_ledger(scan: Path) -> None:
    mixed_run(scan)
    out = json.loads((run_dir_for(scan) / "hunt" / "outcomes.json").read_text())
    by_title = {e["id"]: e for e in out["candidates"]}
    assert len(by_title) == 4
    assert sorted((e["outcome"], e["code"]) for e in out["candidates"]) == [
        ("discarded", "not_reproduced"),
        ("discarded", "passes_with_target_stopped"),
        ("discarded", "timeout"),
        ("reproduced", None),
    ]
    assert all({"id", "title", "outcome", "code", "detail"} == set(e) for e in out["candidates"])
    assert out["rejections"] == [{"code": "invalid_candidate", "detail": "kind", "count": 2}]
    entry = ledger(scan)
    assert (entry["candidates"], entry["reproduced"], entry["discarded"]) == (4, 1, 3)
    assert (entry["rejected"], entry["flaky"]) == (2, 0)
    assert entry["discards"] == {
        "not_reproduced": 1,
        "passes_with_target_stopped": 1,
        "timeout": 1,
    }
    schema_validate(doc(scan))


def test_c6_summary_lines_alphabetical_and_absent_at_zero(scan: Path) -> None:
    _, out, _ = mixed_run(scan)
    # oracle-precision criterion 34: one line per proof state replaces the discarded and
    # rejected lines; the codes inside the brackets are unchanged
    assert "  not proven 2 (not_reproduced 1, timeout 1)" in out.splitlines()
    assert "  refused 3 (invalid_candidate 2, passes_with_target_stopped 1)" in out.splitlines()


def test_c6_no_line_when_the_count_is_zero() -> None:
    assert reasons.summary_line("discarded", {}) is None
    assert (
        reasons.summary_line(
            "discarded", reasons.count(["timeout", "not_reproduced"] * 1 + ["not_reproduced"])
        )
        == "  discarded 3 (not_reproduced 2, timeout 1)"
    )


def test_c6_a_clean_hunt_prints_neither_line(scan: Path) -> None:
    deps, _ = deps_for(PocDocker(mixed_handler), report_all(args(location=loc(1))))
    _, out, _ = hunt(scan, deps)
    assert "discarded " not in out.replace("reproduced 1, discarded 0", "")
    assert "rejected" not in out


def test_c7_json_is_one_object_with_the_keys_and_the_same_exit(scan: Path) -> None:
    code, out, _ = mixed_run(scan, json_out=True)
    data = json.loads(out)  # exactly one object, nothing else on stdout
    assert set(data) >= {
        "status",
        "reason",
        "cost_usd",
        "commands",
        "candidates",
        "reproduced",
        "flaky",
        "discarded",
        "rejected",
        "exit",
    }
    assert data["exit"] == code == 1
    assert (data["status"], data["candidates"], data["reproduced"], data["flaky"]) == (
        "ran",
        4,
        1,
        0,
    )
    assert sorted(d["code"] for d in data["discarded"]) == [
        "not_reproduced",
        "passes_with_target_stopped",
        "timeout",
    ]
    assert all(set(d) == {"id", "title", "code", "detail"} for d in data["discarded"])
    assert data["rejected"] == {"invalid_candidate": 2}


def test_c7_a_failure_before_the_session_is_exit_2_with_no_json(scan: Path, tmp_path: Path) -> None:
    (Path(doc(scan)["target"]["source"]) / "assay.yaml").unlink()
    deps, _ = deps_for(PocDocker(mixed_handler))
    code, out, err = hunt(scan, deps, json_out=True)
    assert code == 2 and out == "" and err.strip()


def test_c9_c10_an_older_document_has_no_discards_and_validates(scan: Path) -> None:
    deps, _ = deps_for(PocDocker(mixed_handler), report_all(args(location=loc(1))))
    hunt(scan, deps)
    document = doc(scan)
    for entry in document["coverage"]:
        if entry["tool"] == "hunter":
            for key in ("rejected", "flaky", "discards"):
                entry.pop(key, None)
    schema_validate(document)
