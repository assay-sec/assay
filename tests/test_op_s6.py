"""oracle-precision S6 (criteria 34-36): "proof gap" as wording. The grouping of the discard
codes is a pure function; the stored files do not change. No Docker, no model."""

from __future__ import annotations

import pytest

from assay.hunt import outcomes, reasons
from assay.hunt.candidate import Candidate


def test_c34_the_four_unproven_codes_and_the_five_refused_ones() -> None:
    for code in ("not_reproduced", "timeout", "target_not_ready", "time_limit"):
        assert outcomes.proof_state(code) == "not_proven", code
    for code in (
        "invalid_candidate",
        "invalid_snippet",
        "duplicate",
        "candidate_limit",
        "passes_with_target_stopped",
    ):
        assert outcomes.proof_state(code) == "refused", code


def test_c34_counts_are_grouped_with_the_codes_unchanged_inside() -> None:
    got = outcomes.group_counts(
        {"timeout": 1, "not_reproduced": 2, "passes_with_target_stopped": 1},
        {"invalid_candidate": 2, "duplicate": 1},
    )
    assert got == {
        "not_proven": {"not_reproduced": 2, "timeout": 1},
        "refused": {"duplicate": 1, "invalid_candidate": 2, "passes_with_target_stopped": 1},
    }
    assert outcomes.group_counts({}) == {}
    assert list(outcomes.group_counts({"timeout": 1})) == ["not_proven"]


def test_c36_every_released_reason_code_is_in_a_group() -> None:
    for code in reasons.CODES:
        assert outcomes.proof_state(code) in ("not_proven", "refused"), code


def test_c36_a_code_in_no_group_is_an_error() -> None:
    with pytest.raises(ValueError, match="new_code"):
        outcomes.proof_state("new_code")
    with pytest.raises(ValueError, match="no proof state"):
        outcomes.group_counts({"new_code": 1})


def test_c36_the_groups_do_not_overlap() -> None:
    assert not outcomes._NOT_PROVEN_CODES & outcomes._REFUSED_CODES
    assert set(reasons.CODES) == outcomes._NOT_PROVEN_CODES | outcomes._REFUSED_CODES


def test_c35_outcomes_json_keeps_its_shape() -> None:
    cands = [
        Candidate(
            id=f"c{i}",
            title=f"t{i}",
            kind="dast",
            severity="high",
            cwe="CWE-89",
            location={},
            description="d",
            poc="p",
        )
        for i in range(3)
    ]
    got = outcomes.build(
        cands,
        [(cands[0], "c0.sh")],
        [(cands[1], reasons.NOT_REPRODUCED)],
        {"c1": "never passed"},
        [reasons.Reason(reasons.DUPLICATE, "duplicate")],
    )
    assert got == {
        "candidates": [
            {"id": "c0", "title": "t0", "outcome": "reproduced", "code": None, "detail": ""},
            {
                "id": "c1",
                "title": "t1",
                "outcome": "discarded",
                "code": "not_reproduced",
                "detail": "never passed",
            },
            {
                "id": "c2",
                "title": "t2",
                "outcome": "discarded",
                "code": "time_limit",
                "detail": "",
            },
        ],
        "rejections": [{"code": "duplicate", "detail": "duplicate", "count": 1}],
    }
