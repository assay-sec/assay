"""dynamic-trust S3 (criteria 19-26): a tool that ran in the base and did not run in the head keeps
the base's findings open; they are never Fixed (FN-01)."""

from __future__ import annotations

from typing import Any

from assay.comment_policy import Policy
from assay.gate import Baseline, decide_new_only, decide_recorded, introduced, not_rechecked
from assay.model import CoverageEntry, Finding, Source
from assay.pr_comment import build, render
from assay.runs import diff_documents, render_diff
from tests.test_pf_s1 import jf

TEXT = "1 finding(s) of zap not re-checked: zap did not run in this scan"


def cov(tool: str, kind: str, status: str, reason: str | None = None) -> dict[str, Any]:
    return {"tool": tool, "kind": kind, "status": status, "reason": reason}


def doc(findings: list[dict[str, Any]], coverage: list[dict[str, Any]], **run: Any) -> dict:
    return {
        "findings": findings,
        "coverage": coverage,
        "run": {"exit_code": 0, "exit_reason": "ok", **run},
        "target": {"commit": "abc"},
        "scope": {"include": ["**"], "exclude": []},
    }


def zap(severity: str = "high", n: str = "z") -> dict[str, Any]:
    return jf(n, severity, kind="dast", tool="zap")


ZID = zap()["id"]
BASE = doc([zap()], [cov("zap", "dast", "ran")])
HEAD_SKIPPED = doc(
    [], [cov("semgrep", "sast", "ran"), cov("zap", "dast", "skipped", "no run recipe")]
)


def to_models(d: dict) -> tuple[list[Finding], list[CoverageEntry]]:
    findings = [
        Finding(
            f["id"], f["kind"], f["severity"], f["state"], f["title"], f.get("rule_id"),
            [Source(s["tool"], s.get("rule_id")) for s in f["sources"]], f["location"],
        )
        for f in d["findings"]
    ]  # fmt: skip
    coverage = [
        CoverageEntry(c["tool"], c["kind"], c["status"], c.get("reason")) for c in d["coverage"]
    ]
    return findings, coverage


def test_criterion_19_lists_base_findings_of_a_tool_that_did_not_run() -> None:
    assert [f["id"] for f, _ in not_rechecked(BASE, HEAD_SKIPPED)] == [ZID]
    failed = doc([], [cov("zap", "dast", "failed", "boom")])
    assert [f["id"] for f, _ in not_rechecked(BASE, failed)] == [ZID]
    absent = doc([], [])
    assert [f["id"] for f, _ in not_rechecked(BASE, absent)] == [ZID]


def test_criterion_19_not_listed_when_found_again_ran_or_base_failed() -> None:
    again = doc([zap()], [cov("zap", "dast", "skipped")])
    assert not_rechecked(BASE, again) == []
    ran = doc([], [cov("zap", "dast", "ran")])
    assert not_rechecked(BASE, ran) == []
    base_failed = doc([zap()], [cov("zap", "dast", "failed")])
    assert not_rechecked(base_failed, HEAD_SKIPPED) == []
    other_kind = doc([], [cov("zap", "sast", "skipped"), cov("zap", "dast", "ran")])
    assert not_rechecked(BASE, other_kind) == []


def test_criterion_20_gate_fails_with_exit_1_and_the_text() -> None:
    findings, coverage = to_models(HEAD_SKIPPED)
    verdict, new = decide_new_only(findings, coverage, "high", Baseline("b1", BASE))
    assert verdict.code == 1
    assert verdict.reason == f"gate failed (new-only vs b1): {TEXT}"
    assert new.not_rechecked == (ZID,)


def test_criterion_21_below_fail_on_keeps_the_code_and_says_it() -> None:
    base = doc([zap("low")], [cov("zap", "dast", "ran")])
    findings, coverage = to_models(HEAD_SKIPPED)
    verdict, _ = decide_new_only(findings, coverage, "high", Baseline("b1", base))
    assert verdict.code == 0 and verdict.reason.endswith(TEXT)


def test_criterion_20_fail_on_never_does_not_fail() -> None:
    findings, coverage = to_models(HEAD_SKIPPED)
    verdict, _ = decide_new_only(findings, coverage, "never", Baseline("b1", BASE))
    assert verdict.code == 0


def test_criterion_20_a_failed_tool_in_the_head_combines() -> None:
    head = doc([], [cov("zap", "dast", "failed", "boom")])
    findings, coverage = to_models(head)
    verdict, _ = decide_new_only(findings, coverage, "high", Baseline("b1", BASE))
    assert (
        verdict.code == 1 and TEXT in verdict.reason and "incomplete: zap failed" in verdict.reason
    )


def test_criterion_23_diff_leaves_them_out_of_left() -> None:
    diff = diff_documents(BASE, HEAD_SKIPPED)
    assert diff["left"] == []
    assert [f["id"] for f in diff["not_rechecked"]] == [ZID]
    assert "not re-checked" in render_diff({"base": "a", "current": "b", **diff})
    gone = diff_documents(BASE, doc([], [cov("zap", "dast", "ran")]))
    assert [f["id"] for f in gone["left"]] == [ZID] and "not_rechecked" not in gone


def comment(policy: Policy | None = None, max_chars: int = 60000) -> str:
    head = doc([], HEAD_SKIPPED["coverage"], exit_code=1, exit_reason="gate failed")
    return render(
        build("r", head, Baseline("b1", BASE), policy=policy or Policy(), max_chars=max_chars)
    )


def test_criterion_24_comment_not_fixed_and_says_not_rechecked() -> None:
    text = comment()
    assert "### Fixed" not in text
    assert f"Not re-checked: {TEXT}" in text
    assert "Unchanged: 1" in text


def test_criterion_24_kept_by_policy_cut_and_quiet() -> None:
    assert f"Not re-checked: {TEXT}" in comment(Policy(include=(), min_severity="critical"))
    assert f"Not re-checked: {TEXT}" in comment(max_chars=200)
    head = doc([], [cov("zap", "dast", "skipped")], exit_code=0, exit_reason="gate passed")
    low = doc([zap("low")], [cov("zap", "dast", "ran")])
    quiet = render(build("r", head, Baseline("b1", low), policy=Policy(mode="on-failure")))
    assert f"Not re-checked: {TEXT}" in quiet and "assay-quiet" not in quiet


def test_criterion_25_recorded_regate_applies_the_rule() -> None:
    findings, coverage = to_models(HEAD_SKIPPED)
    verdict = decide_recorded(
        findings, coverage, "high", "b1", [], not_rechecked=[("zap", "high", False)]
    )
    assert verdict.code == 1 and TEXT in verdict.reason


def test_criterion_26_base_that_could_not_run_is_unchanged() -> None:
    base = doc([], [cov("zap", "dast", "skipped")])
    head = doc([zap()], [cov("zap", "dast", "ran")])
    findings, coverage = to_models(head)
    verdict, new = decide_new_only(findings, coverage, "high", Baseline("b1", base))
    assert verdict.code == 1 and new.incomplete == ("zap",) and new.not_rechecked == ()


def test_not_rechecked_line_points_to_the_docs_section() -> None:
    line = next(
        ln for ln in comment(Policy()).splitlines() if ln.lstrip("- ").startswith("Not re-checked:")
    )
    assert line.endswith(
        'See "Findings that were not re-checked" in docs/integrations/github-actions.md.'
    )


def _recorded_head() -> dict:
    """The head document `scan --baseline` writes: the new-only record plus the gate triples."""
    head = doc([], HEAD_SKIPPED["coverage"], exit_code=1, exit_reason="gate failed")
    new = introduced(BASE, head)
    head["run"]["baseline"] = {
        "id": "b1",
        "introduced": 0,
        "new_ids": sorted(new.ids),
        "not_rechecked": list(new.not_rechecked),
        "not_rechecked_gate": [list(t) for t in new.stale],
    }
    return head


def test_recorded_regate_without_a_baseline_document_keeps_not_rechecked() -> None:
    from assay.hunt.run import gate_verdict

    head = _recorded_head()
    assert head["run"]["baseline"]["not_rechecked_gate"] == [["zap", "high", False]]
    verdict = gate_verdict(head, "high")
    assert verdict.code == 1 and TEXT in verdict.reason
    assert gate_verdict(head, "critical").code == 0  # below fail-on: still not a failure
    del head["run"]["baseline"]["not_rechecked_gate"]  # a document from an older Assay
    assert gate_verdict(head, "high").code == 0
