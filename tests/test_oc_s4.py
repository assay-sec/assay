"""oob-canary S4 (criteria 35-41): what a person reading a report, a pull request comment, SARIF or
`assay doctor` sees. Documents come from a scan against the fake Docker of tests/test_oc_s1.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from assay import container_tools, gate, pr_comment, sarif
from assay.config import CanaryConfig
from assay.dynamic import docker as images
from assay.gate import Baseline
from assay.insight.finding import build_finding_detail
from assay.report import groups
from assay.report.data import build_report_data
from assay.tools import canary as cy
from tests.test_container_tools import FakeOps, deps, everything
from tests.test_oc_s1 import CanaryDocker, _scan
from tests.test_s5_dynamic import entry

WEB = "172.20.0.3"
SENTENCE = (
    "The target made an HTTP request to Assay's own receiver after parameter url was set to its "
    "address."
)


def _doc(recipe: Path, tmp: Path, replay_hit: bool = True, **kw) -> tuple[dict, Path]:
    docker = CanaryDocker(**kw)
    docker.ssrf = {"/fetch": [WEB, WEB if replay_hit else None]}
    doc, _ = _scan(recipe, tmp, docker)
    return doc, tmp / "f.json"


def _finding(doc: dict) -> dict:
    return next(f for f in doc["findings"] if f["sources"][0]["tool"] == "canary")


@pytest.fixture
def confirmed(sq_recipe: Path, tmp_path: Path) -> tuple[dict, Path]:
    return _doc(sq_recipe, tmp_path)


@pytest.fixture
def single(sq_recipe: Path, tmp_path: Path) -> tuple[dict, Path]:
    return _doc(sq_recipe, tmp_path, replay_hit=False)


# -- criterion 35: the sentence ------------------------------------------------------------------


def test_c35_the_sentence_and_the_evidence_in_the_report_the_detail_and_sarif(
    confirmed: tuple[dict, Path], tmp_path: Path
) -> None:
    doc, path = confirmed
    f = _finding(doc)
    assert f["state"] == "confirmed"
    shown = groups.occurrence(f)["evidence"]
    assert shown == SENTENCE + "\n" + f["evidence"]
    detail = build_finding_detail(tmp_path, path, f["id"])
    assert detail["finding"]["evidence"] == SENTENCE + "\n" + f["evidence"]
    (result,) = [r for r in sarif.to_sarif(doc)["runs"][0]["results"] if r["ruleId"] == cy.RULE_ID]
    assert result["message"]["text"] == SENTENCE + " " + f["evidence"] or SENTENCE in str(
        result["message"]["text"]
    )
    data = build_report_data(doc, path)
    occ = next(g for g in data["groups"] if f["id"] in json.dumps(g))
    assert SENTENCE in json.dumps(occ)


def test_c35_a_needs_validation_finding_adds_the_replay_sentence(
    single: tuple[dict, Path],
) -> None:
    doc, _ = single
    f = _finding(doc)
    assert f["state"] == "needs_validation"
    text = groups.occurrence(f)["evidence"]
    assert text.startswith(SENTENCE + " One callback seen; the replay did not repeat it.\n")
    assert cy.explanation({**f, "state": "confirmed"}) == SENTENCE


def test_c35_other_findings_are_shown_exactly_as_before() -> None:
    other = {
        "id": "a", "severity": "high", "state": "confirmed", "title": "t", "kind": "dast",
        "rule_id": "sqlmap-sqli", "sources": [{"tool": "sqlmap", "rule_id": "sqlmap-sqli"}],
        "location": {"url": "http://web/x", "param": "q"}, "evidence": "ev",
    }  # fmt: skip
    assert cy.explanation(other) is None
    assert cy.display_evidence(other) == "ev"
    assert groups.occurrence(other)["evidence"] == "ev"
    assert cy.display_evidence({**other, "evidence": None}) is None


def test_c35_a_hostile_parameter_name_cannot_break_the_sentence() -> None:
    f = {
        "rule_id": cy.RULE_ID, "state": "confirmed", "sources": [{"tool": "canary"}],
        "location": {"param": "u\nrl" + "x" * 300},
    }  # fmt: skip
    text = cy.explanation(f)
    assert text is not None and "\n" not in text and len(text) < 300


# -- criterion 36: the PR comment ----------------------------------------------------------------


def test_c36_the_comment_names_the_parameter_and_path_never_the_token(
    confirmed: tuple[dict, Path],
) -> None:
    doc, _ = confirmed
    base = {"findings": [], "coverage": doc["coverage"], "run": doc["run"]}
    text = pr_comment.render(pr_comment.build("r", doc, Baseline("b", base)))
    assert cy.PR_PROOF in text
    assert "parameter `url`" in text and "path `/fetch`" in text
    token = _finding(doc)["evidence"].split("GET /c/")[1].split(";")[0]
    assert token and token not in text
    top = pr_comment.render(pr_comment.build("r", doc))
    assert cy.PR_PROOF in top


# -- criterion 37: not run is never clean --------------------------------------------------------


def _not_run(sq_recipe: Path, tmp_path: Path) -> tuple[dict, Path]:
    docker = CanaryDocker()
    docker.selftest = False
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    return doc, tmp_path / "f.json"


def test_c37_a_canary_that_did_not_run_is_listed_in_report_comment_and_notice(
    sq_recipe: Path, tmp_path: Path
) -> None:
    doc, path = _not_run(sq_recipe, tmp_path)
    row = entry(doc, "canary", "dast")
    assert row["status"] == "failed"
    wanted = "canary: not run: canary receiver did not answer the self-test"
    assert any(
        c["reason"] == wanted
        for c in build_report_data(doc, path)["coverage"]
        if c["tool"] == "canary"
    )
    text = pr_comment.render(pr_comment.build("r", doc))
    assert f"`{wanted}`; SSRF through a callback was not checked" in text  # never removed
    skipped = copy.deepcopy(doc)
    entry(skipped, "canary", "dast").update(status="skipped", reason="no run recipe")
    assert "canary: not run: no run recipe" in pr_comment.render(pr_comment.build("r", skipped))


def test_c37_a_quiet_policy_does_not_hide_the_line(sq_recipe: Path, tmp_path: Path) -> None:
    from assay.comment_policy import Policy

    doc, _ = _not_run(sq_recipe, tmp_path)
    model = pr_comment.build("r", doc, policy=Policy(mode="on-failure"))
    assert model.get("quiet") is not True
    assert "canary: not run:" in pr_comment.render(model)


def test_c37_a_base_finding_of_canary_is_not_fixed_when_the_head_did_not_run_it(
    confirmed: tuple[dict, Path], sq_recipe: Path, tmp_path: Path
) -> None:
    base, _ = confirmed
    head, _ = _not_run(sq_recipe, tmp_path / "h")
    held = gate.not_rechecked(base, head)
    assert [(f["id"], tool) for f, tool in held] == [(_finding(base)["id"], "canary")]
    text = pr_comment.render(pr_comment.build("r", head, Baseline("b", base)))
    assert "Not re-checked: 1 finding(s) of canary not re-checked" in text
    assert "### Fixed" not in text


# -- criterion 38: the coverage notes ------------------------------------------------------------


def test_c38_the_notes_always_carry_the_meaning_the_count_and_the_caps(
    confirmed: tuple[dict, Path],
) -> None:
    notes = entry(confirmed[0], "canary", "dast")["notes"]
    assert (
        "canary: parameters tested are those whose name or value looks like a URL or host; "
        "others are not tested"
    ) in notes
    assert "canary: 1 tested, 0 skipped" in notes
    assert "canary: caps max_params 30, wait_seconds 5, total_seconds 300" in notes


def test_c38_the_meaning_and_caps_are_there_even_when_the_tool_fails_early(
    sq_recipe: Path, tmp_path: Path
) -> None:
    doc, _ = _not_run(sq_recipe, tmp_path)
    notes = entry(doc, "canary", "dast")["notes"]
    assert cy.MEANING_NOTE in notes and cy.caps_note(CanaryConfig()) in notes
    assert "canary: 0 tested, 1 skipped" in notes


def test_c38_the_count_is_there_on_every_early_exit(sq_recipe: Path, tmp_path: Path) -> None:
    from tests.test_oc_s2 import BASE, _run

    for urls, want in [
        (None, "canary: 0 tested, 0 skipped"),
        (f"{BASE}/search?q=apple\n", "canary: 0 tested, 0 skipped"),
    ]:
        tool = _run(CanaryDocker(), tmp_path, urls=urls)
        assert want in tool.notes
    docker = CanaryDocker()
    docker.inspect_rc = 1
    tool = _run(docker, tmp_path)
    assert "canary: 0 tested, 1 skipped" in tool.notes


def test_c38_not_tested_and_send_failed_are_counted_apart_from_skipped(tmp_path: Path) -> None:
    from tests.test_oc_s2 import _run

    docker = CanaryDocker()
    docker.fail_send = {"/fetch"}
    tool = _run(docker, tmp_path)
    assert "canary: 0 tested, 1 skipped" in tool.notes
    assert any("1 were not tested" in n for n in tool.notes)


def test_c38_a_low_cap_shows_in_the_notes(sq_recipe: Path, tmp_path: Path) -> None:
    yaml_path = sq_recipe / "assay.yaml"
    yaml_path.write_text(yaml_path.read_text() + "  canary: {max_params: 2, wait_seconds: 3}\n")
    docker = CanaryDocker()
    doc, _ = _scan(sq_recipe, tmp_path, docker)
    assert (
        "canary: caps max_params 2, wait_seconds 3, total_seconds 300"
        in entry(doc, "canary", "dast")["notes"]
    )


# -- criterion 39: doctor ------------------------------------------------------------------------


def test_c39_the_receiver_image_is_a_non_required_row_and_missing_changes_no_exit_code() -> None:
    from assay.doctor import collect, run_doctor

    names = [t.name for t in container_tools.CONTAINER_TOOLS]
    assert "canary" in names
    assert next(t for t in container_tools.CONTAINER_TOOLS if t.name == "canary").image == (
        images.SQLMAP_IMAGE
    )
    present = everything()
    rows = collect(deps(FakeOps(present)))["container_tools"]
    row = next(r for r in rows if r["name"] == "canary")
    assert (
        row["status"] == "ok" and row["required"] is False and row["image"] == images.SQLMAP_IMAGE
    )
    gone = {k: v for k, v in present.items() if k != images.SQLMAP_IMAGE}
    rows = collect(deps(FakeOps(gone)))["container_tools"]
    assert next(r for r in rows if r["name"] == "canary")["status"] == "missing"
    code, _ = run_doctor(False, deps(FakeOps(gone)))
    assert code == run_doctor(False, deps(FakeOps(present)))[0] == 0


# -- criterion 40: only additions ----------------------------------------------------------------


def test_c40_every_existing_doctor_field_is_unchanged() -> None:
    from assay.doctor import collect

    rows = collect(deps(FakeOps(everything())))["container_tools"]
    for r in rows:
        assert {"name", "image", "present", "version", "status", "hint"} <= set(r)
    assert [r["name"] for r in rows][:5] == ["zap", "nuclei", "curl", "sqlmap", "attack-box"]


def test_c40_findings_json_only_gains_new_values(confirmed: tuple[dict, Path]) -> None:
    doc, path = confirmed
    from assay.report.data import load_findings

    assert load_findings(path)["schema_version"] == doc["schema_version"]  # still validates v1
    assert {t["name"] for t in doc["tools"]} >= {"canary"}
    assert set(_finding(doc)) <= {  # the keys every finding of v1 may carry
        "grounding", "noise",
        "id", "kind", "severity", "state", "title", "rule_id", "sources", "location",
        "references", "evidence",
    }  # fmt: skip


# -- criterion 41: docs --------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]


def test_c41_the_docs_page_states_the_name_port_http_dns_network_and_opt_in() -> None:
    text = (ROOT / "docs" / "canary.md").read_text(encoding="utf-8")
    for needle in (
        "assay-canary:8080",
        "HTTP only",
        "DNS-only callbacks",
        "only ever runs on the run's `--internal` network",
        "opt-in",
        "not recorded yet",
    ):
        assert needle in text, needle
    assert "docs/canary.md" in (ROOT / "docs" / "commands.md").read_text(encoding="utf-8")
