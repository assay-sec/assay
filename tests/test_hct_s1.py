"""head-config-trust S1 (criteria 1-10): a head `tools` / `fail_on` cannot lower the gate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from assay import config_trust
from assay.comment_policy import Policy
from assay.config import ScanOptions
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.output import repo_config_lines
from assay.pr_comment import build, render
from tests.conftest import FakeRunner, git, run_cli
from tests.test_pet_s1 import doc_with
from tests.test_scope_s1 import LEAK, fake_gitleaks

SCHEMA = json.loads((Path(__file__).parents[1] / "schema" / "findings.v1.json").read_text())
FOUR = ["trivy", "gitleaks", "trufflehog", "semgrep"]
DEFAULT = ["trivy", "gitleaks", "trufflehog", "semgrep", "codeql"]


def base(fail_on: str | None = "high", tools: list[str] | None = None) -> dict[str, Any]:
    run: dict[str, Any] = {}
    if fail_on is not None:
        run["fail_on"] = fail_on
    if tools is not None:
        run["options"] = {"tools": tools}
    return {"findings": [], "coverage": [], "scope": {"include": ["**"], "exclude": []}, "run": run}


def apply(repo_tools=None, repo_fail_on=None, baseline=None, untrusted=False):
    return config_trust.apply(
        repo_tools,
        repo_fail_on,
        baseline,
        untrusted=untrusted,
        fallback_tools=DEFAULT,
        fallback_fail_on="high",
        tools=repo_tools or DEFAULT,
        fail_on=repo_fail_on or "high",
    )


# -- the pure rule (criteria 1-3, 5, 6) ------------------------------------------------------


def test_fail_on_never_is_clamped_to_the_base() -> None:
    _, fail_on, ignored = apply(repo_fail_on="never", baseline=base("high"))
    assert fail_on == "high"
    assert ignored == [
        {
            "key": "fail_on",
            "value": "never",
            "effective": "high",
            "reason": "looser than the baseline run",
        }
    ]


@pytest.mark.parametrize(
    ("head", "base_value", "used", "n"),
    [("medium", "high", "medium", 0), ("critical", "high", "high", 1), ("high", "high", "high", 0)],
)
def test_fail_on_order(head: str, base_value: str, used: str, n: int) -> None:
    _, fail_on, ignored = apply(repo_fail_on=head, baseline=base(base_value))
    assert (fail_on, len(ignored)) == (used, n)


def test_tools_removed_from_the_base_list_come_back() -> None:
    tools, _, ignored = apply(repo_tools=["semgrep"], baseline=base(tools=FOUR))
    assert sorted(tools) == sorted(FOUR)
    assert [(i["key"], i["value"], i["reason"]) for i in ignored] == [
        ("tools", t, "the baseline run had it") for t in FOUR if t != "semgrep"
    ]


def test_a_tool_the_base_lacked_may_be_added() -> None:
    tools, _, ignored = apply(repo_tools=["semgrep", "zizmor"], baseline=base(tools=FOUR))
    assert "zizmor" in tools and set(FOUR) <= set(tools)
    assert {i["value"] for i in ignored} == {"trivy", "gitleaks", "trufflehog"}


def test_a_baseline_without_the_record_uses_the_defaults() -> None:
    tools, fail_on, ignored = apply(["gitleaks"], "critical", baseline=base(None, None))
    assert set(DEFAULT) <= set(tools) and fail_on == "high"
    assert {i["key"] for i in ignored} == {"tools", "fail_on"}


def test_without_a_baseline_the_file_applies_as_before() -> None:
    assert apply(["gitleaks"], "never") == (["gitleaks"], "never", [])


def test_untrusted_drops_both() -> None:
    tools, fail_on, ignored = apply(["gitleaks"], "never", untrusted=True)
    assert (tools, fail_on) == (DEFAULT, "high")
    assert [i["reason"] for i in ignored] == ["--untrusted-repo-config"] * 2


# -- the scan (criteria 1, 2, 4, 5, 7, 9) ----------------------------------------------------


def make_repo(tmp_path: Path, yaml_text: str) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(LEAK)
    (repo / "assay.yaml").write_text(yaml_text)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def scan(tmp_path: Path, yaml_text: str, baseline: Baseline | None = None, **kw: Any):
    repo = make_repo(tmp_path, yaml_text)
    opts = ScanOptions(
        target=str(repo), out=tmp_path / "f.json", history=False, baseline=baseline, **kw
    )
    if "tools" not in kw:
        opts.tools = ["gitleaks"]
    res = run_cli(
        opts,
        FakeRunner({"gitleaks": fake_gitleaks}),
        global_config=GlobalConfig(),
        given=set(kw) & {"tools", "fail_on"},
    )
    return json.loads((tmp_path / "f.json").read_text()), res


def test_head_fail_never_cannot_hide_a_finding_under_a_baseline(tmp_path: Path) -> None:
    doc, res = scan(tmp_path, "fail_on: never\n", Baseline("b", base("medium", ["gitleaks"])))
    assert doc["run"]["fail_on"] == "medium" and res.code == 1
    assert doc["run"]["repo_config"]["ignored"][0]["effective"] == "medium"
    assert (
        "assay: warning: the repository's assay.yaml fail_on never is looser than the baseline "
        "run: using medium"
    ) in res.err
    assert "config ignored from the repository's assay.yaml: 1 entries" in res.out
    jsonschema.validate(doc, SCHEMA)


def test_head_tools_list_cannot_drop_a_tool_the_base_ran(tmp_path: Path) -> None:
    doc, _ = scan(
        tmp_path, "tools: [semgrep]\n", Baseline("b", base("high", ["gitleaks", "semgrep"]))
    )
    status = {c["tool"]: c["status"] for c in doc["coverage"]}
    assert status["gitleaks"] == "ran"
    assert doc["run"]["repo_config"]["ignored"] == [
        {
            "key": "tools",
            "value": "gitleaks",
            "effective": "gitleaks,semgrep",
            "reason": "the baseline run had it",
        }
    ]


def test_without_a_baseline_the_repo_file_still_chooses(tmp_path: Path) -> None:
    doc, res = scan(tmp_path, "fail_on: never\ntools: [gitleaks]\n")
    assert doc["run"]["fail_on"] == "never" and res.code == 0
    assert "repo_config" not in doc["run"]


def test_a_flag_wins_with_a_baseline(tmp_path: Path) -> None:
    doc, _ = scan(
        tmp_path,
        "fail_on: never\n",
        Baseline("b", base("high")),
        fail_on="never",
        tools=["gitleaks"],
    )
    assert doc["run"]["fail_on"] == "never" and "repo_config" not in doc["run"]


def test_untrusted_flag_ignores_the_repo_keys(tmp_path: Path) -> None:
    doc, res = scan(tmp_path, "fail_on: never\n", untrusted_repo_config=True, tools=["gitleaks"])
    assert doc["run"]["fail_on"] == "high" and res.code == 1  # the key of the fixture stops it
    assert doc["run"]["repo_config"]["ignored"][0]["reason"] == "--untrusted-repo-config"


# -- the PR comment and the schema (criteria 8, 9, 10) ---------------------------------------

HELD = {
    "ignored": [
        {"key": "fail_on", "value": "never", "effective": "high", "reason": "looser"},
        {"key": "tools", "value": "gitleaks", "effective": "gitleaks,semgrep", "reason": "x"},
    ]
}


def with_config(held: dict[str, Any] | None, findings: list | None = None) -> dict[str, Any]:
    doc = doc_with(None, findings)
    if held is not None:
        doc["run"]["repo_config"] = held
    return doc


def test_comment_carries_the_config_notice_even_when_quiet_or_cut() -> None:
    line = (
        "Config: ignored from the repository's assay.yaml: fail_on `never` (using `high`), "
        "tools `gitleaks` (using `gitleaks,semgrep`)"
    )
    assert line in render(build("r", with_config(HELD), policy=Policy(mode="on-failure")))
    assert "assay-quiet" not in render(
        build("r", with_config(HELD), policy=Policy(mode="on-failure"))
    )
    assert "Config: ignored" in render(build("r", with_config(HELD), policy=Policy(include=())))
    assert "Config: ignored" in render(build("r", with_config(HELD), max_chars=300))


def test_comment_without_the_key_is_unchanged() -> None:
    model = build("r", with_config(None), policy=Policy(mode="on-failure"))
    assert "scope_notice" not in model and "Config:" not in render(model)


def test_more_than_ten_entries_say_how_many_more() -> None:
    many = {
        "ignored": [
            {"key": "tools", "value": f"t{i}", "effective": "e", "reason": "r"} for i in range(12)
        ]
    }
    assert "+2 more" in render(build("r", with_config(many)))


def test_the_summary_lines_and_the_schema() -> None:
    assert repo_config_lines(HELD) == ["config ignored from the repository's assay.yaml: 2 entries"]
    assert repo_config_lines(None) == []
    doc = with_config(HELD)
    doc.update({"schema_version": "1"})
    props = SCHEMA["properties"]["run"]["properties"]["repo_config"]
    jsonschema.validate(HELD, props)
