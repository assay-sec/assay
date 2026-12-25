"""dynamic-trust S2 (criteria 12-18): in a pull-request scan the repository's own `run` recipe is
not used unless the operator says so (S-03)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from assay.checkout import Target
from assay.cli import _check_hunt_recipe, run_scan
from assay.comment_policy import Policy
from assay.config import ScanOptions, UsageError
from assay.config_trust import config_inside
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.pr_comment import build, render
from assay.scan import resolve_config
from tests.conftest import FakeRunner, git, run_cli
from tests.test_dynamic_trust_s3 import cov, doc, zap
from tests.test_scope_s1 import LEAK, fake_gitleaks

SCHEMA = json.loads((Path(__file__).parents[1] / "schema" / "findings.v1.json").read_text())
RECIPE = "run:\n  compose: compose.yaml\n  base_url: http://web:8080\n"
TOOLS = ["gitleaks", "zap", "nuclei"]
UNTRUSTED = "untrusted recipe"


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text(LEAK)
    (repo / "assay.yaml").write_text(RECIPE)
    (repo / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "first")
    return repo


def scan(tmp_path: Path, **kw: Any):
    repo = make_repo(tmp_path)
    opts = ScanOptions(target=str(repo), out=tmp_path / "f.json", history=False, **kw)
    opts.tools = list(TOOLS)
    res = run_cli(
        opts,
        FakeRunner({"gitleaks": fake_gitleaks}),
        global_config=GlobalConfig(),
        given={"tools"},
    )
    assert (tmp_path / "f.json").exists(), res.err
    return json.loads((tmp_path / "f.json").read_text()), res


def status(document: dict[str, Any]) -> dict[str, tuple[str, str | None]]:
    return {c["tool"]: (c["status"], c.get("reason")) for c in document["coverage"]}


def base_doc(with_zap: bool = False) -> dict[str, Any]:
    d = doc([zap()] if with_zap else [], [cov("zap", "dast", "ran")] if with_zap else [])
    d["run"]["fail_on"] = "high"
    d["run"]["options"] = {"tools": TOOLS}
    return d


def test_criterion_12_13_baseline_ignores_the_repository_recipe(tmp_path: Path) -> None:
    document, res = scan(tmp_path, baseline=Baseline("b", base_doc()))
    cov_ = status(document)
    assert cov_["zap"] == ("skipped", UNTRUSTED) and cov_["nuclei"] == ("skipped", UNTRUSTED)
    entry = {
        "key": "run",
        "value": "compose.yaml",
        "effective": "none (dynamic tools skipped)",
        "reason": UNTRUSTED,
    }
    assert entry in document["run"]["repo_config"]["ignored"]
    assert "assay: warning: the repository's run recipe (compose.yaml)" in res.err
    assert "config ignored from the repository's assay.yaml:" in res.out
    jsonschema.validate(document, SCHEMA)


def test_criterion_12_untrusted_repo_config_flag_too(tmp_path: Path) -> None:
    document, _ = scan(tmp_path, untrusted_repo_config=True)
    assert status(document)["zap"] == ("skipped", UNTRUSTED)


def test_criterion_14_config_outside_the_target_is_trusted(tmp_path: Path) -> None:
    outside = tmp_path / "trusted.yaml"
    outside.write_text(RECIPE)
    (tmp_path / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1\n")
    document, _ = scan(tmp_path, baseline=Baseline("b", base_doc()), config=outside)
    assert status(document)["zap"][1] != UNTRUSTED
    assert "repo_config" not in document["run"]


def test_criterion_12_config_inside_the_target_is_not(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    inside = repo / "assay.yaml"
    opts = ScanOptions(
        target=str(repo), out=tmp_path / "f.json", history=False, config=inside,
        baseline=Baseline("b", base_doc()),
    )  # fmt: skip
    opts.tools = list(TOOLS)
    run_cli(
        opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig(), given={"tools"}
    )
    document = json.loads((tmp_path / "f.json").read_text())
    assert status(document)["zap"] == ("skipped", UNTRUSTED)


def test_criterion_15_trust_flag_honours_it_and_says_so(tmp_path: Path) -> None:
    document, _ = scan(tmp_path, baseline=Baseline("b", base_doc()), trust_repo_recipe=True)
    assert status(document)["zap"][1] != UNTRUSTED
    assert document["run"]["repo_config"]["recipe"] == "honored: --trust-repo-recipe"
    jsonschema.validate(document, SCHEMA)
    text = render(build("r", document, Baseline("b", base_doc())))
    assert "Config: the repository's run recipe is honoured (--trust-repo-recipe)" in text


def test_criterion_13_comment_carries_the_ignored_recipe(tmp_path: Path) -> None:
    document, _ = scan(tmp_path, baseline=Baseline("b", base_doc()))
    text = render(build("r", document, Baseline("b", base_doc()), policy=Policy(mode="on-failure")))
    assert "Config: ignored from the repository's assay.yaml: run" in text
    assert UNTRUSTED not in text or "untrusted" in text  # the line names the key and effective


def test_a_local_scan_does_not_start_the_recipe_unless_asked(tmp_path: Path) -> None:  # AD-560
    document, res = scan(tmp_path)
    assert status(document)["zap"] == ("skipped", UNTRUSTED)
    assert "run recipe (compose.yaml) is not used" in res.err and "--trust-repo-recipe" in res.err
    jsonschema.validate(document, SCHEMA)
    (tmp_path / "again").mkdir()
    document, res = scan(tmp_path / "again", trust_repo_recipe=True)
    assert status(document)["zap"][1] != UNTRUSTED
    assert "repo_config" not in document["run"] and "run recipe" not in res.err


def test_a_scan_with_hunt_needs_the_same_yes(  # AD-560
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from assay.hunt import run as hunt_run

    monkeypatch.setattr(hunt_run, "precheck_scan_hunt", lambda *a, **k: None)
    repo = make_repo(tmp_path)
    outside = tmp_path / "trusted.yaml"
    outside.write_text(RECIPE)
    for target in (str(repo), "https://example.com/app.git"):
        with pytest.raises(UsageError, match="add --trust-repo-recipe"):
            _check_hunt_recipe(ScanOptions(target=target), None)
        _check_hunt_recipe(ScanOptions(target=target), outside)
        _check_hunt_recipe(ScanOptions(target=target, trust_repo_recipe=True), None)
    with pytest.raises(UsageError):
        _check_hunt_recipe(ScanOptions(target=str(repo)), repo / "assay.yaml")
    err = io.StringIO()
    opts = ScanOptions(target=str(repo), out=tmp_path / "f.json")
    code = run_scan(opts, set(), stdout=io.StringIO(), stderr=err, hunt=hunt_run.HuntFlags())
    assert code == 2 and "--trust-repo-recipe" in err.getvalue()
    assert not (tmp_path / "f.json").exists()


def test_criterion_22_head_that_loses_the_recipe_cannot_turn_the_gate_green(
    tmp_path: Path,
) -> None:
    base = base_doc(with_zap=True)
    document, res = scan(tmp_path, baseline=Baseline("b", base))
    assert res.code == 1
    assert (
        "finding(s) of zap not re-checked: zap did not run in this scan"
        in document["run"]["exit_reason"]
    )
    assert document["run"]["baseline"]["not_rechecked"] == [zap()["id"]]
    assert "not re-checked" in res.err
    jsonschema.validate(document, SCHEMA)


@pytest.mark.parametrize("value", ["ignored", "honored: --trust-repo-recipe"])
def test_criterion_18_schema_accepts_the_new_keys(value: str) -> None:
    d = doc([], [])
    d["run"]["repo_config"] = {
        "recipe": value,
        "ignored": [{"key": "run", "value": "c", "effective": "none", "reason": UNTRUSTED}],
    }
    d["run"]["baseline"] = {"id": "b", "commit": None, "introduced": 0, "not_rechecked": ["x"]}
    props = SCHEMA["properties"]["run"]["properties"]
    jsonschema.validate(d["run"]["repo_config"], props["repo_config"])
    jsonschema.validate(d["run"]["baseline"], props["baseline"])


def test_a_link_in_the_target_to_a_config_outside_it_is_not_outside(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    (tmp_path / "shared.yaml").write_text(RECIPE)
    link = target / "assay.yaml"
    link.symlink_to(tmp_path / "shared.yaml")
    assert config_inside(link, target) and not config_inside(tmp_path / "shared.yaml", target)
    opts = ScanOptions(target=str(target), config=link)
    resolved = resolve_config(opts, Target(str(target), target, False, None), set())
    assert resolved.recipe is None and resolved.recipe_untrusted is not None
    with pytest.raises(UsageError, match="--trust-repo-recipe"):
        _check_hunt_recipe(ScanOptions(target=str(target)), link)
