"""paths-exclude-trust fix pass (AD-151 to AD-153): tracked files hidden by built-in rules, control
characters in a head glob, the source of a trusted --config, and the wording of the count."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

from assay.comment_policy import Policy
from assay.config import ScanOptions
from assay.globalconfig import GlobalConfig
from assay.output import tracked_hidden_lines
from assay.pr_comment import build, render
from tests.conftest import FakeRunner, git, run_cli
from tests.test_pet_s1 import SCHEMA, make_repo, scan
from tests.test_scope_s1 import LEAK, fake_gitleaks


def hidden_repo(tmp_path: Path) -> Path:
    repo = make_repo(tmp_path)
    for rel in (".assay/x.py", ".claude/worktrees/w/y.py"):
        f = repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(LEAK)
    git(repo, "add", "-f", "-A")
    git(repo, "commit", "-qm", "hidden")
    return repo


def test_tracked_files_under_assay_and_default_presets_are_counted(tmp_path: Path) -> None:
    doc, _ = scan(hidden_repo(tmp_path), tmp_path)
    held = doc["scope"]["tracked_hidden"]
    assert held["files"] == 2
    assert held["by"] == {".assay/": 1, "worktrees": 1}
    assert held["sample"] == [".assay/x.py", ".claude/worktrees/w/y.py"]
    assert "repo" not in doc["scope"]
    jsonschema.validate(doc, SCHEMA)


def test_no_key_when_nothing_tracked_is_hidden(tmp_path: Path) -> None:
    doc, _ = scan(make_repo(tmp_path), tmp_path)
    assert "tracked_hidden" not in doc["scope"]


def test_scanning_the_preset_removes_it_from_the_count(tmp_path: Path) -> None:
    doc, _ = scan(hidden_repo(tmp_path), tmp_path, scan=["worktrees"])
    assert doc["scope"]["tracked_hidden"]["by"] == {".assay/": 1}


def test_comment_carries_it_even_when_quiet_and_cut() -> None:
    held = {"files": 2, "by": {".assay/": 1, "worktrees": 1}, "sample": [".assay/x.py", "w/y.py"]}
    doc = {"findings": [], "coverage": [], "scope": {"tracked_hidden": held}}
    for model in (
        build("r", doc, policy=Policy(mode="on-failure")),
        build("r", doc, policy=Policy(include=())),
        build("r", doc, max_chars=300),
    ):
        text = render(model)
        assert "Scope: 2 tracked file(s) in this tree are never scanned" in text
        assert ".assay/x.py" in text and "assay-quiet" not in text


def test_summary_line() -> None:
    held = {"files": 2, "by": {".assay/": 1, "worktrees": 1}, "sample": []}
    assert tracked_hidden_lines(held) == [
        "scope: 2 tracked file(s) never scanned (.assay/ 1, worktrees 1)"
    ]
    assert tracked_hidden_lines(None) == []


def run(repo: Path, tmp_path: Path, **kw: Any):
    opts = ScanOptions(
        target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json", history=False, **kw
    )
    return run_cli(
        opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig()
    ), json.loads((tmp_path / "f.json").read_text())


# -- P2 (AD-152): control characters in a head glob ------------------------------------------

ESC = "src/\x1b]0;PWN\x07**"


def test_check_glob_rejects_every_control_character() -> None:
    import pytest

    from assay.scope import GlobError, check_glob

    for bad in (ESC, "a\rb", "a\x7f", "a\tb", "a\0b", "a\nb"):
        with pytest.raises(GlobError, match="control character"):
            check_glob(bad)
    assert check_glob("src/**") == "src/**"


def test_warning_and_summary_never_carry_a_raw_control_character() -> None:
    from assay.output import repo_scope_lines
    from assay.scope_trust import warning

    item = {"key": "exclude", "value": ESC, "reason": "not in the baseline run"}
    text = warning(item)
    assert "\x1b" not in text and "\x07" not in text and "\\x1b" in text
    held = {"narrowing": {"exclude": [ESC]}, "files_hidden": 0, "ignored": [item]}
    for line in repo_scope_lines(held):
        assert not any(ord(c) < 32 or ord(c) == 127 for c in line)


def test_a_head_glob_with_escape_is_a_usage_error_with_no_raw_byte(tmp_path: Path) -> None:
    import yaml

    repo = make_repo(tmp_path, paths_yaml=yaml.safe_dump({"paths": {"exclude": [ESC]}}))
    opts = ScanOptions(target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json")
    res = run_cli(opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig())
    assert res.code == 2 and "control character" in res.err
    assert "\x1b" not in res.err and "\x07" not in res.err


# -- P3 (AD-153): a trusted --config file is not the repository's -----------------------------


def config_scan(tmp_path: Path, **kw: Any):
    repo = make_repo(tmp_path)
    cfg = tmp_path / "base-assay.yaml"
    cfg.write_text('paths:\n  exclude: ["src/**"]\n')
    return run(repo, tmp_path, config=cfg, **kw)


def test_config_with_baseline_keeps_its_exclude_and_names_no_repository(tmp_path: Path) -> None:
    from assay.gate import Baseline

    base = {"findings": [], "coverage": [], "scope": {"include": ["**"], "exclude": []}}
    res, doc = config_scan(tmp_path, baseline=Baseline("b", base))
    assert doc["scope"]["exclude"] == ["src/**"]
    assert "repo" not in doc["scope"]
    assert "ignored" not in res.err and "repository's assay.yaml" not in res.out
    assert not any(f["location"]["path"].startswith("src/") for f in doc["findings"])


def test_config_with_no_repo_scope_keeps_its_exclude(tmp_path: Path) -> None:
    res, doc = config_scan(tmp_path, no_repo_scope=True)
    assert doc["scope"]["exclude"] == ["src/**"]
    assert "repo" not in doc["scope"]
    assert "--no-repo-scope" not in res.err


def test_the_repository_file_is_still_ignored_when_it_is_the_one_read(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, paths_yaml='paths:\n  exclude: ["src/**"]\n')
    _, doc = run(repo, tmp_path, no_repo_scope=True)
    assert doc["scope"]["exclude"] == []
    assert doc["scope"]["repo"]["ignored"][0]["reason"] == "--no-repo-scope"


# -- P4 (AD-154): the count is the working tree, history also gets the excludes ---------------


def test_the_count_says_working_tree_and_history_in_every_surface() -> None:
    from assay.output import repo_scope_lines

    held = {"narrowing": {"exclude": ["src/**"]}, "files_hidden": 3, "ignored": []}
    (line,) = repo_scope_lines(held)
    assert "3 file(s) in the working tree not scanned" in line and "history scans" in line
    doc = {"findings": [], "coverage": [], "scope": {"repo": {**held, "hidden_sample": []}}}
    assert "in the working tree from this scan" in render(build("r", doc))
    assert "history scans" in render(build("r", doc))
    schema = json.dumps(SCHEMA)
    assert "working tree" in schema and "history scans" in schema


# -- AD-151 to AD-155 and the docs (P1, P3, P4, P5) -------------------------------------------

ROOT = Path(__file__).parents[1]


def test_state_records_ad_151_to_155() -> None:
    state = (ROOT / ".specs" / "STATE.md").read_text()
    for n in range(151, 156):
        assert f"| AD-{n} | paths-exclude-trust fix pass" in state


def test_docs_name_the_gaps_and_the_new_ledger() -> None:
    gha = (ROOT / "docs/integrations/github-actions.md").read_text()
    # head-config-trust (AD-235 to AD-238) closed the gaps AD-155 listed; what stays open is named
    for word in (".gitleaks.toml", ".semgrepignore", ".trivyignore", "`fail_on:`", "`tools:`"):
        assert word in gha
    assert "scope.tracked_hidden" in gha and "history scans" in gha
    assert "scope.tracked_hidden" in (ROOT / "docs/getting-started.md").read_text()
    assert "a `--config` file is trusted" in (ROOT / "docs/integrations/cli.md").read_text()
