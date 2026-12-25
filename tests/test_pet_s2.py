"""paths-exclude-trust S2 (criteria 10-20): under --baseline the head file cannot hide what the
base run did not."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.config import PathsConfig, ScanOptions
from assay.gate import Baseline
from assay.globalconfig import GlobalConfig
from assay.output import repo_scope_lines
from assay.pr_comment import build, render
from assay.scope_trust import apply
from tests.conftest import FakeRunner, run_cli
from tests.test_pet_s1 import doc_with, make_repo
from tests.test_scope_s1 import fake_gitleaks


def base_doc(
    exclude: list[str] | None = None,
    skipped: list[str] | None = None,
    include: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "findings": [],
        "coverage": [],
        "scope": {
            "include": include or ["**"],
            "exclude": exclude or [],
            "skipped": [{"preset": p, "globs": [], "files": 0} for p in skipped or []],
        },
    }


# -- the pure rule (criteria 10-13, 15) ------------------------------------------------------


def test_exclude_only_the_base_had_is_honoured() -> None:
    paths = PathsConfig(exclude=["docs/**", "src/**"])
    kept, ignored = apply(paths, base_doc(exclude=["docs/**"]))
    assert kept is not None and kept.exclude == ["docs/**"]
    assert ignored == [{"key": "exclude", "value": "src/**", "reason": "not in the baseline run"}]


def test_skip_preset_only_the_base_had_is_honoured() -> None:
    kept, ignored = apply(PathsConfig(skip=["tests", "vendor"]), base_doc(skipped=["tests"]))
    assert kept is not None and kept.skip == ["tests"]
    assert [(i["key"], i["value"]) for i in ignored] == [("skip", "vendor")]


def test_include_is_honoured_only_when_equal_to_the_base() -> None:
    narrow = PathsConfig(include=["app/**"])
    kept, ignored = apply(narrow, base_doc())
    assert kept is not None and kept.include is None
    assert ignored[0]["key"] == "include" and ignored[0]["value"] == "app/**"
    kept, ignored = apply(narrow, base_doc(include=["app/**"]))
    assert kept is not None and kept.include == ["app/**"] and ignored == []


def test_baseline_without_scope_honours_nothing() -> None:
    kept, ignored = apply(PathsConfig(exclude=["src/**"]), {"findings": []})
    assert kept is not None and kept.exclude == []
    assert ignored[0]["reason"] == "baseline records no scope"


def test_widening_and_no_baseline_are_untouched() -> None:
    wide = PathsConfig(scan=["tests"], git_ignored="scan")
    assert apply(wide, base_doc()) == (wide, [])
    narrow = PathsConfig(exclude=["src/**"])
    assert apply(narrow, None) == (narrow, [])
    assert apply(None, base_doc()) == (None, [])


# -- end to end ------------------------------------------------------------------------------


def head_scan(tmp_path: Path, yaml: str, base: Baseline, **kw: Any):
    repo = make_repo(tmp_path, paths_yaml=yaml)
    opts = ScanOptions(
        target=str(repo),
        tools=["gitleaks"],
        out=tmp_path / "f.json",
        history=False,
        baseline=base,
        **kw,
    )
    res = run_cli(opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig())
    return json.loads((tmp_path / "f.json").read_text()), res


def test_ignored_head_exclude_is_scanned_warned_and_new(tmp_path: Path) -> None:
    doc, res = head_scan(
        tmp_path, 'paths:\n  exclude: ["src/**"]\n', Baseline("b", base_doc()), fail_on="medium"
    )
    paths = {f["location"]["path"].removeprefix("/") for f in doc["findings"]}
    assert {"src/a0.py", "src/a1.py", "src/a2.py"} <= paths
    assert doc["scope"]["exclude"] == []
    assert doc["scope"]["repo"]["ignored"] == [
        {"key": "exclude", "value": "src/**", "reason": "not in the baseline run"}
    ]
    assert doc["scope"]["repo"]["files_hidden"] == 0
    assert res.code == 1 and doc["run"]["baseline"]["introduced"] >= 3
    assert (
        "assay: warning: the repository's assay.yaml paths.exclude src/** is not in the "
        "baseline run: ignored (the base branch must carry it first)" in res.err
    )
    assert "scope ignored from the repository's assay.yaml: 1 entries" in res.out


def test_honoured_when_the_base_run_had_it(tmp_path: Path) -> None:
    base = Baseline("b", base_doc(exclude=["src/**"]))
    doc, res = head_scan(tmp_path, 'paths:\n  exclude: ["src/**"]\n', base)
    assert doc["scope"]["exclude"] == ["src/**"]
    assert doc["scope"]["repo"]["files_hidden"] == 3 and doc["scope"]["repo"]["ignored"] == []
    assert "warning" not in res.err


def test_flags_still_narrow_under_a_baseline(tmp_path: Path) -> None:
    doc, _ = head_scan(tmp_path, "", Baseline("b", base_doc()), exclude=["src/**"])
    assert doc["scope"]["exclude"] == ["src/**"] and "repo" not in doc["scope"]


def test_ignored_include_does_not_exit_2(tmp_path: Path) -> None:
    doc, res = head_scan(tmp_path, 'paths:\n  include: ["nowhere/**"]\n', Baseline("b", base_doc()))
    assert res.code in (0, 1) and doc["scope"]["include"] == ["**"]
    assert doc["scope"]["repo"]["ignored"][0]["key"] == "include"


def test_no_baseline_applies_the_file_as_before(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, paths_yaml='paths:\n  exclude: ["src/**"]\n')
    opts = ScanOptions(target=str(repo), tools=["gitleaks"], out=tmp_path / "f.json")
    opts.history = False
    res = run_cli(opts, FakeRunner({"gitleaks": fake_gitleaks}), global_config=GlobalConfig())
    doc = json.loads((tmp_path / "f.json").read_text())
    assert doc["scope"]["exclude"] == ["src/**"] and "ignored" in doc["scope"]["repo"]
    assert doc["scope"]["repo"]["ignored"] == [] and res.code in (0, 1)


def test_comment_names_each_ignored_entry_up_to_ten() -> None:
    ignored = [
        {"key": "exclude", "value": f"d{i}/**", "reason": "not in the baseline run"}
        for i in range(12)
    ]
    repo = {"narrowing": {}, "files_hidden": 0, "hidden_sample": [], "ignored": ignored}
    text = render(build("r", doc_with(repo)))
    line = next(x for x in text.splitlines() if "ignored from" in x)
    assert "exclude `d0/**`" in line and "exclude `d9/**`" in line
    assert "d10/**" not in line and line.endswith("+2 more")
    assert repo_scope_lines(repo) == ["scope ignored from the repository's assay.yaml: 12 entries"]
