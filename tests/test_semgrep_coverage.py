"""semgrep-coverage (criteria 4-14, 17): argv, reading `paths.skipped` and `errors`, the finding,
the pull request line. The JSON fixtures are real Semgrep 1.176.0 and Opengrep 1.33.1 output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay import pr_comment
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools import opengrep, semgrep, sg_coverage
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner

FIX = Path(__file__).parent / "fixtures"
SG_1MB = (FIX / "semgrep" / "coverage.json").read_text(encoding="utf-8")
SG_5MB = (FIX / "semgrep" / "coverage-5mb.json").read_text(encoding="utf-8")
OG_1MB = (FIX / "opengrep" / "coverage.json").read_text(encoding="utf-8")
CLEAN = json.dumps({"results": [], "errors": [], "paths": {"scanned": ["a.py"]}})
PIN = "9.9.9"


def test_semgrep_argv_reads_up_to_5mb_and_verbose() -> None:  # criterion 4
    for argv in (semgrep.argv(), opengrep.argv(Path("/r"))):
        assert argv[argv.index("--max-target-bytes") + 1] == "5000000"
        assert "--verbose" in argv and "--quiet" not in argv
    assert sg_coverage.MAX_TARGET_BYTES == 5_000_000


def test_flag_follows_the_root_semgrepignore_rule() -> None:  # criterion 6
    flag = "--x-ignore-semgrepignore-files"
    assert flag in semgrep.argv(default_off=True)
    assert flag not in semgrep.argv()
    assert flag in opengrep.argv(Path("/r"), default_off=True)
    assert flag not in opengrep.argv(Path("/r"))
    assert flag in semgrep.argv(harden=True, ignore_files=True)  # unchanged (AD-239)


def test_default_plan_off_on_the_pin_without_a_root_file(tmp_path: Path) -> None:  # criteria 5, 6
    off, note = sg_coverage.default_plan("semgrep", tmp_path, False, True, PIN, PIN)
    assert (off, note) == (True, None)
    off, note = sg_coverage.default_plan("semgrep", tmp_path, True, True, PIN, PIN)
    assert (off, note) == (False, None)  # hardened has its own flag (AD-239)
    off, note = sg_coverage.default_plan("semgrep", tmp_path, False, False, "1.0", PIN)
    assert off is False and note and note.startswith("built-in ignore: ON")
    assert "tests/" in note and "vendor/" in note and "1.0" in note and PIN in note
    off, note = sg_coverage.default_plan("semgrep", tmp_path, True, False, None, PIN)
    assert note and note.startswith("built-in ignore: ON") and "unreadable" in note
    (tmp_path / ".semgrepignore").write_text("src/\n")
    assert sg_coverage.default_plan("semgrep", tmp_path, False, True, PIN, PIN) == (False, None)
    assert sg_coverage.default_plan("semgrep", tmp_path, False, False, "1.0", PIN) == (False, None)


def test_skipped_files_by_reason_without_the_scope_reason() -> None:  # criterion 7
    cov = sg_coverage.read(SG_1MB)
    assert cov.skipped == {
        "analysis_failed_parser_or_internal_error": ["bad.py"],
        "exceeded_size_limit": ["big.py"],
    }
    assert (
        "skipped files: 2 (analysis_failed_parser_or_internal_error 1, exceeded_size_limit 1)"
        in cov.notes()
    )


def test_sample_is_the_first_ten_sorted() -> None:  # criterion 8
    skipped = [{"path": f"f{n:02d}.py", "reason": "exceeded_size_limit"} for n in range(15, 0, -1)]
    text = json.dumps({"results": [], "errors": [], "paths": {"skipped": skipped}})
    sample = next(n for n in sg_coverage.read(text).notes() if n.startswith("skipped sample:"))
    names = sample.removeprefix("skipped sample: ").split(", ")
    assert names == [f"f{n:02d}.py" for n in range(1, 11)]


def test_errors_counted_by_type_and_files_deduplicated() -> None:  # criterion 9
    errors = [{"type": "Syntax error", "path": "bad.py"}] + [
        {"type": "Timeout", "path": "big.py", "rule_id": f"r{n}"} for n in range(3)
    ]
    text = json.dumps({"results": [], "errors": errors, "paths": {}})
    cov = sg_coverage.read(text)
    assert "errors: Syntax error 1, Timeout 3" in cov.notes()
    assert cov.not_analysed == ["bad.py", "big.py"]
    assert "incomplete: 2 files not fully analysed" in cov.notes()


def test_recorded_semgrep_5mb_run_has_timeout_and_syntax_error() -> None:  # criteria 9, 12
    cov = sg_coverage.read(SG_5MB)
    assert cov.errors == {"Syntax error": 1, "Timeout": 1}
    assert cov.not_analysed == ["bad.py", "big.py"]


def test_opengrep_list_type_is_partial_parsing() -> None:  # criterion 10
    cov = sg_coverage.read(OG_1MB)
    assert cov.errors == {"PartialParsing": 1}
    assert "errors: PartialParsing 1" in cov.notes()


def test_clean_output_has_no_notes_and_no_finding() -> None:  # criterion 11
    cov = sg_coverage.read(CLEAN)
    assert cov.notes() == []
    assert sg_coverage.incomplete_finding("semgrep", cov) is None


def test_unreadable_output_reads_as_empty() -> None:
    assert sg_coverage.read("not json").notes() == []
    assert sg_coverage.read(json.dumps({"errors": "x", "paths": []})).notes() == []


def test_incomplete_finding_shape() -> None:  # criterion 12
    cov = sg_coverage.read(SG_5MB)
    f = sg_coverage.incomplete_finding("semgrep", cov)
    assert f is not None
    assert (f.kind, f.rule_id, f.severity, f.state) == (
        "sast",
        "semgrep-incomplete-analysis",
        "medium",  # 2 of the 5 files read were not analysed: above 20 percent (F4, AD-281)
        "needs_validation",
    )
    assert f.sources[0].tool == "semgrep" and f.location == {"path": "bad.py", "line": None}
    assert f.evidence and "bad.py" in f.evidence and "Timeout" in f.evidence


def test_evidence_names_at_most_five_paths() -> None:  # criterion 12
    errors = [{"type": "Timeout", "path": f"p{n}.py"} for n in range(9)]
    cov = sg_coverage.read(json.dumps({"errors": errors, "paths": {}}))
    f = sg_coverage.incomplete_finding("semgrep", cov)
    assert f and sum(f"p{n}.py" in f.evidence for n in range(9)) == 5


def test_opengrep_rule_id_and_stable_id() -> None:  # criteria 13, 14
    a = sg_coverage.incomplete_finding("opengrep", sg_coverage.read(OG_1MB))
    b = sg_coverage.incomplete_finding("opengrep", sg_coverage.read(OG_1MB))
    assert a and b and a.rule_id == "opengrep-incomplete-analysis"
    assert a.sources[0].tool == "opengrep" and a.id == b.id


def test_an_error_without_a_path_is_still_incomplete() -> None:
    text = json.dumps({"errors": [{"type": "Rule parse error", "message": "x"}], "paths": {}})
    cov = sg_coverage.read(text)
    assert sg_coverage.incomplete_finding("semgrep", cov) is not None
    assert any(n.startswith("incomplete:") for n in cov.notes())


def _ctx(tmp_path: Path, runner: FakeRunner, **kw) -> ToolContext:
    return ToolContext(tmp_path, False, False, False, False, runner, Redactor(), tmp_path, **kw)


def _semgrep_runner(stdout: str) -> FakeRunner:
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "1.176.0\n")
        return Outcome(0, stdout, "")

    return FakeRunner(handlers={"semgrep": handle})


def test_semgrep_run_stays_ran_with_notes_and_the_finding(tmp_path: Path) -> None:  # criterion 12
    run = semgrep.run(_ctx(tmp_path, _semgrep_runner(SG_5MB)))
    assert run.status == "ran"
    assert "incomplete: 2 files not fully analysed" in run.notes
    assert [f.rule_id for f in run.unfiltered] == ["semgrep-incomplete-analysis"]
    assert len(run.findings) == 3  # the real findings are untouched


def test_semgrep_run_carries_the_loud_default_note(tmp_path: Path) -> None:  # criterion 5
    note = "built-in ignore: ON (test)"
    run = semgrep.run(_ctx(tmp_path, _semgrep_runner(CLEAN), semgrep_default=(False, note)))
    assert note in run.notes and run.unfiltered == []


def test_semgrep_run_passes_the_flag_when_default_is_off(tmp_path: Path) -> None:  # criterion 6
    runner = _semgrep_runner(CLEAN)
    run = semgrep.run(_ctx(tmp_path, runner, semgrep_default=(True, None)))
    scan_call = next(c for c in runner.calls if c[1] == "scan")
    assert "--x-ignore-semgrepignore-files" in scan_call
    assert not any(n.startswith("built-in ignore: ON") for n in run.notes)


def test_pr_comment_line_for_skipped_files() -> None:  # criterion 17
    def doc(notes: list[str]) -> dict:
        cov = [{"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None, "notes": notes}]
        return {"coverage": cov, "findings": [], "scope": {}}

    note = "skipped files: 3 (exceeded_size_limit 2, analysis_failed_parser_or_internal_error 1)"
    lines = pr_comment._coverage_notice(doc([note]))
    shown = "exceeded_size_limit 2, analysis_failed_parser_or_internal_error 1"
    assert lines == [f"semgrep: 3 files skipped ({shown})"]
    assert pr_comment._coverage_notice(doc(["rules: p/default"])) == []
    assert pr_comment._scope_notice(doc([note]))[0] == lines[0]


@pytest.mark.parametrize("tool", ["semgrep", "opengrep"])
def test_notes_name_the_tool_in_the_finding_title(tool: str) -> None:
    f = sg_coverage.incomplete_finding(tool, sg_coverage.read(SG_5MB))
    assert f and tool.capitalize() in f.title and "2 file" in f.title


@pytest.mark.parametrize("doc", ["getting-started", "architecture", "false-positives"])
def test_docs_say_what_is_skipped(doc: str) -> None:  # criterion 18
    text = (Path(__file__).parent.parent / "docs" / f"{doc}.md").read_text(encoding="utf-8")
    for word in ("--max-target-bytes", "skipped files", "semgrep-incomplete-analysis"):
        assert word in text, (doc, word)
    assert "Only the Assay presets are skipped by default" in text


def _exclude_args(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == "--exclude"]


def test_argv_excludes_the_repository_git_directory_in_both_engines() -> None:  # F1
    for argv in (semgrep.argv(), semgrep.argv(harden=True, ignore_files=True)):
        assert "/.git" in _exclude_args(argv)
    for argv in (opengrep.argv(Path("/r")), opengrep.argv(Path("/r"), default_off=True)):
        assert "/.git" in _exclude_args(argv)


def test_git_paths_are_never_skipped_or_errors() -> None:  # F1
    text = json.dumps(
        {
            "results": [],
            "errors": [{"type": ["PartialParsing", []], "path": ".git/hooks/x.sample"}],
            "paths": {
                "scanned": ["a.py"],
                "skipped": [
                    {"path": ".git", "reason": "cli_exclude_flags_match"},
                    {
                        "path": ".git/hooks/x.sample",
                        "reason": "analysis_failed_parser_or_internal_error",
                    },
                ],
            },
        }
    )
    cov = sg_coverage.read(text)
    assert cov.skipped == {} and cov.errors == {} and not cov.incomplete
    assert cov.notes() == []


def _skips(*pairs: tuple[str, str]) -> str:
    return json.dumps(
        {
            "results": [],
            "errors": [],
            "paths": {
                "scanned": ["ok.py"],
                "skipped": [{"path": p, "reason": r} for p, r in pairs],
            },
        }
    )


# every reason name, from real Semgrep 1.176.0 output where it was observed (the first six) and
# from its source otherwise: (reason, counted in `skipped`, makes the run incomplete)
REASONS = [
    ("cli_exclude_flags_match", False, False),  # Assay's `--exclude`, `.git`: scope-owned
    ("cli_include_flags_do_not_match", False, False),  # Assay's `--include`: scope-owned
    ("semgrepignore_patterns_match", True, False),  # the user's root .semgrepignore
    ("exceeded_size_limit", True, True),
    ("analysis_failed_parser_or_internal_error", True, True),
    ("insufficient_permissions", True, True),  # a chmod 000 file
    ("too_big", True, True),
    ("exclude_template", True, False),
    ("a_reason_semgrep_may_add_later", True, True),  # unknown: counted and incomplete
]


@pytest.mark.parametrize(("reason", "counted", "incomplete"), REASONS)
def test_reason_table(reason: str, counted: bool, incomplete: bool) -> None:  # F3
    cov = sg_coverage.read(_skips(("src/x.py", reason)))
    assert (reason in cov.skipped) is counted
    assert cov.incomplete is incomplete
    assert (cov.not_analysed == ["src/x.py"]) is incomplete
    assert (sg_coverage.incomplete_finding("semgrep", cov) is not None) is incomplete


def test_include_scope_is_not_a_gap_and_an_unreadable_file_is() -> None:  # F3
    cov = sg_coverage.read(
        _skips(
            ("a.py", "cli_include_flags_do_not_match"),
            ("b.py", "cli_include_flags_do_not_match"),
            ("locked.py", "insufficient_permissions"),
        )
    )
    assert cov.skipped == {"insufficient_permissions": ["locked.py"]}
    assert "incomplete: 1 files not fully analysed" in cov.notes()


def _share(scanned: int, failed: int, scope_skipped: int = 0, git: bool = False) -> str:
    names = [f"f{n}.py" for n in range(scanned)]
    skipped = [
        {"path": p, "reason": "analysis_failed_parser_or_internal_error"} for p in names[:failed]
    ]
    skipped += [
        {"path": f"o{n}.py", "reason": "cli_include_flags_do_not_match"}
        for n in range(scope_skipped)
    ]
    if git:
        skipped.append({"path": ".git", "reason": "cli_exclude_flags_match"})
    errors = [{"type": ["PartialParsing", []], "path": p} for p in names[:failed]]
    return json.dumps(
        {"results": [], "errors": errors, "paths": {"scanned": names, "skipped": skipped}}
    )


@pytest.mark.parametrize(
    ("scanned", "failed", "scope", "severity"),
    [
        (10, 2, 0, "low"),  # exactly 20 percent is not more than 20 percent
        (10, 3, 0, "medium"),
        (100, 20, 0, "low"),
        (100, 21, 0, "medium"),
        (10, 2, 500, "low"),  # files outside `--include` are not in the denominator
        (10, 3, 500, "medium"),
        (1, 1, 0, "medium"),
    ],
)
def test_severity_follows_the_not_analysed_share(
    scanned: int, failed: int, scope: int, severity: str
) -> None:  # F4
    cov = sg_coverage.read(_share(scanned, failed, scope, git=True))
    f = sg_coverage.incomplete_finding("semgrep", cov)
    assert f is not None and f.severity == severity


def test_denominator_counts_files_the_engine_skipped_and_never_twice() -> None:  # F4
    text = json.dumps(
        {
            "errors": [{"type": "Timeout", "path": "a.py"}],
            "paths": {
                "scanned": ["a.py", "b.py", "c.py", "d.py"],
                "skipped": [
                    {"path": "big.py", "reason": "exceeded_size_limit"},
                    {"path": "ig.py", "reason": "semgrepignore_patterns_match"},
                ],
            },
        }
    )
    cov = sg_coverage.read(text)
    assert cov.not_analysed == ["a.py", "big.py"]
    assert cov.considered == 6  # 4 scanned + big.py + ig.py
    assert sg_coverage.incomplete_finding("semgrep", cov).severity == "medium"  # 2 of 6


def test_location_is_the_first_unanalysed_path_and_the_id_does_not_depend_on_it() -> None:  # F4
    a = sg_coverage.incomplete_finding("semgrep", sg_coverage.read(_share(10, 3)))
    b = sg_coverage.incomplete_finding("semgrep", sg_coverage.read(_share(50, 40)))
    c = sg_coverage.incomplete_finding(
        "semgrep",
        sg_coverage.read(json.dumps({"errors": [{"type": "Rule parse error"}], "paths": {}})),
    )
    assert a.location == {"path": "f0.py", "line": None}
    assert c.location == {"path": ".", "line": None}  # no file to name
    assert a.id == b.id == c.id
    assert a.id == sg_coverage.incomplete_finding("semgrep", sg_coverage.read(OG_1MB)).id


def test_the_finding_reaches_sarif_rdjson_and_check_with_its_path() -> None:  # F4
    from assay import pr_check, rdjson, sarif

    f = sg_coverage.incomplete_finding("semgrep", sg_coverage.read(_share(10, 3)))
    doc = f.to_json()
    doc["tool"] = "semgrep"
    assert doc["location"]["path"] == "f0.py"
    assert rdjson.left_out_reason(doc, None) is None
    diag = rdjson.diagnostic(doc)
    assert diag["location"] == {"path": "f0.py"} and diag["severity"] == "WARNING"
    assert pr_check.classify(doc, None, "low") is None
    assert pr_check._annotation(doc, False)["path"] == "f0.py"
    loc = sarif._locations(doc)["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "f0.py"
    # no file at all: a directory is not an annotatable file, so SARIF names it logically
    bare = sg_coverage.incomplete_finding(
        "semgrep", sg_coverage.read(json.dumps({"errors": [{"type": "X"}], "paths": {}}))
    ).to_json()
    assert "physicalLocation" not in sarif._locations(bare)["locations"][0]


def test_a_scan_writes_the_finding_with_a_real_path_to_json_sarif_and_rdjson(
    tmp_path: Path,
) -> None:  # F4
    from assay.config import ScanOptions
    from tests.conftest import run_cli

    target = tmp_path / "t"
    (target / "tests").mkdir(parents=True)
    names = ["tests/a.py", "tests/b.py", "src/c.py"]
    for n in names:
        (target / n).parent.mkdir(exist_ok=True)
        (target / n).write_text("x = 1\n")
    errors = [{"type": ["PartialParsing", []], "path": n} for n in names[:2]]
    text = json.dumps({"results": [], "errors": errors, "paths": {"scanned": names}})
    out, sarif_out = tmp_path / "f.json", tmp_path / "f.sarif"
    opts = ScanOptions(target=str(target), out=out, sarif=sarif_out, tools=["semgrep"])
    run_cli(opts, _semgrep_runner(text))
    doc = json.loads(out.read_text())
    found = [f for f in doc["findings"] if f["rule_id"] == "semgrep-incomplete-analysis"]
    assert len(found) == 1
    assert (found[0]["severity"], found[0]["location"]["path"]) == ("medium", "tests/a.py")
    results = json.loads(sarif_out.read_text())["runs"][0]["results"]
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in results
        if r["ruleId"] == "semgrep-incomplete-analysis"
    ]
    assert uris == ["tests/a.py"]


def _doc(notes: list[str], tool: str = "semgrep") -> dict:
    cov = [{"tool": tool, "kind": "sast", "status": "ran", "reason": None, "notes": notes}]
    return {"coverage": cov, "findings": [], "scope": {}}


def test_pr_comment_carries_errors_and_incomplete_notes() -> None:  # F2
    notes = [
        "rules: p/default",
        "errors: Syntax error 1, Timeout 2",
        "incomplete: 3 files not fully analysed; 1 errors name no file",
    ]
    assert pr_comment._coverage_notice(_doc(notes)) == [
        "semgrep: errors: Syntax error 1, Timeout 2",
        "semgrep: incomplete: 3 files not fully analysed; 1 errors name no file",
    ]
    odd = pr_comment._coverage_notice(_doc(["errors: bad `type` 1"]))
    assert odd == ["semgrep: errors: `bad 'type' 1`"]
    assert pr_comment._coverage_notice(_doc(["incomplete: 1 files not fully analysed"], "opengrep"))


def test_pr_comment_has_a_loud_separate_line_for_the_built_in_ignore() -> None:  # F2
    off = "built-in ignore: ON - semgrep itself skips tests/, vendor/ because the installed 1.0"
    skipped = "skipped files: 4 (semgrepignore_patterns_match 4)"
    lines = pr_comment._coverage_notice(_doc([off, skipped]))
    loud = [x for x in lines if "built-in ignore: ON" in x]
    assert len(loud) == 1 and loud[0].startswith("**semgrep: built-in ignore: ON")
    assert "tests/" in loud[0] and "vendor/" in loud[0] and "not analysed" in loud[0]
    assert loud[0] != next(x for x in lines if "files skipped" in x)  # its own line
    assert "(version differs from pin)" in loud[0] or "pinned" in loud[0]


def test_pr_comment_says_when_the_users_own_semgrepignore_is_in_effect() -> None:  # F2
    note = "your .semgrepignore is in effect (12 files)"
    assert pr_comment._coverage_notice(_doc([note])) == [
        "semgrep: your .semgrepignore is in effect (12 files)"
    ]


def test_run_notes_name_the_users_root_semgrepignore_in_a_normal_run(tmp_path: Path) -> None:  # F2
    (tmp_path / ".semgrepignore").write_text("tests/\n")
    text = json.dumps(
        {
            "results": [],
            "errors": [],
            "paths": {
                "scanned": ["a.py"],
                "skipped": [
                    {"path": "tests/x.py", "reason": "semgrepignore_patterns_match"},
                    {"path": "tests/y.py", "reason": "semgrepignore_patterns_match"},
                ],
            },
        }
    )
    run = semgrep.run(_ctx(tmp_path, _semgrep_runner(text)))
    assert "your .semgrepignore is in effect (2 files)" in run.notes
    assert run.unfiltered == []  # a deliberate skip is not a gap
    hardened = semgrep.run(_ctx(tmp_path, _semgrep_runner(text), harden_tool_config=True))
    assert not any(".semgrepignore is in effect" in n for n in hardened.notes)
    clean = tmp_path / "other"
    clean.mkdir()
    plain = semgrep.run(_ctx(clean, _semgrep_runner(text)))
    assert not any(".semgrepignore is in effect" in n for n in plain.notes)


def _scan_calls(tmp_path: Path, runner: FakeRunner, tools: list[str], **kw) -> dict:
    from assay.config import ScanOptions
    from tests.conftest import run_cli

    target = tmp_path / "t"
    target.mkdir(exist_ok=True)
    (target / "a.py").write_text("x = 1\n")
    out = tmp_path / "f.json"
    run_cli(ScanOptions(target=str(target), out=out, tools=tools, **kw), runner)
    return json.loads(out.read_text())


def _version_calls(runner: FakeRunner, tool: str) -> int:
    return sum(1 for c in runner.calls if c[0] == tool and c[1:] == ["--version"])


def test_the_engine_version_is_read_once_and_only_for_a_selected_tool(tmp_path: Path) -> None:
    runner = _semgrep_runner(CLEAN)  # F5
    _scan_calls(tmp_path, runner, ["semgrep"])
    assert _version_calls(runner, "semgrep") == 1
    assert _version_calls(runner, "opengrep") == 0
    other = FakeRunner(handlers={})
    (tmp_path / "o").mkdir()
    _scan_calls(tmp_path / "o", other, ["gitleaks"])
    assert _version_calls(other, "semgrep") == 0 and _version_calls(other, "opengrep") == 0


def test_a_missing_binary_is_a_failure_and_not_a_built_in_ignore_note(tmp_path: Path) -> None:
    doc = _scan_calls(tmp_path, FakeRunner(handlers={}), ["semgrep"])  # F5
    entry = next(c for c in doc["coverage"] if c["tool"] == "semgrep")
    assert entry["status"] == "failed" and "not installed" in entry["reason"]
    assert not any("built-in ignore" in n for n in entry.get("notes") or [])
