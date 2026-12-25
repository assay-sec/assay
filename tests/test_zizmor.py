"""zizmor (criteria 1-13): the offline audit of workflow files, from recorded 1.32.0 output."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from assay import repo_tool_config, severity
from assay.config import TOOLS, ScanOptions, default_tools
from assay.redact import Redactor
from assay.report.groups import _rule_url
from assay.runner import Outcome
from assay.scan import BINARY_TOOLS, STATIC_TOOLS
from assay.tools import zizmor
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner, run_cli

FIX = Path(__file__).parent / "fixtures" / "zizmor"
HONORING = (FIX / "zizmor-1.32.0-honoring.json").read_text(encoding="utf-8")
NO_IGNORES = (FIX / "zizmor-1.32.0-no-ignores.json").read_text(encoding="utf-8")


def handler(stdout: str, rc: int = 14):
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "zizmor 1.32.0\n")
        return Outcome(rc, stdout, "")

    return handle


def target(tmp_path: Path) -> Path:
    root = tmp_path / "t"
    shutil.copytree(FIX / "repo", root)
    return root


def ctx(root: Path, work: Path, runner: FakeRunner, harden: bool = False) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(
        root, False, False, False, False, runner, Redactor(), work, harden_tool_config=harden
    )


# -- which files trigger it (criteria 1, 2) ---------------------------------------------------


def test_audited_files() -> None:
    files = [
        ".github/workflows/ci.yml",
        "action.yml",
        "sub/action.yaml",
        ".github/dependabot.yml",
        ".pre-commit-config.yaml",
        ".github/workflows/x.yaml",
        "docs/workflows/x.yml",
        ".github/workflows/sub/x.yml",
        "src/app.py",
    ]
    assert zizmor.audited(files) == files[:6]


def test_skipped_with_the_reason_when_nothing_is_audited(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n")
    runner = FakeRunner({"zizmor": handler("[]", 0)})
    run = zizmor.run(ctx(root, tmp_path / "w", runner))
    assert (run.status, run.reason) == (
        "skipped",
        "no GitHub Actions workflow, action or Dependabot file in the target",
    )
    assert runner.calls == []


# -- the argv and the exit codes (criteria 3, 4, 11) -----------------------------------------


def test_argv_is_closed_and_offline(tmp_path: Path) -> None:
    runner = FakeRunner({"zizmor": handler(HONORING)})
    zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner))
    assert runner.calls[0] == [
        "zizmor", "--offline", "--no-progress", "-q", "--format", "json", "--collect=all", ".",
    ]  # fmt: skip
    assert not any("token" in a for a in runner.calls[0])


def test_hardened_argv_adds_no_config_and_no_ignores() -> None:
    assert zizmor.argv(True)[-3:] == ["--no-config", "--no-ignores", "."]
    assert "--no-config" not in zizmor.argv(False) and "--no-ignores" not in zizmor.argv(False)


@pytest.mark.parametrize("rc", [0, 11, 12, 13, 14])
def test_finding_exit_codes_are_parsed(tmp_path: Path, rc: int) -> None:
    runner = FakeRunner({"zizmor": handler(HONORING, rc)})
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner))
    assert run.status == "ran" and len(run.findings) == 11 and run.version == "1.32.0"


def test_no_inputs_is_skipped(tmp_path: Path) -> None:
    runner = FakeRunner({"zizmor": handler("", 3)})
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner))
    assert (run.status, run.reason) == ("skipped", "zizmor collected no inputs from the target")


@pytest.mark.parametrize(("rc", "out"), [(1, ""), (2, ""), (0, "not json"), (14, "{}")])
def test_errors_are_failed_never_ran_with_zero(tmp_path: Path, rc: int, out: str) -> None:
    runner = FakeRunner({"zizmor": handler(out, rc)})
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner))
    assert run.status == "failed" and run.findings == [] and run.reason


UNPARSED = (FIX / "zizmor-1.32.0-unparsed.stderr").read_text(encoding="utf-8")
ONLY_UNPARSED = (FIX / "zizmor-1.32.0-only-unparsed.stderr").read_text(encoding="utf-8")


def handler_err(stdout: str, rc: int, stderr: str):
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "zizmor 1.32.0\n")
        return Outcome(rc, stdout, stderr)

    return handle


def test_unparsed_inputs_are_read_from_recorded_stderr() -> None:
    assert zizmor.unparsed_inputs(UNPARSED) == [
        (".github/workflows/schema.yml", "input does not match expected validation schema"),
        (
            None,
            "did not find expected ',' or ']' at line 2 column 5, "
            "while parsing a flow sequence at line 1 column 5",
        ),
        (None, "did not find expected node content at line 5 column 1, while parsing a flow node"),
    ]
    assert zizmor.unparsed_inputs("") == []


def test_unparsed_input_is_a_finding_next_to_the_real_ones(tmp_path: Path) -> None:
    runner = FakeRunner({"zizmor": handler_err(HONORING, 14, UNPARSED)})
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner))
    gaps = [f for f in run.findings if f.rule_id == "zizmor-unparsed-input"]
    assert run.status == "ran" and len(run.findings) == 11 + 3 and len(gaps) == 3
    first = gaps[0]
    assert (first.kind, first.severity, first.state) == ("iac", "medium", "needs_validation")
    assert first.title == "zizmor could not parse this workflow; it was not audited"
    assert first.location == {"path": ".github/workflows/schema.yml", "line": None}
    assert first.sources[0].tool == "zizmor" and len({f.id for f in gaps}) == 3
    assert sum("coverage gap" in n for n in run.notes) == 3


def test_only_unparsed_inputs_is_ran_not_skipped(tmp_path: Path) -> None:
    runner = FakeRunner({"zizmor": handler_err("", 3, ONLY_UNPARSED)})
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner))
    assert run.status == "ran" and len(run.findings) == 1
    assert (
        run.findings[0].rule_id == "zizmor-unparsed-input"
        and run.findings[0].location["path"] == "."
    )


def test_unparsed_reason_is_masked(tmp_path: Path) -> None:
    runner = FakeRunner(
        {
            "zizmor": handler_err(
                "[]",
                0,
                " WARN zizmor::registry::input: failed to parse input: bad s3cr3tvalue here\n",
            )
        }
    )
    c = ctx(target(tmp_path), tmp_path / "w", runner)
    c.redactor.add("s3cr3tvalue")
    run = zizmor.run(c)
    assert "s3cr3tvalue" not in run.findings[0].evidence and "s3cr3tvalue" not in " ".join(
        run.notes
    )


def test_missing_binary_is_failed(tmp_path: Path) -> None:
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", FakeRunner({})))
    assert run.status == "failed" and "zizmor is not installed" in (run.reason or "")


# -- the parser and the mappings (criteria 5-8) -----------------------------------------------


def test_parser_on_recorded_output() -> None:
    findings = zizmor.parse(HONORING)
    assert len(findings) == 11
    assert {f.kind for f in findings} == {"iac"}
    assert {f.state for f in findings} == {"needs_validation"}
    one = next(
        f
        for f in findings
        if f.rule_id == "template-injection" and f.location["path"].endswith("release.yaml")
    )
    assert one.location == {"path": ".github/workflows/release.yaml", "line": 8}
    assert one.sources[0].tool == "zizmor" and one.severity == "high"
    assert "./" not in one.location["path"]
    art = next(f for f in findings if f.rule_id == "artipacked")
    assert art.evidence == "zizmor confidence: low; does not set persist-credentials: false"
    assert art.severity == "medium"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Informational", "info"), ("Low", "low"), ("Medium", "medium"), ("High", "high"),
     ("Critical", "medium"), (None, "medium"), ("", "medium")],
)  # fmt: skip
def test_severity_map(value: str | None, expected: str) -> None:
    assert severity.zizmor(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("High", "high"), ("Medium", "medium"), ("Low", "low"), ("Certain", "low"), (None, "low")],
)
def test_confidence_map(value: str | None, expected: str) -> None:
    assert severity.zizmor_confidence(value) == expected


def test_low_confidence_never_drops_a_finding() -> None:
    lows = [f for f in zizmor.parse(HONORING) if "confidence: low" in (f.evidence or "")]
    assert len(lows) == 2  # artipacked in ci.yml and release.yaml, both kept


def test_id_separates_columns_on_one_line() -> None:
    data = json.loads(HONORING)
    twin = json.loads(json.dumps(data[3]))
    primary = next(loc for loc in twin["locations"] if loc["symbolic"]["kind"] == "Primary")
    primary["concrete"]["location"]["start_point"]["column"] += 20
    both = zizmor.parse(json.dumps([data[3], twin]))
    assert len({f.id for f in both}) == 2
    assert both[0].location == both[1].location


# -- wiring (criteria 9, 10) -----------------------------------------------------------------


def test_wiring() -> None:
    assert "zizmor" in TOOLS and "zizmor" in default_tools() and "zizmor" in BINARY_TOOLS
    assert ("zizmor", ["iac"], zizmor.run) in STATIC_TOOLS
    assert _rule_url({"rule_id": "unpinned-uses", "sources": [{"tool": "zizmor"}]}) == (
        "https://docs.zizmor.sh/audits/#unpinned-uses"
    )


def test_scan_reports_coverage_and_findings(tmp_path: Path) -> None:
    root = target(tmp_path)
    out = tmp_path / "f.json"
    runner = FakeRunner({"zizmor": handler(HONORING)})
    result = run_cli(
        ScanOptions(target=str(root), tools=["zizmor"], out=out, history=False), runner
    )
    assert result.code in (0, 1), result.err
    doc = json.loads(out.read_text())
    assert {"tool": "zizmor", "kind": "iac"}.items() <= next(
        c for c in doc["coverage"] if c["tool"] == "zizmor"
    ).items()
    assert any(c["tool"] == "zizmor" and c["status"] == "ran" for c in doc["coverage"])
    assert len([f for f in doc["findings"] if f["sources"][0]["tool"] == "zizmor"]) == 11
    assert {"name": "zizmor", "version": "1.32.0"} in doc["tools"]


def test_other_tool_selection_skips_zizmor_as_disabled(tmp_path: Path) -> None:
    root = target(tmp_path)
    out = tmp_path / "f.json"
    result = run_cli(
        ScanOptions(target=str(root), tools=["trivy"], out=out, history=False), FakeRunner({})
    )
    assert result.code in (0, 1, 3), result.err
    entry = next(c for c in json.loads(out.read_text())["coverage"] if c["tool"] == "zizmor")
    assert (entry["status"], entry["reason"]) == ("skipped", "disabled")


# -- hardening (criteria 11-13) ---------------------------------------------------------------


def test_ignored_results_follow_the_mode() -> None:
    honored = zizmor.parse(NO_IGNORES, honor_ignores=True)
    hardened = zizmor.parse(NO_IGNORES, honor_ignores=False)
    assert (len(honored), len(hardened)) == (11, 12)
    extra = [f for f in hardened if f not in honored]
    assert [(f.rule_id, f.location["line"]) for f in extra] == [("template-injection", 17)]


def test_hardened_run_keeps_the_commented_finding(tmp_path: Path) -> None:
    runner = FakeRunner({"zizmor": handler(NO_IGNORES)})
    run = zizmor.run(ctx(target(tmp_path), tmp_path / "w", runner, harden=True))
    assert len(run.findings) == 12
    assert "--no-config" in runner.calls[0] and "--no-ignores" in runner.calls[0]
    assert any("off (--no-config --no-ignores)" in n for n in run.notes)


@pytest.mark.parametrize(
    "name", ["zizmor.yml", "zizmor.yaml", ".github/zizmor.yml", ".github/zizmor.yaml"]
)
@pytest.mark.parametrize(("harden", "state"), [(True, "neutralized"), (False, "active")])
def test_ledger_lists_the_config_files(tmp_path: Path, name: str, harden: bool, state: str) -> None:
    root = tmp_path / "t"
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text("rules:\n  template-injection:\n    disable: true\n")
    held = repo_tool_config.detect(root, harden)
    assert held is not None
    assert held["files"] == [{"tool": "zizmor", "path": name, "lines": 3, "state": state}]
