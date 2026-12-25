"""Opengrep (criteria 1-6): the opt-in adapter and parser, from recorded 1.33.1 output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay import runlog
from assay.config import OPT_IN_TOOLS, TOOLS, default_tools, parse_tools
from assay.redact import Redactor
from assay.runner import Outcome
from assay.scan import BINARY_TOOLS, STATIC_TOOLS
from assay.tools import opengrep
from assay.tools.base import ToolContext
from tests.conftest import FakeRunner

FIX = Path(__file__).parent / "fixtures" / "opengrep"
HONORING = (FIX / "opengrep-1.33.1-honoring.json").read_text(encoding="utf-8")
SHELL = "python.lang.security.audit.subprocess-shell-true"


def handler(stdout: str, rc: int = 0):
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "1.33.1\n")
        return Outcome(rc, stdout, "")

    return handle


def rules_folder(tmp_path: Path) -> Path:
    root = tmp_path / "rules" / "opengrep-rules-abc1234"
    for lang in ("python", "generic", "ai"):
        (root / lang).mkdir(parents=True)
    return root


def ctx(tmp_path: Path, runner: FakeRunner, harden: bool = False) -> ToolContext:
    work = tmp_path / "w"
    work.mkdir(exist_ok=True)
    return ToolContext(
        tmp_path, False, False, False, False, runner, Redactor(), work, harden_tool_config=harden
    )


@pytest.fixture
def installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = rules_folder(tmp_path)
    monkeypatch.setattr(opengrep, "rules_root", lambda: root)
    return root


# -- opt-in (criterion 1) ------------------------------------------------------------------------


def test_opt_in_never_default() -> None:
    assert OPT_IN_TOOLS == (
        "codeql",
        "sqlmap",
        "params",
        "dalfox",
        "opengrep",
        "checkov",
        "kube-linter",
        "controls",
        "licenses",
        "canary",
    )
    assert "opengrep" in TOOLS and "opengrep" not in default_tools()
    assert len(default_tools()) == 10
    assert parse_tools("semgrep,opengrep") == ["semgrep", "opengrep"]
    assert "opengrep" in BINARY_TOOLS and "opengrep" in {n for n, _k, _f in STATIC_TOOLS}
    assert "opengrep" in runlog.SOURCES


# -- argv (criterion 2) --------------------------------------------------------------------------


def test_argv_is_closed(tmp_path: Path) -> None:
    rules = rules_folder(tmp_path)
    got = opengrep.argv(rules)
    assert got[:2] == ["opengrep", "scan"]
    assert got[2:6] == ["--config", str(rules / "generic"), "--config", str(rules / "python")]
    assert got[6:] == [
        "--json",
        "--disable-version-check",
        "--timeout",  # scan-speed-2 S3 (AD-542)
        "30",
        "--timeout-threshold",
        "3",
        "--verbose",  # semgrep-coverage: paths.skipped needs it; it replaces --quiet
        "--max-target-bytes",
        "5000000",
        "--no-git-ignore",
        "--exclude",
        "/.assay",
        "--exclude",
        "/.git",  # semgrep-coverage fix pass: the repository's own .git is never read
        ".",
    ]
    assert not any("metrics" in a for a in got)
    assert not any("p/default" in a for a in got)


def test_run_scans_the_target(tmp_path: Path, installed: Path) -> None:
    runner = FakeRunner({"opengrep": handler(HONORING)})
    result = opengrep.run(ctx(tmp_path, runner))
    assert result.status == "ran" and result.version == "1.33.1"
    scan = next(c for c in runner.calls if c[1] == "scan")
    assert scan == opengrep.argv(installed) and scan[-1] == "."


# -- failures (criterion 3) ----------------------------------------------------------------------


def test_rules_not_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(opengrep, "rules_root", lambda: None)
    runner = FakeRunner({"opengrep": handler(HONORING)})
    result = opengrep.run(ctx(tmp_path, runner))
    assert result.status == "failed"
    assert result.reason == "opengrep rules are not installed; run assay install --tools opengrep"
    assert runner.calls == []


def test_missing_binary_fails(tmp_path: Path, installed: Path) -> None:
    runner = FakeRunner({"opengrep": lambda argv: Outcome(127, "", "", missing=True)})
    result = opengrep.run(ctx(tmp_path, runner))
    assert result.status == "failed"
    assert result.reason == "opengrep is not installed; run assay install --tools opengrep"
    assert len(runner.calls) == 1


@pytest.mark.parametrize(("rc", "out"), [(7, "{}"), (2, ""), (0, "not json"), (0, "{}")])
def test_bad_exit_or_output_fails(tmp_path: Path, installed: Path, rc: int, out: str) -> None:
    runner = FakeRunner({"opengrep": handler(out, rc)})
    result = opengrep.run(ctx(tmp_path, runner))
    assert result.status == "failed" and result.findings == []


def test_exit_one_still_parses(tmp_path: Path, installed: Path) -> None:
    runner = FakeRunner({"opengrep": handler(HONORING, 1)})
    assert opengrep.run(ctx(tmp_path, runner)).status == "ran"


# -- parser (criteria 4, 5) ----------------------------------------------------------------------


def test_parse_recorded_output() -> None:
    found = opengrep.parse(HONORING)
    assert len(found) == 4
    shell = next(f for f in found if f.rule_id == SHELL)
    assert shell.kind == "sast" and shell.state == "needs_validation"
    assert shell.location == {"path": "app.py", "line": 6}
    assert shell.severity == "high"
    assert [(s.tool, s.rule_id) for s in shell.sources] == [("opengrep", SHELL)]
    assert "CWE-78" in shell.cwe
    assert len(shell.title) <= 200 and "\n" not in shell.title


def test_rule_prefix_is_stripped() -> None:
    long = "home.u.rules.opengrep-rules-f1d2b562b414783763fd02a6ed2736eaed622efa." + SHELL
    assert opengrep.rule_id(long) == SHELL
    assert opengrep.rule_id(SHELL) == SHELL
    other = "p.t.x.opengrep-rules-f1d2b562b414783763fd02a6ed2736eaed622efa.generic.a.b"
    assert opengrep.rule_id(other) == "generic.a.b"


def test_parse_errors() -> None:
    with pytest.raises(ValueError):
        opengrep.parse("nope")
    with pytest.raises(ValueError):
        opengrep.parse(json.dumps({"version": "1"}))
