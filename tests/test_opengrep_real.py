"""Opengrep 1.33.1 for real (criteria 10, 16). Opt-in: `uv run pytest -m real -k opengrep`.

Needs the network (the pinned binary and rule set are downloaded and hash-verified) and about a
minute: the rule set has several thousand rules."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from assay.installer import load_manifest, run_install
from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import opengrep
from assay.tools.base import ToolContext

pytestmark = pytest.mark.real

FIX = Path(__file__).parent / "fixtures" / "opengrep" / "repo"
SHELL = "python.lang.security.audit.subprocess-shell-true"


@pytest.fixture(scope="module")
def installed(tmp_path_factory: pytest.TempPathFactory) -> Path:
    home = tmp_path_factory.mktemp("home")
    mp = pytest.MonkeyPatch()
    mp.setenv("ASSAY_HOME", str(home))
    lines: list[str] = []
    assert run_install(["opengrep"], with_images=False, force=False, say=lines.append) == 0, lines
    mp.undo()
    return home


def run_on(root: Path, work: Path, harden: bool):
    work.mkdir(exist_ok=True)
    ctx = ToolContext(
        root,
        False,
        False,
        False,
        False,
        run_binary,
        Redactor(),
        work,
        harden_tool_config=harden,
        opengrep_ignore_off=harden and opengrep.ignore_flag_allowed(run_binary),
    )
    return opengrep.run(ctx)


def test_the_pin_is_the_installed_version_and_finds_the_rule(
    installed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(installed))
    root = tmp_path / "t"
    shutil.copytree(FIX, root)
    run = run_on(root, tmp_path / "w", False)
    assert run.status == "ran" and run.version == load_manifest().tools["opengrep"]["version"]
    found = {(f.rule_id, f.location["path"], f.location["line"]) for f in run.findings}
    assert (SHELL, "app.py", 6) in found
    assert not any(path == "ignored.py" for _r, path, _l in found)  # `.semgrepignore` honoured
    assert not any(line == 14 for _r, _p, line in found)  # `# nosemgrep` honoured


def test_a_head_ignore_file_and_comment_cannot_hide_findings(
    installed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ASSAY_HOME", str(installed))
    root = tmp_path / "t"
    shutil.copytree(FIX, root)
    run = run_on(root, tmp_path / "w", True)
    found = {(f.rule_id, f.location["path"], f.location["line"]) for f in run.findings}
    assert (SHELL, "ignored.py", 5) in found  # hidden by `.semgrepignore` otherwise
    assert (SHELL, "app.py", 14) in found  # hidden by `# nosemgrep` otherwise
