"""zizmor 1.32.0 for real (criterion 14). Opt-in: `uv run pytest -m real tests/test_zizmor_real.py`.

No network is needed: the tool runs with `--offline`."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from assay.installer import load_manifest
from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import zizmor
from assay.tools.base import ToolContext

pytestmark = pytest.mark.real

FIX = Path(__file__).parent / "fixtures" / "zizmor" / "repo"
CONFIG = "rules:\n  template-injection:\n    disable: true\n  unpinned-uses:\n    disable: true\n"


def run_on(root: Path, work: Path, harden: bool):
    work.mkdir(exist_ok=True)
    ctx = ToolContext(
        root, False, False, False, False, run_binary, Redactor(), work, harden_tool_config=harden
    )
    return zizmor.run(ctx)


def test_the_pin_is_the_installed_version(tmp_path: Path) -> None:
    run = run_on(_copy(tmp_path), tmp_path / "w", False)
    assert run.status == "ran" and run.version == load_manifest().tools["zizmor"]["version"]


def _copy(tmp_path: Path) -> Path:
    root = tmp_path / "t"
    shutil.copytree(FIX, root)
    return root


def test_a_head_config_and_ignore_comment_cannot_hide_findings(tmp_path: Path) -> None:
    root = _copy(tmp_path)
    (root / ".github" / "zizmor.yml").write_text(CONFIG, encoding="utf-8")
    honoring = run_on(root, tmp_path / "w1", False)
    hardened = run_on(root, tmp_path / "w2", True)
    assert honoring.status == hardened.status == "ran"
    rules = {f.rule_id for f in honoring.findings}
    assert "template-injection" not in rules and "unpinned-uses" not in rules
    # the hardened run reports what the config and the `# zizmor: ignore` comment hid
    hard = [(f.rule_id, f.location["path"], f.location["line"]) for f in hardened.findings]
    assert len(hardened.findings) == 12
    assert ("template-injection", ".github/workflows/ci.yml", 17) in hard
    assert ("unpinned-uses", ".github/workflows/ci.yml", 10) in hard
