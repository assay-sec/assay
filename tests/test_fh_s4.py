"""findings-history S4 (criterion 26): the docs describe the command and the decisions are kept."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_docs_describe_history() -> None:
    guide = (ROOT / "docs" / "getting-started.md").read_text(encoding="utf-8")
    start = guide.index("### How findings evolve over the runs: `assay history`")
    section = guide[start : start + 3000]
    for word in ("not re-checked", "advisory and read-only", "History", "`2`", "fixed"):
        assert word in section, word
    assert "`assay history`" in (ROOT / "docs" / "commands.md").read_text(encoding="utf-8")


def test_state_records_the_decisions() -> None:
    state = (ROOT / ".specs" / "STATE.md").read_text(encoding="utf-8")
    assert "| AD-168 |" in state and "| AD-169 |" in state
