"""finding-evidence: the Node tests of the evidence cards, and the static guards on their files."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from assay.web.app import STATIC_FILES
from tests.js_support import run_node

STATIC = Path(__file__).parent.parent / "src" / "assay" / "web" / "static"


def test_evidence_rules_and_card_in_node() -> None:
    run_node("evidence.test.mjs", "evidence")


@pytest.mark.parametrize("name", ["evidence-model.js", "evidence-card.js"])
def test_evidence_files_are_served_and_write_no_html(name: str) -> None:
    assert name in STATIC_FILES
    source = (STATIC / name).read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", ".href", ".src"):
        assert bad not in source, bad
    assert not re.search(r"\.style\s*=|setAttribute\(\s*['\"](href|src|style|on)", source)
