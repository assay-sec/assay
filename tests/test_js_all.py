"""Every file of `tests/js/` runs whole. The other tests start Node with a name pattern, and a Node
test that no pattern matches is left out without an error: 17 were."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.js_support import JS_DIR, run_node

# These read data a pytest test writes first; that file selects them by name.
NEEDS_DATA = {
    "report_evidence.test.mjs": "test_evidence_report.py",
    "report_page.test.mjs": "test_ci_report_formats.py",
}
FILES = sorted(p.name for p in JS_DIR.glob("*.test.mjs"))


@pytest.mark.parametrize("name", [f for f in FILES if f not in NEEDS_DATA])
def test_the_whole_file_passes_in_node(name: str) -> None:
    run_node(name, ".")


def test_every_test_of_a_file_that_needs_data_is_selected_by_its_owner() -> None:
    reads_data = {f for f in FILES if "ASSAY_REPORT_CASES" in (JS_DIR / f).read_text("utf-8")}
    assert reads_data == set(NEEDS_DATA)
    for name, owner in NEEDS_DATA.items():
        source = (Path(__file__).parent / owner).read_text(encoding="utf-8")
        patterns = re.findall(rf'run_node\("{re.escape(name)}", "([^"]+)"\)', source)
        script = (JS_DIR / name).read_text(encoding="utf-8")
        titles = re.findall(r"^test\('((?:[^'\\]|\\.)+)'", script, re.MULTILINE)
        assert titles and len(titles) == len(
            re.findall(r"^\s*(?:test|it)\b[.\w]*\(", script, re.MULTILINE)
        )
        assert [t for t in titles if not any(re.search(x, t) for x in patterns)] == [], name
