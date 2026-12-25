"""Run the Node tests of `tests/js/` from pytest. Node is optional: without it the test is skipped
(the browser then covers the page)."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

JS_DIR = Path(__file__).parent / "js"


def run_node(file: str, pattern: str) -> None:
    """Run the tests of `tests/js/<file>` whose name matches `pattern` and require at least one."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    done = subprocess.run(
        [
            node,
            "--test",
            "--test-reporter=tap",
            f"--test-name-pattern={pattern}",
            str(JS_DIR / file),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    passed = re.search(r"^# pass (\d+)", done.stdout, re.MULTILINE)
    failed = re.search(r"^# fail (\d+)", done.stdout, re.MULTILINE)
    assert done.returncode == 0, done.stdout + done.stderr
    assert passed is not None and int(passed.group(1)) >= 1, f"no test matched {pattern!r}"
    assert failed is not None and int(failed.group(1)) == 0, done.stdout


# AD-124: the one static script that may write a link, and the two lines it may write (the
# anchor and its href). The guards that scan every static script remove exactly these lines first,
# so any other write still fails.
OFFICIAL_LINK_FILE = "official-link.js"
ALLOWED_HREF_WRITE = "  a.href = link.url; // ALLOWED_HREF_WRITE\n"
ALLOWED_ANCHOR = "  const a = document.createElement('a'); // ALLOWED_ANCHOR\n"


def scannable(name: str, text: str) -> str:
    """The text a pattern scan reads: the allowed link write is removed from its one file."""
    if name != OFFICIAL_LINK_FILE:
        return text
    return text.replace(ALLOWED_HREF_WRITE, "").replace(ALLOWED_ANCHOR, "")
