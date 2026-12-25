"""Every `Proof:` line of every feature's `checks.md` selects at least one test.

The older guards (`test_wr_fixpass`, `test_wux_fix`) each read one hard-coded feature, so the 60
dead selectors of live-logs went unseen. This one walks `.specs/features/*/checks.md`, so a new
feature is covered the day its checks file appears, and it evaluates the `-k` expression the way
pytest does (substring of the node id, with `and`, `or`, `not` and parentheses)."""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
FEATURES = ROOT / ".specs" / "features"
PROOF = re.compile(r"^Proof: `(?P<cmd>uv run pytest [^`]+)`", re.MULTILINE)
KEYWORDS = {"and", "or", "not"}


def proofs_of(checks: Path) -> list[tuple[str, str | None, str]]:
    """`(test file, -k expression or None, the command)` of every Proof line."""
    out = []
    for match in PROOF.finditer(checks.read_text(encoding="utf-8")):
        words = shlex.split(match.group("cmd"))
        files = [w for w in words if w.endswith(".py")]
        expr = words[words.index("-k") + 1] if "-k" in words else None
        out.append((files[0] if files else "", expr, match.group("cmd")))
    return out


def selects(expr: str, node_id: str) -> bool:
    """pytest's `-k` semantics: a name matches when it is a case-insensitive substring of the id."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expr)
    parts = []
    for token in tokens:
        if token in KEYWORDS or token in "()":
            parts.append(token)
        else:
            parts.append(repr(token.lower() in node_id))
    # only True, False, and, or, not and parentheses reach the eval
    return bool(eval(" ".join(parts), {"__builtins__": {}}, {}))


def collected(files: list[str]) -> dict[str, list[str]]:
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "-o",
            "addopts=",
            *files,
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=600,
    )
    ids: dict[str, list[str]] = {}
    for line in done.stdout.splitlines():
        if "::" in line:
            ids.setdefault(line.split("::", 1)[0], []).append(line.lower())
    return ids


def test_selector_semantics() -> None:
    node = "tests/test_x.py::test_alpha_beta[one]"
    assert selects("alpha", node) and selects("ALPHA or nope", node.lower())
    assert selects("alpha and beta", node) and not selects("alpha and gamma", node)
    assert selects("not gamma", node) and not selects("not alpha", node)
    assert selects("(gamma or beta) and alpha", node)
    assert not selects("gamma", node)


def test_every_proof_of_every_feature_selects_a_test() -> None:
    checks_files = sorted(FEATURES.glob("*/checks.md")) if FEATURES.is_dir() else []
    if not checks_files:
        pytest.skip("the planning record is not part of this checkout")
    per_feature = {c.parent.name: proofs_of(c) for c in checks_files}
    files = sorted({f for proofs in per_feature.values() for f, _, _ in proofs if f})
    ids = collected(files)
    dead = []
    for feature, proofs in per_feature.items():
        for file, expr, cmd in proofs:
            if not file or file not in ids:
                dead.append(f"{feature}: no such test file in {cmd}")
            elif expr is not None and not any(selects(expr, i) for i in ids[file]):
                dead.append(f"{feature}: selects nothing: {cmd}")
    assert dead == []
    assert sum(len(p) for p in per_feature.values()) >= 400
    assert "live-logs" in per_feature
