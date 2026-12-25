"""ci-ready: what `pip install assay-sec` and the image get is what the code imports. A module that
is only there because a development tool brings it (click, once) breaks the installed command."""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "assay"
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
MODULE_OF = {"pyyaml": "yaml", "sse-starlette": "sse_starlette"}
NOT_OURS = {"accesslib"}  # copied beside the access-probe agent and run in its own container


def modules(requirements: list[str]) -> set[str]:
    names = {re.split(r"[\[<>=!~; ]", r, maxsplit=1)[0].lower() for r in requirements}
    return {MODULE_OF.get(n, n.replace("-", "_")) for n in names}


CORE = modules(PROJECT["dependencies"])
EXTRAS = modules([r for name, rs in PROJECT["optional-dependencies"].items() for r in rs])


def imported() -> dict[str, set[str]]:
    """Third-party top-level module -> the files that import it, at any depth."""
    found: dict[str, set[str]] = {}
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top != "assay" and top not in sys.stdlib_module_names:
                    found.setdefault(top, set()).add(str(path.relative_to(SRC)))
    return found


def test_every_import_is_a_declared_dependency() -> None:
    undeclared = {m: sorted(f) for m, f in imported().items() if m not in CORE | EXTRAS | NOT_OURS}
    assert undeclared == {}


def test_the_image_installs_the_locked_versions() -> None:
    text = (ROOT / "docker" / "assay" / "Dockerfile").read_text(encoding="utf-8")
    assert "uv.lock" in text and "--frozen" in text and "--require-hashes" in text
