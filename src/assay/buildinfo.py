"""Which build is running (audit U2): the package version, plus a commit only when a build step
baked `_build.json` next to the package. Nothing here runs a process or reads the user's cwd."""

from __future__ import annotations

import json
import re
from pathlib import Path

from assay import __version__

BUILD_FILE = Path(__file__).parent / "_build.json"
_COMMIT = re.compile(r"[0-9a-f]{7,40}")


def build_commit(path: Path | None = None) -> str | None:
    try:
        data = json.loads((path or BUILD_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    commit = data.get("commit") if isinstance(data, dict) else None
    return commit if isinstance(commit, str) and _COMMIT.fullmatch(commit) else None


def version_line(path: Path | None = None) -> str:
    commit = build_commit(path)
    return f"assay {__version__}" + (f" (commit {commit})" if commit else "")
