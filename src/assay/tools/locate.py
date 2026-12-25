"""Where a tool binary comes from (global-config criterion 26): `~/.assay/tools/bin/` first, then
`PATH`. `assay.runner.run_binary` resolves every bare tool name through here, and the scan puts
the answer in the ledger."""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Sequence
from pathlib import Path

from assay.home import assay_home

ORIGIN_ASSAY = "assay"
ORIGIN_PATH = "PATH"


def tools_dir() -> Path:
    return assay_home() / "tools"


def bin_dir() -> Path:
    return tools_dir() / "bin"


def _is_exec(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def locate(name: str, which: Callable[[str], str | None] = shutil.which) -> tuple[str, str] | None:
    """`(path, origin)` of the binary `name`: `assay` for `~/.assay/tools/bin/`, `PATH` for the
    shell's. None when neither has it."""
    candidate = bin_dir() / name
    if _is_exec(candidate):
        return str(candidate), ORIGIN_ASSAY
    found = which(name)
    return (found, ORIGIN_PATH) if found else None


def resolve_argv(argv: Sequence[str]) -> list[str]:
    """`argv` with a bare first word replaced by the binary in `~/.assay/tools/bin/` when it has
    one. A path, or a name only `PATH` has, is left alone."""
    out = list(argv)
    if out and os.sep not in out[0]:
        candidate = bin_dir() / out[0]
        if _is_exec(candidate):
            out[0] = str(candidate)
    return out


def binary_note(name: str, locator: Callable[[str], tuple[str, str] | None] = locate) -> str | None:
    """The ledger line for a tool that ran: which binary, and where it came from."""
    found = locator(name)
    return f"binary: {found[0]} (from {found[1]})" if found else None
