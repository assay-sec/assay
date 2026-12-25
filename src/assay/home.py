"""`~/.assay/` (global-config door 1): where it is, its permissions, and private writes.

The root is `$ASSAY_HOME` or `~/.assay`. It is `0700` on every run and files written there are
`0600`. Nothing here reads configuration; see `assay.globalconfig`."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

HOME_ENV = "ASSAY_HOME"
CACHE_ENV = "ASSAY_CACHE_DIR"
DIR_MODE = 0o700
FILE_MODE = 0o600


def assay_home() -> Path:
    base = os.environ.get(HOME_ENV)
    return Path(base).expanduser() if base else Path.home() / ".assay"


def cache_root() -> Path:
    """AD-090: `$ASSAY_CACHE_DIR` wins, else `<home>/cache`."""
    base = os.environ.get(CACHE_ENV)
    return Path(base).expanduser() if base else assay_home() / "cache"


_REPAIRED: dict[Path, int] = {}


def repaired_from(home: Path) -> int | None:
    """The mode `home` had before this process put it back to `0700`, or None if it was fine.
    `assay doctor` reports it, because the repair happens at start-up, before the command runs."""
    return _REPAIRED.get(home)


def ensure_home(home: Path | None = None) -> Path:
    """Create the root `0700` and put it back to `0700` if it drifted. A root that cannot be
    created or changed (read-only image) is left alone: the commands that need it say so."""
    home = home or assay_home()
    try:
        home.mkdir(parents=True, exist_ok=True)
        mode = stat.S_IMODE(home.stat().st_mode)
        if mode != DIR_MODE:
            home.chmod(DIR_MODE)
            if mode & 0o077:
                _REPAIRED[home] = mode
    except OSError:
        pass
    return home


STATE_DIR = ".assay"  # beside the code of a scanned repository


class LinkedPath(OSError):
    """A symbolic link where Assay writes. A command turns it into a usage error (exit 2)."""


def refuse_links(*paths: Path) -> None:
    """`LinkedPath` when one of `paths` is a symbolic link: a scanned repository can commit one
    (`.assay`, `.assay/runs`) to send what Assay writes to a folder outside it."""
    for path in paths:
        if path.is_symlink():
            raise LinkedPath(f"{path} is a symbolic link, and Assay does not write through one")


def refuse_linked_run(findings: Path) -> None:
    """`LinkedPath` when a file beside `findings`, a run of a `.assay` folder, would land outside
    that folder: `.assay`, `runs` or the run itself is a link. `latest` stays inside and is fine."""
    state = next((p for p in findings.absolute().parents if p.name == STATE_DIR), None)
    if state is None:
        return
    if not findings.parent.resolve().is_relative_to(state.parent.resolve() / STATE_DIR):
        raise LinkedPath(f"{findings.parent} is a link to a folder outside {state.parent}")


def write_private(path: Path, text: str) -> None:
    """Write `text` to `path` with mode `0600`, atomically, creating parents."""
    write_private_bytes(path, text.encode("utf-8"))


def write_private_bytes(path: Path, data: bytes) -> None:
    """`write_private` for bytes. The temporary file has a name of its own (`mkstemp`: created
    exclusively, mode `0600`, never followed through a link), so two writers of one path never
    share it; the last `os.replace` wins whole."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def permission_warning(home: Path) -> str | None:
    """Criterion 31: a warning when group or others have any access to the root."""
    try:
        mode = stat.S_IMODE(home.stat().st_mode)
    except OSError:
        return None
    if mode & 0o077:
        return f"{home} has mode {mode:04o}: group or others can read it; run chmod 700 {home}"
    return None
