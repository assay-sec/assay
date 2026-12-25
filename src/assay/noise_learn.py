"""Rebuilding the priors from the user's home (S4, AD-128): `~/.assay/suppressions/*.json` and
`~/.assay/noise/labels.json`, nothing else. No file inside a scanned repository is opened. It
only READS suppressions (`load_file`); it never writes one."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from assay import noise_labels
from assay.home import FILE_MODE, assay_home
from assay.noise import priors
from assay.noise_files import read_json, version_is
from assay.suppress import load_file

MAX_FILES = 200
MAX_BYTES = 1024 * 1024


def priors_path() -> Path:
    return assay_home() / "noise" / "priors.json"


def load_priors(path: Path | None = None) -> tuple[list[dict[str, Any]], str | None]:
    """The rules of the file and a warning when it could not be used (then no prior applies:
    fail closed). A missing file is no warning."""
    path = path or priors_path()
    data, warning = read_json(path, "priors", MAX_BYTES)
    if warning is not None or data is None:
        return [], warning
    if not version_is(data, priors.VERSION):
        return [], f"priors ignored: {path.name} has an unknown version"
    raw = data.get("rules")
    if not isinstance(raw, list):
        return [], f"priors ignored: {path.name} has no rules list"
    rules = [c for c in (priors.clean_rule(r) for r in raw[: priors.MAX_RULES]) if c]
    return rules, None


def write_priors(doc: Mapping[str, Any], path: Path | None = None) -> Path:
    path = path or priors_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return path


def reset_priors(path: Path | None = None) -> bool:
    """Delete the priors file; False when there was none."""
    path = path or priors_path()
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True


def home_suppressions() -> tuple[list[dict[str, Any]], list[str]]:
    """The validated entries of every suppression file in the home folder, and warnings. An
    unreadable file contributes nothing (fail closed)."""
    base = assay_home() / "suppressions"
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    if not base.is_dir():
        return entries, warnings
    for path in sorted(base.glob("*.json"))[:MAX_FILES]:
        if path.is_symlink() or not path.is_file():
            continue
        loaded = load_file(path)
        if loaded.fatal:
            warnings.append(f"{path.name} ignored: {loaded.fatal}")
            continue
        entries.extend(loaded.entries)
    return entries, warnings


def rebuild() -> tuple[dict[str, Any], list[str]]:
    """The new priors document (not yet written) and the warnings found on the way."""
    entries, warnings = home_suppressions()
    rows, warning = noise_labels.load()
    if warning:
        warnings.append(warning)
    return priors.count_marks(entries, rows), warnings
