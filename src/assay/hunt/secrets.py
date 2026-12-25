"""Secret masking for the hunt (AD-070). The scan's `Redactor` is per run and not persisted, so the
hunt re-derives the values it must never write: Gitleaks over the target's current files seeds the
hunt's `Redactor` at the start, and Gitleaks over the hunt directory catches whatever the agent
revealed, after which every hunt file is rewritten masked. Without the binary the hunt still runs
and the ledger says so."""

from __future__ import annotations

import tempfile
from pathlib import Path

from assay.redact import Redactor
from assay.runner import Runner
from assay.tools import gitleaks

LIMITED = "secret masking limited: gitleaks not installed"
FAILED = "secret masking limited: gitleaks failed"
TIMEOUT_S = 300.0


def _register_from(runner: Runner, path: Path, redactor: Redactor) -> str | None:
    """Run `gitleaks dir` on `path` and register every secret value; a note when it cannot."""
    with tempfile.TemporaryDirectory(prefix="assay-hunt-gl-") as tmp:
        report = Path(tmp) / "gitleaks.json"
        empty_ignore = Path(tmp) / "empty.gitleaksignore"
        empty_ignore.write_text("", encoding="utf-8")
        argv = [
            "gitleaks",
            "dir",
            str(path),
            "--no-banner",
            "--config",
            str(gitleaks.DEFAULT_RULES),
            "--gitleaks-ignore-path",
            str(empty_ignore),
            "--ignore-gitleaks-allow",
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--exit-code",
            str(gitleaks.LEAKS_RC),
        ]
        out = runner(argv, cwd=path, timeout=TIMEOUT_S)
        if out.missing:
            return LIMITED
        if out.rc not in (0, gitleaks.LEAKS_RC) or not report.exists():
            return FAILED
        try:
            gitleaks.register_secrets(
                report.read_text(encoding="utf-8", errors="replace"), redactor
            )
        except ValueError:
            return FAILED
    return None


def register_from(runner: Runner, path: Path, redactor: Redactor) -> str | None:
    """Gitleaks over `path`, every secret value registered; a note when it cannot run."""
    return _register_from(runner, path, redactor)


def seed(runner: Runner, repo: Path, redactor: Redactor) -> list[str]:
    """Hunt start: the secrets in the target's current files (what `/repo` shows the agent)."""
    note = _register_from(runner, repo, redactor)
    return [note] if note else []


def sweep(runner: Runner, hunt_dir: Path, redactor: Redactor) -> list[str]:
    """Hunt end: register what the hunt's own files reveal, then rewrite them all masked."""
    if not hunt_dir.is_dir():
        return []
    note = _register_from(runner, hunt_dir, redactor)
    for path in sorted(hunt_dir.rglob("*")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        masked = redactor.text(text)
        if masked != text:
            path.write_text(masked, encoding="utf-8")
    return [note] if note else []
