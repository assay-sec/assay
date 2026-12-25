"""What the run history keeps (S3, criteria 41-51; door 6). Pure planning plus one `delete`.

A trigger creates runs by itself, so the history needs an owner: `plan` decides, `delete` removes
whole `.assay/runs/<id>/` folders and nothing else. Never deleted, even with `--yes`: the run
`.assay/latest` points to, a run in progress, and the newest base (criterion 10)."""

from __future__ import annotations

import shutil
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from assay.config import RetentionConfig, UsageError
from assay.output import LATEST
from assay.runlog import in_progress_safe, logs_dir_of
from assay.runs import RUN_ID_RE, is_scoped, read_document, runs_dir, trigger_of
from assay.triggers.baseline import pick_baseline

SCOPED, SCHEDULED, MANUAL = "scoped", "scheduled", "manual"


@dataclass
class Run:
    id: str
    family: str
    finished: datetime | None
    bytes: int


@dataclass
class PrunePlan:
    delete: list[Run] = field(default_factory=list)
    protected: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    kept: int = 0

    @property
    def bytes(self) -> int:
        return sum(r.bytes for r in self.delete)


def family_of(kind: str | None, scoped: bool) -> str:
    if scoped:
        return SCOPED
    return SCHEDULED if kind == "schedule" else MANUAL


def retention_for(cfg: object | None) -> RetentionConfig:
    return getattr(cfg, "retention", None) or RetentionConfig()


def _size(folder: Path) -> int:
    total = 0
    for p in folder.rglob("*"):
        try:
            if not p.is_symlink() and p.is_file():
                total += p.stat().st_size
        except OSError:
            continue
    return total


def _id_time(run_id: str) -> datetime | None:
    try:
        return datetime.strptime(run_id[:20], "%Y-%m-%dT%H-%M-%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _finished(doc: dict[str, Any], run_id: str) -> datetime | None:
    raw = (doc.get("run") or {}).get("finished_at")
    if isinstance(raw, str):
        try:
            when = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return when if when.tzinfo else when.replace(tzinfo=UTC)
        except ValueError:
            pass
    return _id_time(run_id)


def _real_runs(repo: Path) -> tuple[list[Run], list[str]]:
    """Run folders that are real directories directly under `runs/`, newest first, and the
    entries that look like runs but are links or files (listed, never touched)."""
    base = runs_dir(repo)
    runs: list[Run] = []
    skipped: list[str] = []
    if not base.is_dir():
        return runs, skipped
    for entry in sorted(base.iterdir(), key=lambda p: p.name, reverse=True):
        if not RUN_ID_RE.fullmatch(entry.name):
            continue
        if entry.is_symlink() or not entry.is_dir():
            skipped.append(entry.name)
            continue
        findings = entry / "findings.json"
        if findings.is_symlink() or not findings.is_file():
            continue  # unfinished: its scan may still own it
        try:
            doc = read_document(findings)
        except UsageError:
            continue
        kind = trigger_of(doc).get("kind")
        runs.append(Run(entry.name, family_of(kind, is_scoped(doc)), _finished(doc, entry.name), 0))
    return runs, skipped


def _protected_ids(repo: Path) -> set[str]:
    out: set[str] = set()
    latest = repo / ".assay" / LATEST
    if latest.is_symlink():
        out.add(latest.resolve().name)
    base = runs_dir(repo)
    if base.is_dir():
        for entry in base.iterdir():
            real = RUN_ID_RE.fullmatch(entry.name) and not entry.is_symlink() and entry.is_dir()
            if real and in_progress_safe(logs_dir_of(entry / "findings.run")) is not None:
                out.add(entry.name)
    base_run = pick_baseline(repo)
    if base_run is not None:
        out.add(base_run.id)
    return out


def plan(
    repo: Path,
    *,
    keep: int | None = None,
    older_than: int | None = None,
    scoped_only: bool = False,
    cfg: object | None = None,
    now: datetime | None = None,
    families: Iterable[str] | None = None,
) -> PrunePlan:
    """Which runs a prune removes. With `--keep`/`--older-than` the pool is every run (or only
    the scoped ones with `scoped_only`); otherwise each trigger family keeps `retention.<family>`
    newest runs and manual runs are never touched."""
    now = now or datetime.now(UTC)
    runs, skipped = _real_runs(repo)
    protected = _protected_ids(repo)
    result = PrunePlan(skipped=skipped)
    chosen: list[Run] = []
    if keep is not None or older_than is not None:
        pool = [r for r in runs if r.family == SCOPED] if scoped_only else list(runs)
        beyond = pool[keep:] if keep is not None else []
        old = (
            [r for r in pool if r.finished and now - r.finished > timedelta(days=older_than)]
            if older_than is not None
            else []
        )
        chosen = [r for r in pool if r in beyond or r in old]
    else:
        limits = retention_for(cfg)
        wanted = set(families) if families is not None else {SCOPED, SCHEDULED}
        for family, limit in ((SCOPED, limits.scoped), (SCHEDULED, limits.scheduled)):
            if family in wanted and limit is not None:
                chosen += [r for r in runs if r.family == family][limit:]
    for run in chosen:
        if run.id in protected:
            result.protected.append(run.id)
        else:
            run.bytes = _size(runs_dir(repo) / run.id)
            result.delete.append(run)
    result.kept = len(runs) - len(result.delete)
    return result


def delete(repo: Path, planned: PrunePlan) -> tuple[list[str], list[str]]:
    """Remove the planned folders; `(deleted, failed)`. Each is re-checked: a real directory
    directly under `runs/`, never a link, named like a run."""
    base = runs_dir(repo)
    deleted: list[str] = []
    failed: list[str] = []
    for run in planned.delete:
        folder = base / run.id
        try:
            if (
                not RUN_ID_RE.fullmatch(run.id)
                or folder.is_symlink()
                or base.is_symlink()
                or base.parent.is_symlink()
                or not folder.is_dir()
                or folder.resolve().parent != base.resolve()
            ):
                failed.append(run.id)
                continue
            shutil.rmtree(folder)
            deleted.append(run.id)
        except OSError:
            failed.append(run.id)
    return deleted, failed


def auto_prune(repo: Path, family: str, cfg: object | None) -> int:
    """The retention a trigger applies after its own run (criterion 48), inside the trigger
    lock. `null` in the config means never. Failures are swallowed: a prune never fails a scan."""
    try:
        planned = plan(repo, cfg=cfg, families=[family])
        deleted, _ = delete(repo, planned)
    except OSError:
        return 0
    return len(deleted)


def human_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"  # pragma: no cover
