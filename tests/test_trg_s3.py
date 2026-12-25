"""triggers S3 (criteria 41-51): run retention and `assay runs prune`.

Runs are seeded as folders under a temporary repository; nothing touches a real `.assay/`."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.config import RetentionConfig
from assay.globalconfig import parse_global
from assay.triggers import retention
from tests.test_trg_s1 import Hook, commit, make_repo, seed_run, write_global

SCOPED = {"trigger": {"kind": "hook-pre-push", "scoped": True}}
SCHEDULE = {"trigger": {"kind": "schedule", "scoped": False}}


def rid(n: int, *, day: int = 1) -> str:
    """Run ids that sort by `n`."""
    return f"2026-01-{day:02d}T00-00-{n:02d}Z"


def seeded(tmp_path: Path, spec: list[tuple[str, dict]]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for run_id, extra in spec:
        seed_run(repo, run_id, [], **extra)
    return repo


def prune(repo: Path, *args: str):
    return CliRunner().invoke(app, ["runs", "prune", "--repo", str(repo), *args])


def names(repo: Path) -> list[str]:
    return sorted(p.name for p in (repo / ".assay" / "runs").iterdir())


# -- criterion 41: a dry run ---


def test_prune_without_yes_lists_what_it_would_delete_and_deletes_nothing(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(n), {}) for n in range(1, 9)])
    before = names(repo)
    res = prune(repo, "--keep", "5")
    assert res.exit_code == 0
    assert "would delete 3 runs," in res.output
    for n in (1, 2, 3):
        assert f"would delete: {rid(n)}" in res.output
    assert names(repo) == before


# -- criterion 42: what is never deleted ---


def test_prune_never_deletes_latest_an_in_progress_run_or_the_newest_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # oldest is `latest`; the second oldest is in progress; the newest unscoped is the base
    spec = [(rid(1), {}), (rid(2), {}), (rid(3), SCOPED), (rid(4), {}), (rid(5), SCOPED)]
    repo = seeded(tmp_path, spec)
    os.symlink(Path("runs") / rid(1), repo / ".assay" / "latest")
    real = retention.in_progress_safe
    monkeypatch.setattr(
        retention,
        "in_progress_safe",
        lambda d: {"state": "running"} if rid(2) in str(d) else real(d),
    )
    res = retention.plan(repo, keep=1)
    assert sorted(r.id for r in res.delete) == [rid(3)]
    assert sorted(res.protected) == [rid(1), rid(2), rid(4)]


def test_yes_does_not_lift_the_protection(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(1), {}), (rid(2), {})])
    os.symlink(Path("runs") / rid(1), repo / ".assay" / "latest")
    res = prune(repo, "--keep", "1", "--yes")
    assert res.exit_code == 0
    assert names(repo) == [rid(1), rid(2)]  # latest and the newest base survive
    assert (repo / ".assay" / "latest").resolve().is_dir()


# -- criterion 43: --keep and --older-than ---


def test_keep_deletes_the_oldest_beyond_n_and_older_than_deletes_by_age(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(n), {}) for n in range(1, 9)])
    planned = retention.plan(repo, keep=5)
    assert [r.id for r in planned.delete] == [rid(3), rid(2), rid(1)]

    now = datetime(2026, 3, 1, tzinfo=UTC)
    old = (now - timedelta(days=40)).isoformat()
    fresh = (now - timedelta(days=2)).isoformat()
    repo2 = tmp_path / "second"
    repo2.mkdir()
    seed_run(repo2, rid(1), [], finished_at=old)
    seed_run(repo2, rid(2), [], finished_at=old)
    seed_run(repo2, rid(3), [], finished_at=fresh)
    seed_run(repo2, rid(4), [], finished_at=fresh)
    by_age = retention.plan(repo2, older_than=30, now=now)
    assert sorted(r.id for r in by_age.delete) == [rid(1), rid(2)]
    both = retention.plan(repo2, keep=3, older_than=30, now=now)  # either condition
    assert sorted(r.id for r in both.delete) == [rid(1), rid(2)]


# -- criterion 44: --scoped-only ---


def test_scoped_only_leaves_manual_and_scheduled_runs_alone(tmp_path: Path):
    spec = [(rid(1), {}), (rid(2), SCOPED), (rid(3), SCHEDULE), (rid(4), SCOPED), (rid(5), SCOPED)]
    repo = seeded(tmp_path, spec)
    only = retention.plan(repo, keep=1, scoped_only=True)
    assert sorted(r.id for r in only.delete) == [rid(2), rid(4)]
    every = retention.plan(repo, keep=1)
    # without the flag manual runs are candidates too; rid(3) is the newest base, so protected
    assert sorted(r.id for r in every.delete) == [rid(1), rid(2), rid(4)]
    assert every.protected == [rid(3)]


# -- criterion 45: the configured defaults ---


def test_defaults_keep_20_scoped_and_30_scheduled_and_never_touch_manual_runs(tmp_path: Path):
    spec = [(rid(n, day=1), SCOPED) for n in range(1, 23)]
    spec += [(rid(n, day=2), SCHEDULE) for n in range(1, 33)]
    spec += [(rid(n, day=3), {}) for n in range(1, 6)]
    repo = seeded(tmp_path, spec)
    planned = retention.plan(repo)
    gone = {r.id for r in planned.delete}
    assert gone == {rid(1, day=1), rid(2, day=1), rid(1, day=2), rid(2, day=2)}


def test_configured_retention_wins_and_null_never_prunes(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(n), SCOPED) for n in range(1, 6)])
    cfg = parse_global({"retention": {"scoped": 2}}, Path("config.yaml"))
    assert len(retention.plan(repo, cfg=cfg).delete) == 3
    off = parse_global({"retention": {"scoped": None, "scheduled": None}}, Path("c.yaml"))
    assert retention.plan(repo, cfg=off).delete == []


# -- criterion 46: only real run folders ---


def test_a_symlinked_run_is_skipped_and_its_target_survives(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(1), SCOPED), (rid(2), SCOPED), (rid(3), SCOPED)])
    target = tmp_path / "target"
    target.mkdir()
    (target / "keep.txt").write_text("x")
    os.symlink(target, repo / ".assay" / "runs" / rid(9))
    (repo / ".assay" / "notes.json").write_text("{}")
    (repo / ".assay" / "runs" / "chat-1").mkdir()
    res = prune(repo, "--keep", "1", "--yes", "--json")
    out = json.loads(res.stdout)
    assert out["skipped"] == [rid(9)]
    assert (target / "keep.txt").exists()
    assert (repo / ".assay" / "notes.json").exists()
    assert (repo / ".assay" / "runs" / "chat-1").is_dir()
    assert (repo / ".assay" / "runs" / rid(9)).is_symlink()


# -- criterion 47: a folder that cannot be deleted ---


def test_a_folder_that_cannot_be_deleted_is_listed_failed_and_exits_1(tmp_path: Path):
    spec = [(rid(n), SCOPED) for n in range(1, 5)]
    repo = seeded(tmp_path, spec)
    locked = repo / ".assay" / "runs" / rid(1)
    locked.chmod(0o500)  # the folder's entries cannot be removed
    try:
        res = prune(repo, "--keep", "1", "--yes", "--json")
    finally:
        locked.chmod(0o700)
    if os.geteuid() == 0:
        pytest.skip("root ignores permissions")
    out = json.loads(res.stdout)
    assert res.exit_code == 1
    assert out["failed"] == [rid(1)]
    assert sorted(out["deleted"]) == [rid(2), rid(3)]
    assert (repo / ".assay" / "runs" / rid(1)).exists()


# -- criterion 48: hook run prunes inside the lock ---


def test_hook_run_prunes_the_oldest_scoped_runs_and_leaves_manual_ones(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "x = 1\n"})
    for n in range(1, 23):
        seed_run(repo, rid(n), [], **SCOPED)
    seed_run(repo, rid(1, day=2), [])  # manual
    write_global("retention:\n  scoped: 20\n")
    hook = Hook(tmp_path, repo)
    code, _, err = hook.run()
    assert code == 0
    assert "assay: pruned 3 old run(s)" in err  # 22 + the new one = 23, keep 20
    left = names(repo)
    assert rid(1) not in left and rid(2) not in left and rid(3) not in left
    assert rid(4) in left and rid(1, day=2) in left


def test_hook_run_does_not_prune_when_retention_is_null(tmp_path: Path):
    repo = make_repo(tmp_path)
    commit(repo, "first", {"a.py": "x = 1\n"})
    for n in range(1, 8):
        seed_run(repo, rid(n), [], **SCOPED)
    write_global("retention:\n  scoped: null\n")
    code, _, err = Hook(tmp_path, repo).run()
    assert code == 0 and "pruned" not in err
    assert len(names(repo)) == 8


# -- criterion 49: the config block ---


@pytest.mark.parametrize(
    ("block", "named"),
    [
        ({"scoped": 0}, "retention.scoped"),
        ({"scheduled": -1}, "retention.scheduled"),
        ({"weekly": 3}, "retention.weekly"),
    ],
)
def test_retention_refuses_zero_negative_and_unknown_keys(block: dict, named: str):
    from assay.config import UsageError

    with pytest.raises(UsageError) as exc:
        parse_global({"retention": block}, Path("config.yaml"))
    assert named in str(exc.value)


def test_retention_accepts_integers_and_null():
    cfg = parse_global({"retention": {"scoped": 5, "scheduled": None}}, Path("config.yaml"))
    assert cfg.retention == RetentionConfig(scoped=5, scheduled=None)


# -- criterion 50: --json ---


def test_json_prints_the_door_4_object_only(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(n), {}) for n in range(1, 5)])
    dry = json.loads(prune(repo, "--keep", "2", "--json").stdout)
    assert dry["dry_run"] is True and dry["deleted"] == [] and len(dry["would_delete"]) == 2
    assert set(dry) >= {"dry_run", "deleted", "kept", "protected", "failed"}
    done = json.loads(prune(repo, "--keep", "2", "--yes", "--json").stdout)
    assert done["dry_run"] is False and sorted(done["deleted"]) == [rid(1), rid(2)]
    assert done["kept"] == 2 and done["failed"] == []


def test_a_usage_error_exits_2(tmp_path: Path):
    repo = seeded(tmp_path, [(rid(1), {})])
    assert prune(repo, "--keep", "0").exit_code == 2
    assert prune(tmp_path / "missing").exit_code == 2


# -- criterion 51: the docs ---


def test_docs_cover_retention():
    text = (Path(__file__).parent.parent / "docs" / "integrations" / "triggers.md").read_text()
    for needle in ("assay runs prune", "--yes", "retention", "`latest`", "null", "20", "30"):
        assert needle in text, needle
    assert "findings.run" in text and "manual" in text
