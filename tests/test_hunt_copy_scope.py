"""The hunt copies the repository the scan looked at, not the whole folder (AD-417), and says what
it does while the session opens. Fake Docker; no network."""

from __future__ import annotations

import json
import os
import tarfile
from pathlib import Path
from typing import Any

import pytest

from assay.hunt import repo_copy
from assay.output import run_dir_for
from tests import test_h1_hunt_session as h1
from tests.test_h1_hunt_session import HuntDocker, deps_for, hunt

scan = h1.scan  # the finished-scan fixture


def make_repo(root: Path) -> Path:
    for rel in (
        "app.js",
        "lib/util.js",
        ".claude/worktrees/w1/app.js",
        ".claude/worktrees/w1/big.txt",
        ".claude/settings.json",
        ".assay/runs/r1/findings.json",
        "docs/readme.md",
    ):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x" * 100)
    return root


def names_of(tar: Path) -> set[str]:
    with tarfile.open(tar) as tf:
        return set(tf.getnames())


def build(repo: Path, document: dict[str, Any] | None, tmp: Path) -> tuple[set[str], Any]:
    tar = tmp / "r.tar"
    stats = repo_copy.build_tar(repo, repo_copy.scope_of(document), tar)
    return names_of(tar), stats


def test_default_scope_leaves_out_worktrees_and_assay_dir(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    names, stats = build(repo, None, tmp_path)
    assert {"app.js", "lib/util.js", ".claude/settings.json", "docs/readme.md"} <= names
    assert not any(n.startswith((".claude/worktrees", ".assay")) for n in names)
    assert (stats.files, stats.bytes) == (4, 400)
    assert stats.left == {"worktrees": None, ".assay": None}  # named, never walked
    assert repo_copy.describe(stats) == (
        "copying repo into the box: 400 B, 4 files (left out by scope: worktrees, .assay)"
    )


def test_the_scan_count_of_a_preset_is_reported(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    doc = {"scope": {"skipped": [{"preset": "worktrees", "files": 536822}]}}
    _, stats = build(repo, doc, tmp_path)
    assert repo_copy.describe(stats).endswith(
        "(left out by scope: worktrees (536,822 files), .assay)"
    )


def test_scan_worktrees_brings_them_back_but_assay_stays_out(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    doc = {"scope": {"include": ["**"], "exclude": [], "skipped": [], "git_ignored": "skip"}}
    names, stats = build(repo, doc, tmp_path)
    assert ".claude/worktrees/w1/big.txt" in names
    assert not any(n.startswith(".assay") for n in names)
    assert list(stats.left) == [".assay"]


def test_presets_and_excludes_of_the_scan_apply(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    doc = {
        "scope": {
            "exclude": ["lib/"],
            "skipped": [{"preset": "docs", "globs": ["docs/", "*.md"], "files": 1}],
        }
    }
    names, stats = build(repo, doc, tmp_path)
    assert "lib/util.js" not in names and "docs/readme.md" not in names
    assert ".claude/worktrees/w1/app.js" in names  # not skipped by that scan
    assert set(stats.left) == {"docs", "exclude", ".assay"}


def test_git_ignored_files_are_still_copied(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    (repo / ".gitignore").write_text("secret.env\n")
    (repo / "secret.env").write_text("A=1")
    doc = {"scope": {"git_ignored": "skip", "ignored_skipped": 1, "skipped": []}}
    names, _ = build(repo, doc, tmp_path)
    assert "secret.env" in names


def test_symlinks_are_kept_as_links_and_never_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "passwd").write_text("root")
    repo = make_repo(tmp_path / "repo")
    os.symlink(outside, repo / "escape")  # a directory outside the repository
    os.symlink(outside / "passwd", repo / "lib" / "pw")  # a file outside
    os.symlink("app.js", repo / "alias.js")
    os.symlink(repo / ".claude" / "worktrees", repo / "wt-link")  # a link into a skipped folder
    names, _ = build(repo, None, tmp_path)
    assert {"escape", "lib/pw", "alias.js"} <= names
    assert not any(n.startswith("escape/") for n in names)
    assert "wt-link" in names  # the link itself is a file of the repo; its target is not copied
    with tarfile.open(tmp_path / "r.tar") as tf:
        assert tf.getmember("escape").issym() and tf.getmember("escape").linkname == str(outside)
        assert tf.getmember("alias.js").issym()
        assert all(m.uid == 0 for m in tf.getmembers())


def test_special_files_are_skipped(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    os.mkfifo(repo / "pipe")
    names, _ = build(repo, None, tmp_path)
    assert "pipe" not in names


class CopyDocker(HuntDocker):
    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.copied: set[str] | None = None
        self.helper_cmd: str | None = None

    def container(self, *args: str, timeout: float = 0.0):  # type: ignore[no-untyped-def]
        if args[0] == "cp" and args[2].endswith(":/tmp/repo.tar"):
            self.copied = names_of(Path(args[1]))
        if args[0] == "create" and "-c" in args and "--user" in args:
            self.helper_cmd = args[args.index("-c") + 1]
        return super().container(*args, timeout=timeout)


def hunter_lines(scan_path: Path) -> list[str]:
    log = run_dir_for(scan_path) / "logs" / "hunter.jsonl"
    out = []
    for raw in log.read_text().splitlines():
        rec = json.loads(raw)
        if rec.get("kind") == "note":
            out.append(next(v for k, v in rec.items() if k in ("line", "text", "message")))
    return out


def test_the_hunt_copies_only_the_scoped_repo_and_logs_each_phase(scan: Path) -> None:
    target = Path(json.loads(scan.read_text())["target"]["source"])
    make_repo(target)
    docker = CopyDocker()
    deps, _ = deps_for(docker)
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    assert docker.copied is not None
    assert "app.js" in docker.copied and "lib/util.js" in docker.copied
    assert not any(n.startswith((".claude/worktrees", ".assay")) for n in docker.copied)
    assert docker.helper_cmd == (
        "tar -xf /tmp/repo.tar -C /repo && rm -f /tmp/repo.tar && chmod -R a+rX /repo /run"
    )
    assert not any("repo.tar" in str(p) for p in Path(scan).parent.rglob("*"))
    lines = hunter_lines(scan)
    wanted = [
        "starting the target",
        "target ready",
        "login: none configured",
        "starting the recorder",
        "starting the deny proxy",
        "copying repo into the box:",
        "attack box ready",
    ]
    at = [next(i for i, ln in enumerate(lines) if ln.startswith(w)) for w in wanted]
    assert at == sorted(at)
    copy_line = lines[at[5]]
    assert "left out by scope:" in copy_line and "worktrees" in copy_line


def test_a_failed_copy_keeps_the_old_message(scan: Path) -> None:
    class Failing(CopyDocker):
        def container(self, *args: str, timeout: float = 0.0):  # type: ignore[no-untyped-def]
            if args[0] == "cp" and args[2].endswith(":/tmp/repo.tar"):
                from assay.runner import Outcome

                return Outcome(1, "", "no space left")
            return super().container(*args, timeout=timeout)

    deps, _ = deps_for(Failing())
    code, _, _ = hunt(scan, deps)
    ledger_doc = json.loads(scan.read_text())
    reasons = json.dumps(ledger_doc["coverage"])
    assert "cannot copy the repository into the box" in reasons
    assert code == 3  # the session did not open: the hunter ledger is failed


def test_progress_lines_go_through_the_redactor(tmp_path: Path) -> None:
    from assay import runlog
    from assay.redact import Redactor

    red = Redactor(["sekrit-value-123"])
    with runlog.session(tmp_path, "hunt", red):
        runlog.emit("hunter", "copying repo sekrit-value-123", kind="note")
    text = (tmp_path / "logs" / "hunter.jsonl").read_text()
    assert "sekrit-value-123" not in text


@pytest.mark.parametrize(
    "n,txt", [(999, "999 B"), (812_000_000, "812 MB"), (6_200_000_000, "6.2 GB")]
)
def test_human_bytes(n: int, txt: str) -> None:
    assert repo_copy.human_bytes(n) == txt
