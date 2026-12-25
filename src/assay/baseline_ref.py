"""`assay scan --baseline-ref REF`: the baseline made here instead of by the pipeline. The commit a
pull request started from (the merge base of REF and HEAD) is checked out in a temporary folder,
scanned with the same options, and becomes the baseline of the real scan.

The folder is a new repository that borrows the target's objects (`objects/info/alternates`), not a
`git clone`: nothing of the target's git config crosses (AD-273), and no upload-pack runs, which
refuses a `.git` owned by another user, the normal case of a mounted CI workspace."""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import shutil
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from assay.checkout import CLONE_TIMEOUT_S, git_info, remove_tree, set_writable
from assay.config import ScanOptions, UsageError
from assay.config_trust import config_inside
from assay.findings_io import write_document
from assay.gate import EXIT_USAGE, Baseline
from assay.git_safety import GIT, GitDirError, clean_source, config_findings, git_dirs
from assay.redact import Redactor
from assay.runner import Runner
from assay.runs import read_document

HISTORY_HINT = "the checkout needs the history of both (fetch-depth: 0 in actions/checkout)"
# base commit found, the options of its scan -> exit code and what it printed on stderr
ScanBase = Callable[[ScanOptions], tuple[int, str]]


def _git(runner: Runner, repo: Path, *args: str) -> tuple[int, str, str]:
    done = runner([*GIT, "-C", str(repo), *args], timeout=60)
    return done.rc, done.stdout.strip(), done.stderr.strip()


def base_commit(target: Path, ref: str, runner: Runner) -> str:
    """The commit the change started from. `ref` is a commit, a branch or a branch of `origin`."""
    if not ref or ref.startswith("-") or not ref.isprintable() or " " in ref:
        raise UsageError(f"invalid --baseline-ref {ref!r}")
    is_git, head = git_info(target, runner)
    if not is_git or head is None:
        raise UsageError(
            f"--baseline-ref needs a git checkout that this user may read: {target} is not the "
            "top of one, or git refuses its owner (see safe.directory)"
        )
    # In the clean git directory: in a partial clone a missing commit makes git fetch it, and the
    # target's own config names the program that fetches (`core.sshCommand`).
    try:
        with (
            tempfile.TemporaryDirectory(prefix="assay-base-ref-") as tmp,
            clean_source(target, Path(tmp), "git", runner) as clean,
        ):
            for name in (ref, f"origin/{ref}"):
                rc, commit, _ = _git(
                    runner, clean, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}"
                )
                if rc == 0 and commit:
                    break
            else:
                raise UsageError(f"--baseline-ref {ref!r} is not in this checkout: {HISTORY_HINT}")
            rc, base, _ = _git(runner, clean, "merge-base", commit, "HEAD")
    except GitDirError as exc:
        raise UsageError(f"--baseline-ref: {exc}") from exc
    if rc != 0 or not base:
        raise UsageError(f"--baseline-ref {ref!r} and HEAD share no commit: {HISTORY_HINT}")
    return base.splitlines()[0]


@contextlib.contextmanager
def base_tree(target: Path, commit: str, runner: Runner) -> Iterator[Path]:
    """`commit` checked out read-only in a temporary folder, removed when the block ends."""
    try:
        dirs = git_dirs(target)
    except GitDirError as exc:
        raise UsageError(f"--baseline-ref: {exc}") from exc
    work = Path(tempfile.mkdtemp(prefix="assay-base-"))
    try:
        repo = work / "repo"
        fmt = ["--object-format=sha256"] if len(commit) == 64 else []
        # no template: a user's own template folder could carry a post-checkout hook
        steps = [["init", "--quiet", "--template=", *fmt, str(repo)]]
        steps.append(["-C", str(repo), "checkout", "--quiet", "--detach", commit])
        for index, args in enumerate(steps):
            done = runner(
                [*GIT, *args], timeout=CLONE_TIMEOUT_S, extra_env={"GIT_LFS_SKIP_SMUDGE": "1"}
            )
            if done.rc != 0:
                why = (done.stderr.strip().splitlines() or ["git failed"])[-1]
                raise UsageError(f"cannot check out the base commit {commit[:12]}: {why}")
            if index == 0:
                info = repo / ".git" / "objects" / "info"
                info.mkdir(parents=True, exist_ok=True)
                (info / "alternates").write_text(
                    f"{(dirs.common / 'objects').resolve()}\n", encoding="utf-8"
                )
                shallow = dirs.common / "shallow"
                if shallow.is_file() and not shallow.is_symlink():
                    shutil.copyfile(shallow, repo / ".git" / "shallow")
        set_writable(repo, False)
        yield repo
    finally:
        remove_tree(work)


def base_options(opts: ScanOptions, target: Path, tree: Path, out: Path) -> ScanOptions:
    """The options of the base scan: those of the real one, on the base tree, with nothing written
    beside `out`. A `--config` inside the target is read from the base commit, and the target is
    started only when the real scan starts it too: a tool that ran on one side only cannot be
    compared (its findings would count as new, or as not re-checked). The repository's own ignore
    files are off here too, as in any scan with a baseline."""
    config = opts.config
    inside = config is None or config_inside(config, target)
    if config is not None and config.resolve().is_relative_to(target):
        config = tree / config.resolve().relative_to(target)
        config = config if config.is_file() else None
    return dataclasses.replace(
        copy.deepcopy(opts),
        target=str(tree),
        out=out,
        sarif=None,
        rdjson=None,
        baseline=None,
        harden_tool_config=not opts.trust_repo_tool_config,
        config=config,
        incremental=False,
        no_registry=True,
        keep_target_images=False,
        static_only=opts.static_only or (inside and not opts.trust_repo_recipe),
    )


def _add_git_config(document: dict[str, Any], target: Path, runner: Runner) -> None:
    """`.git/config` belongs to the checkout, not to a commit: what CI wrote there (the credential
    include of actions/checkout, the include of GitLab Runner) is on both sides of the comparison.
    The base tree has a clean config, so the target's finding is recorded in the base here."""
    ran = {c["tool"] for c in document["coverage"] if c["status"] == "ran"}
    tool = next((t for t in ("gitleaks", "trufflehog") if t in ran), None)
    if tool is None:  # the tools that report it did not run
        return
    known = {f["id"] for f in document["findings"]}
    for finding in config_findings(target, runner, tool, Redactor()):
        if finding.id not in known:
            document["findings"].append(finding.to_json())


def scan_base(
    opts: ScanOptions, ref: str, runner: Runner, scan: ScanBase, keep: Path | None = None
) -> Baseline:
    """Scan the base commit and return it as the baseline; `keep` receives its findings.json. Its
    gate result means nothing here (the base may fail it) and an incomplete scan is reported by the
    real run as `baseline incomplete`; only a usage error stops."""
    target = Path(opts.target).expanduser()
    if not target.is_dir():
        raise UsageError("--baseline-ref needs a local folder, not a git URL")
    target = target.resolve()
    commit = base_commit(target, ref, runner)
    with (
        base_tree(target, commit, runner) as tree,
        tempfile.TemporaryDirectory(prefix="assay-base-out-") as tmp,
    ):
        out = Path(tmp) / "findings.json"
        code, err = scan(base_options(opts, target, tree, out))
        if code == EXIT_USAGE or not out.is_file():
            why = (err.strip().splitlines() or [f"exit {code}"])[-1]
            raise UsageError(f"the scan of the base commit {commit[:12]} failed: {why}")
        document = read_document(out)
        _add_git_config(document, target, runner)
        if keep is not None:
            try:
                write_document(keep, document)
            except OSError as exc:
                raise UsageError(f"cannot write {keep}: {exc.strerror or exc}") from exc
    return Baseline(commit[:12], document)
