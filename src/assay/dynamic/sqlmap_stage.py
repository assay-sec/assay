"""The sqlmap step of the dynamic stage (sqlmap-dast, AD-188). One container per target, on the
run's `--internal` network, from the image the attack box is built on; the sqlmap tree that
`assay install --tools sqlmap` verified is copied in with `docker cp`. The host runs only
`docker`. Everything that decides what runs or what a result means is in `assay.tools.sqlmap`
(pure); this module applies it and keeps the ledger honest: a target that was not tested to a
verdict is never counted as clean."""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay import runlog
from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.dynamic.login import Session
from assay.tools import sqlmap as sm
from assay.tools.base import ToolRun, failure_reason
from assay.tools.locate import tools_dir

PACKAGE_DIR = "/opt"  # a volume mounted read-only: /opt/sqlmap (the tree), PYTHONPATH=/opt
VOLUME_REQUEST = f"{PACKAGE_DIR}/assay-request.txt"  # the request file with the session header
# `/tmp` is a tmpfs (docker cp cannot write to it): the entry copies the request file there, the
# path the argv names (sm.REQUEST_PATH), then runs sqlmap's own main(). A one-line `python -c`
# cannot hold an `if`, so the copy is `exists(...) and copy(...)`.
ENTRY = (
    "import os, shutil, sys; "
    f"os.path.exists('{VOLUME_REQUEST}') and shutil.copy('{VOLUME_REQUEST}', '{sm.REQUEST_PATH}'); "
    "from sqlmap.sqlmap import main; sys.argv[0] = 'sqlmap'; sys.exit(main())"
)
TMPFS = "/tmp"  # noqa: S108 (inside the container)
LOCKDOWN = (
    "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--pids-limit", "256", "--memory", "1g", "--cpus", "1",
)  # fmt: skip
MIN_SLICE_S = 1.0


def find_tree(version: str) -> Path | None:
    """The sqlmap package that `assay install --tools sqlmap` put in `~/.assay/tools`. A sqlmap
    that only the PATH has is never used: it was not verified against the pinned hash."""
    root = tools_dir() / "sqlmap" / version
    for candidate in sorted(root.glob("lib/python*/site-packages/sqlmap")):
        if (candidate / "sqlmap.py").is_file():
            return candidate
    return None


@dataclass
class Tested:
    target: sm.Target
    outcome: str  # clean | injectable | incomplete | timeout | error | unreadable
    detail: str = ""
    requests: int | None = None
    version: str | None = None
    problems: tuple[str, ...] = ()  # seen during the run (the result still stands when found)


@dataclass
class Report:
    tested: list[Tested] = field(default_factory=list)
    skipped_cap: list[sm.Target] = field(default_factory=list)
    skipped_time: list[sm.Target] = field(default_factory=list)


def prepare(ops: DockerOps, run: ToolRun, tree: Path | None) -> None:
    """Before the internal network exists: the tree must be installed and the image local."""
    if run.status != "ran":
        return
    if tree is None:
        run.fail(
            "sqlmap is not installed (run: assay install --tools sqlmap); a sqlmap on the PATH "
            "is not used because it is not verified against the pinned hash"
        )
        return
    out = ops.pull(images.SQLMAP_IMAGE)
    if out.rc != 0:
        run.fail(f"cannot pull {images.SQLMAP_IMAGE}: " + failure_reason("docker", out))


def run_targets(
    ops: DockerOps,
    run: ToolRun,
    recipe: RunRecipe,
    network: str,
    run_id: str,
    zap_urls: str | None,
    session: Session | None,
    tree: Path | None,
    now: Callable[[], float],
    mask: Callable[[str], str] = lambda text: text,
    discovered: list[tuple[str, str]] | None = None,
) -> None:
    """Fills `run` (status, reason, notes, findings, artifacts, raw output). `discovered` are the
    (path, name) pairs of the `params` step (param-xss S2): tested after the ZAP-found ones."""
    if run.status != "ran":
        return
    cfg = recipe.sqlmap
    limits = sm.Limits(cfg.level, cfg.risk)
    run.notes.append(f"sqlmap: level {cfg.level} risk {cfg.risk}, detection only")
    run.notes.append(caps_note(cfg))
    run.notes.append("sqlmap: GET query parameters only; request bodies are not tested")
    if cfg.level == 1:
        run.notes.append(
            "sqlmap: level 1 is shallow: it did not find the Juice Shop search injection in the "
            "recorded run, level 2 (the default) does"
        )
    if zap_urls is None:
        run.fail("no endpoints: zap produced no URL list")
        return
    selection = sm.select_targets(zap_urls, recipe.base_url, cfg.max_targets, discovered)
    if selection.unsafe:
        run.notes.append(
            "sqlmap: parameters skipped, the name is not a plain parameter name: "
            + "; ".join(f"{path} ({name})" for path, name in selection.unsafe)
        )
    if not selection.targets and not selection.skipped:
        run.skip("no URL with a query parameter in the ZAP list (0 targets)")
        return
    if tree is None:
        run.fail("sqlmap is not installed (run: assay install --tools sqlmap)")
        return
    report = Report(skipped_cap=list(selection.skipped))
    start = now()
    raw: list[str] = []
    for index, target in enumerate(selection.targets):
        left = cfg.total_seconds - (now() - start)
        if left < MIN_SLICE_S:
            report.skipped_time = list(selection.targets[index:])
            break
        limit = min(float(cfg.target_seconds), left)
        item = _one(ops, recipe, network, f"assay-{run_id}-sqlmap-{index}", target, limits,
                    session, tree, limit, raw, mask, run)  # fmt: skip
        report.tested.append(item)
    run.raw_out = "\n".join(raw)
    _verdict(run, report, selection, cfg.max_targets)


def caps_note(cfg: Any) -> str:
    """FN-10 (dynamic-trust): the recipe's caps, so a low `max_targets` shows in the run."""
    return (
        f"sqlmap: caps max_targets {cfg.max_targets}, target_seconds {cfg.target_seconds}, "
        f"total_seconds {cfg.total_seconds}"
    )


def _one(
    ops: DockerOps,
    recipe: RunRecipe,
    network: str,
    name: str,
    target: sm.Target,
    limits: sm.Limits,
    session: Session | None,
    tree: Path,
    limit: float,
    raw: list[str],
    mask: Callable[[str], str],
    run: ToolRun,
) -> Tested:
    argv = sm.build_argv(target, limits, session=session is not None)
    try:
        sm.check_argv(argv, recipe.base_url, target_url=target.url)
    except sm.ArgvRefused as exc:
        return Tested(target, "error", f"argv refused: {exc}")
    runlog.emit("sqlmap", f"sqlmap {target.label()} started", event="start")
    tmp: Path | None = None
    loader = f"{name}-load"
    try:
        # `docker cp` cannot write into a read-only container, so the tree (and the request file)
        # go into a named volume through a created, never started container; the sqlmap container
        # then mounts it read-only. Its writable places are a small tmpfs at /tmp only.
        made = ops.volume_create(name)
        if made.rc != 0:
            return Tested(target, "error", "cannot create the volume: "
                          + failure_reason("docker", made))  # fmt: skip
        created = ops.container(
            "create", "--name", loader, "-v", f"{name}:{PACKAGE_DIR}", images.SQLMAP_IMAGE, "true",
            timeout=120,
        )  # fmt: skip
        if created.rc != 0:
            return Tested(target, "error", "cannot create the container: "
                          + failure_reason("docker", created))  # fmt: skip
        copied = ops.container("cp", str(tree), f"{loader}:{PACKAGE_DIR}/", timeout=300)
        if copied.rc != 0:
            return Tested(target, "error", "cannot copy sqlmap in: "
                          + failure_reason("docker", copied))  # fmt: skip
        if session is not None:
            tmp = Path(tempfile.mkdtemp(prefix="assay-sqlmap-"))
            os.chmod(tmp, 0o700)
            path = tmp / "assay-request.txt"
            # 0644 inside the private 0700 directory: the container runs as `nobody` and a copied
            # file keeps its mode; the directory is removed right after the copy
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "w") as fh:
                fh.write(sm.request_file(target, session.header))
            put = ops.container("cp", f"{tmp}/.", f"{loader}:{PACKAGE_DIR}", timeout=120)
            shutil.rmtree(tmp, ignore_errors=True)
            tmp = None
            if put.rc != 0:
                return Tested(target, "error", "cannot copy the request in: "
                              + failure_reason("docker", put))  # fmt: skip
        ops.container("rm", "-f", loader, timeout=120)
        created = ops.container(
            "create", "--name", name, "--network", network, *LOCKDOWN, "--read-only",
            "--tmpfs", f"{TMPFS}:rw,mode=1777,size=256m", "-v", f"{name}:{PACKAGE_DIR}:ro",
            "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", f"PYTHONPATH={PACKAGE_DIR}",
            images.SQLMAP_IMAGE, "python", "-c", ENTRY, *argv,
            timeout=120,
        )  # fmt: skip
        if created.rc != 0:
            return Tested(target, "error", "cannot create the container: "
                          + failure_reason("docker", created))  # fmt: skip
        with runlog.log_source("sqlmap"):
            out = ops.container("start", "-a", name, timeout=limit)
        raw.append(f"== {target.label()} ==\n" + mask(out.stdout + out.stderr))
        if out.timed_out:
            return Tested(target, "timeout", f"no verdict in {limit:g} s")
        if out.rc != 0:
            return Tested(target, "error", failure_reason("sqlmap", out))
        try:
            parsed = sm.parse_output(out.stdout)
        except ValueError as exc:
            return Tested(target, "unreadable", str(exc))
        found, artifacts = sm.to_findings(parsed, target, limits, session=session is not None)
        run.findings.extend(found)
        run.artifacts.update(artifacts)
        outcome = {"not_injectable": "clean"}.get(parsed.verdict, parsed.verdict)
        detail = "; ".join(parsed.problems) if outcome == "incomplete" else ""
        return Tested(target, outcome, detail, parsed.requests, parsed.version, parsed.problems)
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp)
        ops.container("rm", "-f", name, timeout=120)
        ops.container("rm", "-f", loader, timeout=120)
        ops.volume_rm(name)
        runlog.emit("sqlmap", f"sqlmap {target.label()} finished", event="end", rc=0)


def _names(targets: list[sm.Target]) -> str:
    return ", ".join(t.label() for t in targets)


def _verdict(run: ToolRun, report: Report, selection: sm.Selection, cap: int) -> None:
    """`ran` only when every target the plan names was tested to a verdict; else `failed:
    incomplete`, naming what was not (a false negative is worse than a false positive)."""
    done = [t for t in report.tested if t.outcome in ("clean", "injectable")]
    bad = [t for t in report.tested if t.outcome not in ("clean", "injectable")]
    total = len(selection.targets) + len(selection.skipped)
    versions = {t.version for t in done if t.version}
    if versions:
        run.version = sorted(versions)[0]
    requests = sum(t.requests or 0 for t in done)
    run.notes.append(
        f"sqlmap: tested {len(done)} of {total} targets ({_names([t.target for t in done]) or '-'})"
    )
    if requests:
        run.notes.append(f"sqlmap: {requests} requests in the targets with a finding")
    from_discovery = [t for t in selection.targets + selection.skipped if t.discovered]
    if from_discovery:
        run.notes.append(f"sqlmap: {len(from_discovery)} targets from discovery")
    if selection.off_origin or selection.ignored:
        run.notes.append(
            f"sqlmap: {selection.off_origin} URL(s) of another origin and {selection.ignored} "
            "without a query parameter were not targets (POST and JSON endpoints that ZAP saw "
            "are among the latter when they have no query; their bodies are not tested)"
        )
    for t in done:
        if t.outcome == "injectable" and t.problems:
            run.notes.append(
                f"sqlmap: {t.target.label()} reported an injection although the run saw "
                "connection problems: " + "; ".join(t.problems)
            )
    if not bad and not report.skipped_cap and not report.skipped_time:
        return
    parts = [f"tested {len(done)} of {total} targets"]
    for label, outcome in (
        ("timed out", "timeout"),
        ("incomplete (connection errors, throttling or a WAF during the run)", "incomplete"),
        ("failed", "error"),
        ("unreadable output", "unreadable"),
    ):
        hit = [t for t in bad if t.outcome == outcome]
        if hit:
            parts.append(f"{label}: " + "; ".join(f"{t.target.label()} ({t.detail})" for t in hit))
    if report.skipped_time:
        parts.append(f"skipped by the total time cap: {_names(report.skipped_time)}")
    if report.skipped_cap:
        parts.append(f"skipped by the cap of {cap} targets: {_names(report.skipped_cap)}")
    run.status = "failed"
    run.reason = "incomplete: " + "; ".join(parts)
    run.keep_findings = True
