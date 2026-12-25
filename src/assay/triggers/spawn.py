"""The scan subprocess of a trigger (criteria 8, 17, 19; doors 2 and 7).

A trigger never imports the scan: it runs `assay scan` as a child with a fixed argv, so the
repository's own `assay.yaml` recipe and the hunt, triage and fix-guide stages stay out of it."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from assay.home import HOME_ENV
from assay.redact import mask_secrets
from assay.runner import tool_env
from assay.runs import resolve_run, runs_dir

# the static stage: every kind but `image` (needs Docker) and `dast` (needs a running target)
STATIC_KINDS = "sca,secret,sast,iac,supply-chain,agent-config"
GRACE_S = 10.0  # SIGINT first, SIGKILL after this long


def default_prefix() -> list[str]:
    return [sys.executable, "-m", "assay"]


@dataclass(frozen=True)
class SpawnResult:
    rc: int
    run_id: str | None  # the run folder the scan wrote, when it wrote one
    stderr_tail: str = ""
    timed_out: bool = False


def scan_argv(
    prefix: Sequence[str],
    repo: Path,
    globs: Sequence[str],
    baseline: str | None,
    kind: str,
    *,
    history: bool = False,
) -> list[str]:
    """Fixed flags only. `--restrict-to=<glob>` keeps a glob that starts with `-` a value.
    `history=True` (a schedule's full scan) leaves out `--no-history`."""
    argv = [
        *prefix,
        "scan",
        str(repo),
        "--only",
        STATIC_KINDS,
        *([] if history else ["--no-history"]),
        "--no-verification",
        "--fail-on",
        "never",
        "--trigger",
        kind,
    ]
    if baseline is not None:
        argv += ["--baseline", baseline]
    argv += [f"--restrict-to={g}" for g in globs]
    return argv


def scan_env() -> dict[str, str]:
    extra = {"ASSAY_HOOK": "0"}
    if os.environ.get(HOME_ENV):
        extra[HOME_ENV] = os.environ[HOME_ENV]
    return tool_env(extra)


_OUTPUT = re.compile(r"^output: (.+)$", re.MULTILINE)
_ACTIVE: dict[int, tuple[Path, set[str]]] = {}  # child pid -> (repo, run folders before it)


def _entries(repo: Path) -> set[str]:
    base = runs_dir(repo)
    return {p.name for p in base.iterdir()} if base.is_dir() else set()


def _reported_run(repo: Path, out: str) -> str | None:
    """The run id of the `output: <path>` line the child printed, when it is inside this repo."""
    path = Path(out.strip())
    if path.name != "findings.json" or path.parent.parent.resolve() != runs_dir(repo).resolve():
        return None
    return path.parent.name


def _live_pid(folder: Path) -> int | None:
    """The pid of the scan that owns a run folder, from its `live.json` (None when unreadable)."""
    for candidate in (
        folder / "findings.run" / "logs" / "live.json",
        folder / "findings.run" / "live.json",
    ):
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            pid, host = data["pid"], data["host"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        return pid if isinstance(pid, int) and host == socket.gethostname() else None
    return None


def _remove(folder: Path) -> None:
    if not folder.is_symlink() and folder.is_dir():
        shutil.rmtree(folder, ignore_errors=True)


def _drop_own(repo: Path, before: set[str], pid: int, reported: str | None) -> None:
    """Remove the run folders this child made: the one it reported, and the new ones whose
    `live.json` carries its pid. A folder nothing ties to the child (a concurrent manual scan's)
    is never touched (criterion 17)."""
    base = runs_dir(repo)
    mine = {reported} if reported else set()
    mine |= {n for n in _entries(repo) - before if _live_pid(base / n) == pid}
    for name in mine - before:
        _remove(base / name)
    latest = base.parent / "latest"
    if latest.is_symlink() and not latest.exists():  # it pointed at a folder just removed
        latest.unlink(missing_ok=True)


def abort_active() -> None:
    """A second signal leaves at once: kill every scan child still running and drop its run."""
    for pid, (repo, before) in list(_ACTIVE.items()):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            _drop_own(repo, before, pid, None)
    _ACTIVE.clear()


def _signal(proc: subprocess.Popen[str], sig: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, sig)


def run_scan_process(argv: Sequence[str], repo: Path, timeout: float, kind: str) -> SpawnResult:
    """Run the scan; on `timeout` send SIGINT to its process group, SIGKILL after `GRACE_S`.
    The run is the one the child reports with its `output:` line, never merely the newest."""
    before = _entries(repo)
    try:
        proc = subprocess.Popen(
            list(argv),
            env=scan_env(),
            cwd=repo,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        return SpawnResult(127, None, f"cannot start the scan: {exc.strerror or exc}")
    _ACTIVE[proc.pid] = (repo, before)
    timed_out = False
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _signal(proc, signal.SIGINT)
            try:
                out, err = proc.communicate(timeout=GRACE_S)
            except subprocess.TimeoutExpired:
                _signal(proc, signal.SIGKILL)
                out, err = proc.communicate()
        except BaseException:
            _signal(proc, signal.SIGINT)
            got = ""
            try:
                got = proc.communicate(timeout=GRACE_S)[0] or ""
            except subprocess.TimeoutExpired:  # it ignored SIGINT: do not leave it running
                _signal(proc, signal.SIGKILL)
                got = proc.communicate()[0] or ""
            except Exception:
                _signal(proc, signal.SIGKILL)
            match = _OUTPUT.search(got)
            _drop_own(repo, before, proc.pid, _reported_run(repo, match[1]) if match else None)
            raise
    finally:
        _ACTIVE.pop(proc.pid, None)
    match = _OUTPUT.search(out or "")
    reported = _reported_run(repo, match[1]) if match else None
    if timed_out:  # a scan that died late may have finished a run: "no result" means none kept
        _drop_own(repo, before, proc.pid, reported)
        return SpawnResult(proc.returncode, None, "", True)
    tail = mask_secrets((err or "").strip().splitlines()[-1]) if (err or "").strip() else ""
    run_id = reported if reported and resolve_run(repo, reported) is not None else None
    return SpawnResult(proc.returncode, run_id, tail)
