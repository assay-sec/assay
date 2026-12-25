"""The dalfox step of the dynamic stage (param-xss S3, AD-344, AD-345). One container per target
on the run's `--internal` network, from the image the attack box is built on, with the binary that
`assay install --tools dalfox` verified on a read-only volume (AD-195). The host runs only
`docker`. What decides what runs or what a result means is in `assay.tools.dalfox` and
`assay.params` (pure); this module applies it and keeps the ledger honest: a target that was not
tested to a verdict is never counted as clean. A point is `needs_validation` until Assay's own
no-model replay (one GET, same program as discovery) sees the payload unencoded in an executable
place."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from assay import params as rules
from assay import runlog
from assay.config import RunRecipe
from assay.dynamic import docker as images
from assay.dynamic import volume_run
from assay.dynamic.docker import DockerOps
from assay.dynamic.login import Session
from assay.dynamic.params_stage import PLAN, PROGRAM, program_text
from assay.model import Finding
from assay.tools import dalfox as dx
from assay.tools.base import ToolRun, failure_reason
from assay.tools.locate import tools_dir

LIMITS = volume_run.lockdown(pids=256, memory="1g")
REPLAY_LIMITS = volume_run.lockdown(pids=64, memory="256m")
MIN_SLICE_S = 1.0
HEADER = "header"
REQUEST_FILE = "assay-request.txt"


def find_binary(version: str) -> Path | None:
    """The dalfox that `assay install --tools dalfox` put in `~/.assay/tools`. One that only the
    PATH has is never used: it was not verified against the pinned hash."""
    binary = tools_dir() / "dalfox" / version / "dalfox"
    return binary if binary.is_file() else None


@dataclass
class Tested:
    target: dx.Target
    outcome: str  # clean | vulnerable | incomplete | timeout | error | unreadable
    detail: str = ""


@dataclass
class Report:
    tested: list[Tested] = field(default_factory=list)
    skipped_cap: list[dx.Target] = field(default_factory=list)
    skipped_time: list[dx.Target] = field(default_factory=list)


def prepare(ops: DockerOps, run: ToolRun, binary: Path | None) -> None:
    """Before the internal network exists: the binary must be installed and the image local."""
    if run.status != "ran":
        return
    if binary is None:
        run.fail(
            "dalfox is not installed (run: assay install --tools dalfox); a dalfox on the PATH "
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
    binary: Path | None,
    now: Callable[[], float],
    mask: Callable[[str], str] = lambda text: text,
    discovered: list[tuple[str, str]] | None = None,
) -> None:
    """Fills `run` (status, reason, notes, findings, artifacts, raw output)."""
    if run.status != "ran":
        return
    cfg = recipe.dalfox
    run.notes.append(
        f"dalfox: caps max_targets {cfg.max_targets}, target_seconds {cfg.target_seconds}, "
        f"total_seconds {cfg.total_seconds}"
    )
    if zap_urls is None and not discovered:
        run.fail("no endpoints: zap produced no URL list")
        return
    selection = dx.select_targets(zap_urls or "", recipe.base_url, cfg.max_targets, discovered)
    if selection.unsafe:
        run.notes.append(
            "dalfox: parameters skipped, the name is not a plain parameter name: "
            + "; ".join(f"{path} ({name})" for path, name in selection.unsafe)
        )
    if not selection.targets and not selection.skipped:
        run.skip("no URL with a query parameter and no discovered parameter (0 targets)")
        return
    if binary is None:
        run.fail("dalfox is not installed (run: assay install --tools dalfox)")
        return
    if session is not None and (why := dx.session_problem(session.header)):
        run.fail(
            f"incomplete: dalfox cannot carry the session without argv; no target tested ({why})"
        )
        return
    report = Report(skipped_cap=list(selection.skipped))
    start = now()
    raw: list[str] = []
    for index, target in enumerate(selection.targets):
        left = cfg.total_seconds - (now() - start)
        if left < MIN_SLICE_S:
            report.skipped_time = list(selection.targets[index:])
            break
        limit = min(float(cfg.target_seconds) + 30.0, left)
        report.tested.append(
            _one(
                ops,
                recipe,
                network,
                f"assay-{run_id}-dalfox-{index}",
                target,
                session,
                binary,
                limit,
                raw,
                mask,
                run,
                run_id,
                index,
            )
        )
    run.raw_out = "\n".join(raw)
    _verdict(run, report, selection, cfg.max_targets)


def _one(
    ops: DockerOps,
    recipe: RunRecipe,
    network: str,
    name: str,
    target: dx.Target,
    session: Session | None,
    binary: Path,
    limit: float,
    raw: list[str],
    mask: Callable[[str], str],
    run: ToolRun,
    run_id: str,
    index: int,
) -> Tested:
    argv = dx.build_argv(target, recipe.dalfox, session=session is not None)
    try:
        dx.check_argv(argv, recipe.base_url, target_url=target.url)
    except dx.ArgvRefused as exc:
        return Tested(target, "error", f"argv refused: {exc}")
    runlog.emit("dalfox", f"dalfox {target.label()} started", event="start")
    ok = False
    try:
        files = {}
        if session is not None:
            files[REQUEST_FILE] = dx.request_file(target, session.header)
        with runlog.log_source("dalfox"):
            out, why = volume_run.run_in_volume(
                ops, name, network, files=files, copies=[binary],
                command=[dx.BINARY_PATH, *argv], limits=LIMITS,
                env=["NO_COLOR=1"], timeout=limit,
            )  # fmt: skip
        if out is None:
            return Tested(target, "error", why)
        raw.append(f"== {target.label()} ==\n" + mask(out.stdout + out.stderr))
        if out.timed_out:
            return Tested(target, "timeout", f"no verdict in {limit:g} s")
        try:
            parsed = dx.parse_output(mask(out.stdout), out.rc)
        except ValueError as exc:
            if out.rc not in (0, 1):
                return Tested(target, "error", failure_reason("dalfox", out))
            return Tested(target, "unreadable", str(exc))
        found, artifacts = dx.to_findings(parsed, target, session=session is not None)
        for finding in found:
            tag = f"{index}-{finding.location['param']}"
            _replay(
                ops, recipe, network, target, parsed, finding, session, run_id, tag, limit, mask
            )
        run.findings.extend(found)
        run.artifacts.update(artifacts)
        ok = True
        detail = "; ".join(parsed.problems) if parsed.verdict == "incomplete" else ""
        return Tested(target, parsed.verdict, detail)
    finally:
        runlog.emit("dalfox", f"dalfox {target.label()} finished", event="end" if ok else "fail",
                    rc=0 if ok else 1)  # fmt: skip


def _replay(
    ops: DockerOps,
    recipe: RunRecipe,
    network: str,
    target: dx.Target,
    parsed: dx.Parsed,
    finding: Finding,
    session: Session | None,
    run_id: str,
    tag: str,
    limit: float,
    mask: Callable[[str], str],
) -> None:
    """One GET, no model, with the same program as discovery; `confirmed` only when the verdict
    says so (criteria 33-35). A failed, timed out or refused replay leaves `needs_validation`."""
    param = finding.location["param"]
    point = next(p for p in parsed.points if (p.parameter or target.params[0]) == param)
    url = dx.replay_url(target.url, param, point.payload)
    header_file = f"{volume_run.MOUNT}/{HEADER}" if session is not None else None
    plan = {"mode": "fetch", "url": url, "base_url": recipe.base_url, "header_file": header_file}
    try:
        rules.check_request(url, recipe.base_url)
    except rules.RefusedURL as exc:
        _note(finding, f"replay: refused ({exc})")
        return
    files = {PROGRAM: program_text(), PLAN: json.dumps(plan)}
    if session is not None:
        files[HEADER] = session.header + "\n"
    out, why = volume_run.run_in_volume(
        ops, f"assay-{run_id}-replay-{tag}", network, files=files,
        command=["python", "-B", f"{volume_run.MOUNT}/{PROGRAM}", f"{volume_run.MOUNT}/{PLAN}"],
        limits=REPLAY_LIMITS, timeout=min(limit, 60.0),
    )  # fmt: skip
    if out is None or out.timed_out or out.rc != 0:
        reason = why or (
            "timed out" if out and out.timed_out else f"exited {out.rc if out else '?'}"
        )
        _note(finding, f"replay: {reason}")
        return
    try:
        response = json.loads(mask(out.stdout))
    except ValueError:
        _note(finding, "replay: unreadable answer")
        return
    if rules.replay_verdict(point.payload, response) == "confirmed":
        finding.state = "confirmed"
        finding.poc = {"path": dx.poc_path(finding.id), "replayed": True}
    else:
        _note(finding, "replay: payload not unencoded in an executable place of an HTML 2xx")


def _note(finding: Finding, text: str) -> None:
    finding.evidence = f"{finding.evidence} | {text}"[:500] if finding.evidence else text


def _names(targets: list[dx.Target]) -> str:
    return ", ".join(t.label() for t in targets)


def _verdict(run: ToolRun, report: Report, selection: dx.Selection, cap: int) -> None:
    """`ran` only when every selected target was tested to a verdict and none was cut; else
    `failed: incomplete`, naming what was not (a false negative is worse than a false positive)."""
    done = [t for t in report.tested if t.outcome in ("clean", "vulnerable")]
    bad = [t for t in report.tested if t.outcome not in ("clean", "vulnerable")]
    total = len(selection.targets) + len(selection.skipped)
    run.notes.append(f"dalfox: tested {len(done)} of {total} targets")
    run.notes.append("dalfox: GET query parameters only; request bodies are not tested")
    run.notes.append(
        "dalfox: reflected and verified XSS only; DOM-based, stored and blind XSS are not tested"
    )
    if not bad and not report.skipped_cap and not report.skipped_time:
        return
    parts = [f"tested {len(done)} of {total} targets ({_names([t.target for t in done]) or '-'})"]
    for label, outcome in (
        ("timed out", "timeout"),
        ("incomplete", "incomplete"),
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
