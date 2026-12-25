"""`assay hunt`: validate everything first (exit 2, nothing started), then open the session, run the
driver until it stops or a ceiling is hit, tear everything down, and write the `hunter` ledger entry
into findings.json. The scan's findings are never touched by S1."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from assay import runlog, suppress
from assay.checkout import is_git_url, open_target
from assay.config import CONFIG_NAME, FileConfig, RunRecipe, UsageError, load_config
from assay.dynamic.docker import DockerOps
from assay.dynamic.login import AuthSpec, LoginOutcome, ledger_note, log_in
from assay.dynamic.login import identities as login_identities
from assay.dynamic.recipe import (
    Compose,
    load_compose,
    validate_auth,
    validate_base_url,
    validate_compose,
)
from assay.dynamic.stage import Clock
from assay.findings_io import locked_update, read_document
from assay.gate import (
    EXIT_USAGE,
    Baseline,
    Verdict,
)
from assay.globalconfig import hunt_for
from assay.grounding import GroundingContext, ground_finding
from assay.grounding.fingerprint import compute_all
from assay.hunt import coverage as coverage_mod
from assay.hunt import (
    framing,
    modelserver,
    oracles,
    reasons,
    repo_copy,
    taskflow,
    taskrun,
    taskview,
)
from assay.hunt import outcomes as outcomes_mod
from assay.hunt import quotes as quotes_mod
from assay.hunt import tasks as tasks_mod
from assay.hunt.anthropic_driver import make_anthropic_driver
from assay.hunt.brief import build_brief
from assay.hunt.candidate import REPLAY_TIMEOUT_S, Candidate, Reliability, merge_reproduced
from assay.hunt.caps import BUDGET, STEPS, TIME, Caps, reserve_usd
from assay.hunt.codex import CodexDriver, check_codex
from assay.hunt.driver import ClaudeCodeDriver, Driver, DriverFailed, DriverRefused
from assay.hunt.endpoint import LoopbackEndpoint
from assay.hunt.hardening_report import (
    egress_line,
    egress_summary,
    quote_counts,
    run_quotes,
    wrapup_block,
    wrapup_line,
    write_egress,
)
from assay.hunt.openai_driver import make_openai_driver
from assay.hunt.regate import gate_verdict
from assay.hunt.replay import ReplayResult, passing_runs, replay_all, run_label
from assay.hunt.secrets import seed as seed_secrets
from assay.hunt.secrets import sweep as sweep_secrets
from assay.hunt.session import HuntSession, SessionError
from assay.hunt.settings import HuntSettings, public_base_url, resolve_hunt
from assay.hunt.tools import HuntLog, HuntTools
from assay.hunt.twin import judge
from assay.memory.service import brief_block, memory_use, record_technique
from assay.memory.service import ledger_note as memory_note
from assay.noise import classify_added
from assay.noise_learn import load_priors
from assay.output import refuse_linked_output, run_dir_for
from assay.redact import Redactor
from assay.runner import Runner, run_binary
from assay.sarif import write_sarif
from assay.scan import detect_environment

POLL_S = 0.5
SECRET_ENV = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
)


@dataclass
class HuntDeps:
    runner: Runner = run_binary
    docker: Callable[[Runner], DockerOps] = DockerOps
    clock: Clock = field(default_factory=Clock)
    monotonic: Callable[[], float] = time.monotonic  # the max_minutes cap and the replay window
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    env: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    which: Callable[[str], str | None] = shutil.which
    driver_factory: Callable[[HuntSettings, Callable[[dict[str, Any]], None]], Driver] | None = None
    endpoint_factory: Callable[[HuntTools], Any] = LoopbackEndpoint
    login: Callable[..., LoginOutcome] = log_in  # the dynamic stage's login (auth S5)
    model_server_factory: Callable[..., modelserver.ModelServer | None] = modelserver.for_settings


@dataclass
class HuntFlags:
    out: Path | None = None
    config: Path | None = None
    fail_on: str | None = None
    driver: str | None = None
    model: str | None = None
    max_usd: float | None = None
    max_minutes: float | None = None
    max_steps: int | None = None
    replay_runs: int | None = None  # --replay-runs (S2): PoC runs per candidate, 1 to 5
    json_out: bool = False  # --json: stdout is one JSON object (AD-319)
    triage_max: int | None = None  # --triage-max (S6): findings sent to the model
    sarif: Path | None = None
    extra_brief: str | None = None  # library use only (the S1 proof); no CLI flag
    no_memory: bool = False  # --no-memory: the brief carries no memories and none are written
    memory: Any = None  # a ready `MemoryUse` (library use); None: built from the configs
    baseline: Baseline | None = None  # --baseline of the scan: the final gate is new-only
    snapshot: Any = None  # the scan's suppression snapshot, applied to what the hunt adds
    open: bool | None = None  # --open: the legacy single hunt; False: the queue; None: the default
    focus: list[str] = field(default_factory=list)  # --focus, repeatable (AD-400)
    max_tasks: int | None = None  # --max-tasks, 1 to 40
    # `scan --hunt` only: the images the dynamic stage built and their `build:` digest
    reuse_images: dict[str, str] = field(default_factory=dict)
    reuse_digest: str | None = None

    def take_images(self, stage: Any) -> None:
        """The hunt of `scan --hunt` starts from the images the dynamic stage built."""
        if stage is not None:
            self.reuse_images, self.reuse_digest = dict(stage.target_images), stage.build_digest


@dataclass
class Prepared:
    document: dict[str, Any]
    source_run_dir: Path
    recipe: RunRecipe
    compose: Compose
    repo: Path
    settings: HuntSettings
    out: Path
    memory: Any = None  # the `MemoryUse` of this hunt, set when it starts
    derived: bool = False  # `--out` names another file: start from `document`, not from `out`
    plan: tasks_mod.Plan | None = None  # hunt-tasks: None is the legacy single open hunt
    scope: Any = None  # the scan's scope for the box copy (AD-417)


def load_document(path: Path) -> dict[str, Any]:
    return read_document(path)


# What the hunter owns in findings.json (AD-210): its ledger entry, the findings it reproduced or
# merged, the grounding and suppression marks of those, and the gate verdict it redoes.
HUNTER_OWNS = (
    "findings",
    "coverage[hunter]",
    "run.baseline",
    "run.suppressions",
    "run.noise",
    "run.exit_code",
    *("run.exit_reason", "run.fail_on"),
    "run.finished_at",
)


def _config_path(flags: HuntFlags, source: str) -> Path | None:
    if flags.config is not None:
        if not flags.config.is_file():
            raise UsageError(f"config not found: {flags.config}")
        return flags.config
    candidate = Path(source).expanduser() / CONFIG_NAME
    return candidate if candidate.is_file() else None


def _config_in_repo(repo: Path) -> Path | None:
    """A git URL target has no local source path: its assay.yaml is the one in the checkout."""
    candidate = repo / CONFIG_NAME
    return candidate if candidate.is_file() else None


def _check_config(
    config_path: Path | None, flags: HuntFlags, deps: HuntDeps, repo: Path
) -> tuple[RunRecipe, Compose, HuntSettings]:
    """The recipe and `hunt` checks of criterion 2 (exit 2). Needs no Docker and no model."""
    file_cfg: FileConfig = load_config(config_path) if config_path else FileConfig()
    if file_cfg.run is None:
        raise UsageError("the run recipe is missing: add a `run` block to assay.yaml (or --config)")
    compose = load_compose(file_cfg.run, config_path.parent.resolve() if config_path else repo)
    validate_compose(compose, repo, sibling_mode=detect_environment().in_container)
    validate_base_url(file_cfg.run, compose)
    validate_auth(file_cfg.run, compose)
    settings = resolve_hunt(
        hunt_for(file_cfg, config_path, flags.driver),
        driver=flags.driver,
        model=flags.model,
        max_usd=flags.max_usd,
        max_minutes=flags.max_minutes,
        max_steps=flags.max_steps,
        replay_runs=flags.replay_runs,
        max_tasks=flags.max_tasks,
        env=deps.env,
        which=deps.which,
        task="hunt",
    )
    if settings.driver == "codex":
        check_codex()  # criterion 54: refused before any container, even with a fake factory
    return file_cfg.run, compose, settings


def precheck_scan_hunt(
    source: str, config: Path | None, flags: HuntFlags, deps: HuntDeps | None = None
) -> None:
    """`assay scan --hunt` (F6): refuse a bad recipe or `hunt` block before the scan starts. A git
    URL without `--config` keeps its assay.yaml in the clone, so it is only checked after the
    scan."""
    deps = deps or HuntDeps()
    repo = Path(source).expanduser()
    if config is None and (is_git_url(source) and not repo.exists()):
        return
    if not repo.is_dir():
        return  # the scan itself reports a missing target
    config_path = _config_path(HuntFlags(config=config), source)
    _check_config(config_path, flags, deps, repo.resolve())


def prepare(findings: Path, flags: HuntFlags, deps: HuntDeps, repo: Path) -> Prepared:
    """Every exit-2 check of criterion 2. Needs no Docker and no model."""
    refuse_linked_output(findings)
    document = load_document(findings)
    source_run_dir = run_dir_for(findings)
    if not source_run_dir.is_dir():
        raise UsageError(f"run directory not found: {source_run_dir}")
    config_path = _config_path(flags, document["target"]["source"]) or _config_in_repo(repo)
    recipe, compose, settings = _check_config(config_path, flags, deps, repo)
    plan = _plan_for(flags, document, source_run_dir, recipe, settings.max_tasks, settings.mode)
    return Prepared(
        document,
        source_run_dir,
        recipe,
        compose,
        repo,
        settings,
        flags.out or findings,
        derived=flags.out is not None and flags.out != findings,
        plan=plan,
        scope=repo_copy.scope_of(document),
    )


def _plan_for(
    flags: HuntFlags,
    document: dict[str, Any],
    run_dir: Path,
    recipe: RunRecipe,
    max_tasks: int = tasks_mod.DEFAULT_MAX_TASKS,
    default_mode: str = tasks_mod.DEFAULT_MODE,
) -> tasks_mod.Plan | None:
    """hunt-tasks criteria 1-8: the queue, built before any container (exit 2 on a bad flag)."""
    mode = tasks_mod.resolve_mode(flags.open, flags.focus, default_mode)
    if mode == "open":
        return None
    names = login_identities(recipe.auth) if recipe.auth is not None else []
    return tasks_mod.build_plan(
        document, coverage_mod.read_urls(run_dir), names, flags.focus, max_tasks
    )


def make_driver(
    settings: HuntSettings, sink: Callable[[dict[str, Any]], None], deps: HuntDeps
) -> Driver:
    if deps.driver_factory is not None:
        return deps.driver_factory(settings, sink)
    if settings.driver == "claude-code":
        return ClaudeCodeDriver(settings, sink, env=deps.env)
    if settings.driver == "openai":
        return make_openai_driver(settings, sink, deps.env)
    if settings.driver == "anthropic":
        return make_anthropic_driver(settings, sink, deps.env)
    return CodexDriver()


@dataclass
class Outcome:
    status: str  # ran | failed
    reason: str | None = None
    cost_usd: float | None = None
    commands: int = 0
    candidates: int = 0
    reproduced: int = 0
    discarded: int = 0
    flaky: int = 0
    rejected: int = 0
    discards: dict[str, int] = field(default_factory=dict)  # code -> count (AD-319)
    rejections: dict[str, int] = field(default_factory=dict)  # code -> count, report time
    discard_list: list[dict[str, str]] = field(default_factory=list)  # id, title, code, detail
    recording: list[dict[str, Any]] | None = None  # the recorder's exchanges; None: not recorded
    coverage: dict[str, Any] | None = None  # the matrix (AD-325); None: the hunt never opened
    oracles: dict[str, dict[str, Any]] = field(default_factory=dict)  # candidate id -> poc.oracle
    quotes: dict[str, dict[str, Any]] = field(default_factory=dict)  # candidate id -> poc.quotes
    seconds: float = 0.0
    replay: ReplayResult | None = None
    structured: dict[str, int] | None = None
    notes: list[str] = field(default_factory=list)
    egress: dict[str, Any] | None = None  # the self-test result (hunt-hardening S2)
    wrapup: dict[str, Any] | None = None  # S4: entered, reserve_usd, reported_after, spent
    wrapup_unavailable: bool = False  # claude-code: the CLI enforces the cap (39a)
    tasks: list[taskrun.Record] | None = None  # hunt-tasks: None for the legacy open hunt
    task_doc: dict[str, Any] | None = None  # the final `tasks.json` document
    charged_usd: float | None = None  # what the budget charged (unknown cost: the full slice)


def ledger_entry(
    settings: HuntSettings, outcome: Outcome, log: str | None, auth: AuthSpec | None = None
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "tool": "hunter",
        "kind": "hunt",
        "status": outcome.status,
        "reason": outcome.reason,
        "driver": settings.driver,
        "model": settings.model,
        "base_url": public_base_url(settings.base_url),
        "cost_usd": outcome.cost_usd,
        **(
            {"charged_usd": round(outcome.charged_usd, 6)}
            if outcome.charged_usd is not None
            else {}
        ),
        "commands": outcome.commands,
        "candidates": outcome.candidates,
        "reproduced": outcome.reproduced,
        "discarded": outcome.discarded,
        "rejected": outcome.rejected,
        "flaky": outcome.flaky,
        "discards": dict(outcome.discards),
    }
    if outcome.coverage is not None:
        counted = coverage_mod.counts(outcome.coverage)
        entry["coverage"] = {k: counted[k] for k in ("known", "attempted", "not_attempted")}
    if outcome.task_doc is not None:
        entry.update(taskview.ledger_entries(outcome.task_doc))
    if outcome.structured is not None:
        entry["structured"] = outcome.structured
    if outcome.egress is not None:
        entry["egress"] = egress_summary(outcome.egress)
    if outcome.wrapup is not None:
        entry["wrapup"] = wrapup_block(outcome.wrapup)
    if log:
        entry["log"] = log
    notes = ([ledger_note(auth)] if auth is not None else []) + list(outcome.notes)
    if notes:
        entry["notes"] = list(dict.fromkeys(notes))
    return entry


def _suppress_added(document: dict[str, Any], prior: set[str], snapshot: Any) -> None:
    """Criterion 37: the snapshot the scan loaded at its start marks the findings the hunt added
    (the file is not read again); the run summary counts them too."""
    added = [f for f in document["findings"] if f["id"] not in prior]
    part = suppress.apply_snapshot(added, snapshot.entries, snapshot.today)
    if not snapshot.exists:
        return
    summary = document["run"].get("suppressions")
    if not isinstance(summary, dict):
        document["run"]["suppressions"] = part.summary(snapshot.source)
        return
    for key in ("active", "expiring", "expired"):
        summary[key] = summary.get(key, 0) + part.counts.get(key, 0)
    summary["untouched"] = summary.get("untouched", 0) + part.untouched


def write_result(
    prepared: Prepared,
    entry: dict[str, Any],
    fail_on: str | None,
    redactor: Redactor,
    now: datetime,
    reproduced: list[tuple[Candidate, str]] | None = None,
    sarif: Path | None = None,
    baseline: Baseline | None = None,
    snapshot: Any = None,
    reliability: dict[str, Reliability] | None = None,
    oracle_results: dict[str, dict[str, Any]] | None = None,
    quote_results: dict[str, dict[str, Any]] | None = None,
) -> tuple[int, str]:
    """Replace the `hunter` ledger entry, add or merge the reproduced candidates (criteria 18,
    20), redo the gate verdict, write atomically after schema validation (a document that does
    not validate leaves the old file; every scan finding and ledger entry is kept)."""
    verdict_box: list[Verdict] = []

    def mutate(document: dict[str, Any]) -> dict[str, Any]:
        document["coverage"] = [c for c in document["coverage"] if c["tool"] != "hunter"]
        document["coverage"].append(entry)
        if reproduced:
            prior = {f["id"] for f in document["findings"]}
            context = GroundingContext(getattr(prepared, "repo", None))
            document["findings"] = merge_reproduced(
                document["findings"],
                reproduced,
                lambda f: ground_finding(f, context),
                lambda f, c: ground_finding(f, context, c.resolution, c.reported_line, c.gaps),
                reliability,
                oracle_results,
                quote_results,
            )
            # grounding S5: the findings the hunt adds get their second key, from the hunt's clone
            fps = compute_all(document["findings"], context)
            for f in document["findings"]:
                if f["id"] not in prior and f["id"] in fps:
                    f["snippet_fp"] = fps[f["id"]]
            if snapshot is not None and snapshot.today is not None:
                _suppress_added(document, prior, snapshot)
            recorded = document["run"].get("baseline")
            if isinstance(recorded, dict) and isinstance(recorded.get("new_ids"), list):
                # a finding the hunt adds is new to the run, so it is introduced
                added = {f["id"] for f in document["findings"]} - prior
                recorded["new_ids"] = sorted(set(recorded["new_ids"]) | added)
        classify_added(
            document, load_priors()[0]
        )  # false-positive-reduction: tolerant of runs without noise
        chosen = fail_on or document["run"].get("fail_on") or "high"
        verdict = gate_verdict(document, chosen, baseline)
        document["run"] |= {"exit_code": verdict.code, "exit_reason": verdict.reason}
        document["run"]["fail_on"] = chosen  # the threshold of this exit code
        document["run"]["finished_at"] = now.isoformat(timespec="seconds")
        verdict_box.append(verdict)
        return document

    # AD-210: a keyed merge into the CURRENT file under the lock, so a change another writer made
    # during the hunt survives; a copy to another `--out` starts from the source document.
    derived = getattr(prepared, "derived", False) or not prepared.out.exists()
    document = locked_update(
        prepared.out,
        mutate,
        owns=HUNTER_OWNS,
        redact=redactor.walk,
        base=prepared.document if derived else None,
    )
    verdict = verdict_box[0]
    if sarif is not None:
        write_sarif(sarif, document)  # criterion 36: rewritten with the hunter findings
    return verdict.code, verdict.reason


def run_hunt(
    findings: Path,
    flags: HuntFlags,
    deps: HuntDeps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    import sys

    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    deps = deps or HuntDeps()

    def usage(message: str) -> int:
        print(f"assay: error: {message}", file=stderr)
        return EXIT_USAGE

    try:
        findings = findings.resolve()
        target = load_document(findings)["target"]
        with _target_path(target["source"], target.get("commit"), deps) as repo:
            prepared = prepare(findings, flags, deps, repo)
            return _run_prepared(prepared, flags, deps, stdout, stderr)
    except UsageError as exc:
        return usage(str(exc))
    except DriverRefused as exc:
        return usage(str(exc))


@contextlib.contextmanager
def _target_path(source: str, commit: str | None, deps: HuntDeps):
    """The repository the box will see: the local path, or a fresh read-only clone at the commit
    the scan analyzed (AD-040)."""
    if is_git_url(source) and not Path(source).exists():
        with open_target(source, commit, deps.runner) as target:
            yield target.path
    else:
        path = Path(source).expanduser()
        if not path.is_dir():
            raise UsageError(f"target of the scan not found: {source}")
        yield path.resolve()


def _run_prepared(
    prepared: Prepared, flags: HuntFlags, deps: HuntDeps, stdout: TextIO, stderr: TextIO
) -> int:
    settings = prepared.settings
    redactor = Redactor(deps.env.get(k) for k in SECRET_ENV)
    if settings.api_key_env:
        redactor.add(deps.env.get(settings.api_key_env))
    out_dir = run_dir_for(prepared.out)
    if out_dir != prepared.source_run_dir and not out_dir.exists():
        shutil.copytree(prepared.source_run_dir, out_dir)  # the scan's logs come along
    with runlog.session(out_dir, "hunt", redactor, stderr) as log:
        runlog.emit(
            "hunter",
            f"hunt started: driver {settings.driver}, model {settings.model}, "
            f"max_steps {settings.max_steps}, max_minutes {settings.max_minutes:g}",
            kind="driver",
        )
        code = _run_session(prepared, flags, deps, stdout, redactor)
        if code == EXIT_USAGE:
            log.state = "failed"
        return code


def _run_session(
    prepared: Prepared, flags: HuntFlags, deps: HuntDeps, stdout: TextIO, redactor: Redactor
) -> int:
    """The model preflight (AD-429), then the hunt; the server Assay started is stopped however
    this ends (AD-432): normally, by an interrupt or by a crash."""
    model = deps.model_server_factory(prepared.settings, deps.env)
    if model is not None:
        try:
            model.ensure(lambda m: runlog.emit("hunter", redactor.text(m), kind="note"))
        except modelserver.ModelUnavailable as exc:
            reason = " ".join(redactor.text(str(exc)).split())[:300]
            runlog.emit("hunter", f"model server: {reason}", level="error", kind="note")
            outcome = Outcome("failed", reason)
            if prepared.plan is not None:  # say what was not tested (AD-396)
                hunt_dir = run_dir_for(prepared.out) / "hunt"
                outcome.tasks = taskflow.fail_all(prepared.plan, hunt_dir, redactor)
                outcome.task_doc = taskrun.document(
                    prepared.plan.mode, prepared.plan.digest, outcome.tasks
                )
            return _finish(prepared, flags, deps, redactor, outcome, None, stdout)
    try:
        return _run_session_up(prepared, flags, deps, stdout, redactor, model)
    finally:
        if model is not None:
            note = model.keep_note()
            model.finish()
            if note:
                runlog.emit("hunter", note, kind="note")


def _run_session_up(
    prepared: Prepared,
    flags: HuntFlags,
    deps: HuntDeps,
    stdout: TextIO,
    redactor: Redactor,
    model: modelserver.ModelServer | None,
) -> int:
    settings = prepared.settings
    ops = deps.docker(runlog.LoggingRunner(deps.runner))
    prepared.memory = flags.memory or memory_use(
        prepared.document["target"]["source"],
        _config_path(flags, prepared.document["target"]["source"])
        or _config_in_repo(prepared.repo),
        flags.no_memory,
        deps.runner,
        deps.env,
        prepared.repo,
    )
    out_run_dir = run_dir_for(prepared.out)
    base = out_run_dir.name
    if not ops.daemon_ok():
        outcome = Outcome("failed", "docker daemon not reachable")
        return _finish(prepared, flags, deps, redactor, outcome, None, stdout)
    notes = seed_secrets(deps.runner, prepared.repo, redactor)  # AD-070: the repo's secrets
    started = deps.monotonic()
    log = HuntLog(out_run_dir / "hunt", redactor)
    work = tempfile.TemporaryDirectory(prefix="assay-hunt-")
    session = HuntSession(
        ops,
        prepared.compose,
        prepared.recipe,
        prepared.repo,
        prepared.source_run_dir,
        Path(work.name),
        deps.clock,
        auth=prepared.recipe.auth,
        redactor=redactor,
        login_fn=deps.login,
        reuse_images=flags.reuse_images,
        reuse_digest=flags.reuse_digest,
        scope=prepared.scope,
    )
    tools = HuntTools(
        session, log, settings.max_steps, base_url=prepared.recipe.base_url, repo=prepared.repo
    )
    endpoint = deps.endpoint_factory(tools)
    driver: Driver | None = None
    outcome = Outcome("ran")
    caps = Caps(
        settings.max_usd, settings.max_minutes, settings.max_steps, started, clock=deps.monotonic
    )
    tools.caps, tools.dryrun = caps, settings.poc_dryrun
    if settings.max_usd is not None and settings.driver in ("anthropic", "openai"):
        caps.reserve = True  # AD-380; claude-code reports its cost only at the end (39a)
    brief = ""
    refused = False
    queue: taskflow.Queue | None = None
    stopped: BaseException | None = None  # AD-426: what ended the hunt early; re-raised at the end
    try:
        try:
            session.open()
        except SessionError as exc:
            outcome = Outcome("failed", str(exc))
            if prepared.plan is not None:  # say what was not tested (AD-396)
                outcome.tasks = taskflow.fail_all(prepared.plan, out_run_dir / "hunt", redactor)
                outcome.task_doc = taskrun.document(
                    prepared.plan.mode, prepared.plan.digest, outcome.tasks
                )
        else:
            block, used = brief_block(prepared.memory, prepared.document)
            if used:
                notes.append(memory_note(used))
            extra = "\n\n".join(x for x in (flags.extra_brief, block) if x) or None
            if prepared.plan is not None:
                queue = taskflow.Queue(
                    prepared.plan,
                    prepared.document,
                    session,
                    log,
                    settings,
                    HOOKS,
                    deps,
                    out_run_dir / "hunt",
                    redactor,
                    started,
                    prepared.recipe,
                    prepared.repo,
                    extra,
                    prepared.memory,
                    model=model,
                )
                tools = queue.totals
                try:
                    outcome = taskflow.run_queue(queue)
                except DriverRefused:
                    refused = True  # no replay; exit 2 after the teardown
                    raise
            else:
                brief = build_brief(
                    prepared.document,
                    extra,
                    session.identities,
                    getattr(prepared.recipe.auth, "method", None),
                    canary=session.canary_on,
                    tail=False,  # every driver has a system prompt that ends with PROMPT_TAIL
                    box_tools=session.box_tools,
                )
                tools.recorder_url = session.recorder.url if session.recorder else None
                taskflow.warm_open(model, settings.model, caps)
                endpoint.start()
                driver = make_driver(settings, log.event, deps)
                caps.cost = lambda d=driver: d.progress().cost_usd
                try:
                    outcome = _drive(driver, endpoint, tools, caps, brief)
                except DriverFailed as exc:
                    why = model.diagnose()[0] if model is not None else None
                    outcome = Outcome("failed", f"{exc}; {why}" if why else str(exc))
                except DriverRefused:
                    refused = True  # no replay; exit 2 after the teardown
                    raise
    except BaseException as exc:  # Ctrl-C, SIGTERM, SIGHUP or a crash: tear down, then say so
        stopped = exc
    finally:
        # criterion 1 and 31: also on failure or Ctrl-C, whatever step raised
        try:
            if driver is not None:
                outcome = _merge(outcome, driver.stop(), caps, tools)
            endpoint.stop()
            if session.opened and tools.candidates and not refused and stopped is None:
                outcome.replay = replay_all(
                    session,
                    tools.candidates,
                    out_run_dir / "hunt",
                    base,
                    redactor,
                    remaining_s=_replay_clock(started, settings.max_minutes, deps.monotonic),
                    runs=settings.replay_runs,
                    twin=True,
                )
            if session.opened:
                with contextlib.suppress(Exception):
                    session.collect_egress_attempts()
                with contextlib.suppress(Exception):
                    outcome.recording = session.collect_recording()
                with contextlib.suppress(Exception):
                    _save_target_logs(session, out_run_dir / "hunt", redactor)
        finally:
            session.close()
            work.cleanup()
    if stopped is not None:
        _stopped_early(stopped, refused, prepared, flags, deps, redactor, outcome, queue, stdout)
        raise stopped
    outcome.commands = tools.commands
    outcome.candidates = len(tools.candidates)
    if outcome.replay is not None:
        outcome.reproduced = len(outcome.replay.reproduced)
        outcome.discarded = len(outcome.replay.discarded)
    if queue is not None and session.opened:
        ids = {c.id for c, _ in outcome.replay.reproduced} if outcome.replay else set()
        taskflow.finalize(queue, ids, outcome.recording)
        outcome.tasks = queue.records
        outcome.task_doc = taskrun.document(queue.plan.mode, queue.plan.digest, queue.records)
    if session.opened:
        record_outcomes(outcome, tools, out_run_dir / "hunt", redactor)
    outcome.seconds = deps.monotonic() - started
    if queue is not None and tools.reserve_tasks and settings.max_usd is not None:
        outcome.wrapup = {  # AD-406: summed over the tasks that ran with the reserve
            "entered": tools.wrapup_started,
            "reserve_usd": round(reserve_usd(settings.max_usd), 6),
            "reported_after": tools.wrapup_reported,
            "tasks": tools.wrapup_tasks,
            "spent": None,
        }
    elif caps.reserve and settings.max_usd is not None and queue is None:
        outcome.wrapup = {
            "entered": tools.wrapup_started,
            "reserve_usd": round(reserve_usd(settings.max_usd), 6),
            "reported_after": len(tools.candidates) - tools.wrapup_base
            if tools.wrapup_started
            else 0,
            "spent": tools.wrapup_spent,
        }
    outcome.wrapup_unavailable = settings.driver == "claude-code" and settings.max_usd is not None
    if session.egress is not None:
        outcome.egress = session.egress
        write_egress(out_run_dir / "hunt", session.egress, redactor)
    outcome.notes = (
        notes
        + session.canary_notes
        + session.box_notes
        + sweep_secrets(deps.runner, out_run_dir / "hunt", redactor)
        + ([framing.NOTE] if session.opened else [])
        + ([m] if model is not None and (m := model.keep_note()) else [])
    )
    return _finish(prepared, flags, deps, redactor, outcome, f"{base}/hunt/commands.log", stdout)


def _stopped_early(
    exc: BaseException,
    refused: bool,
    prepared: Prepared,
    flags: HuntFlags,
    deps: HuntDeps,
    redactor: Redactor,
    outcome: Outcome,
    queue: taskflow.Queue | None,
    stdout: TextIO,
) -> None:
    """AD-426: the hunt ended by an interrupt or an unexpected error and the session is down.
    Write the hunter row (`failed`, with the reason) and the tasks not run, best effort: the
    caller re-raises `exc` whatever happens here. A refused driver is the usage error, not this."""
    if refused or isinstance(exc, UsageError | DriverRefused):
        return
    if isinstance(exc, KeyboardInterrupt):
        reason = "interrupted"
    else:
        reason = " ".join(redactor.text(f"crashed: {type(exc).__name__}: {exc}").split())[:300]
    stop = Outcome("failed", reason)
    stop.commands = outcome.commands
    stop.seconds = outcome.seconds
    with contextlib.suppress(Exception):
        if queue is not None:
            for r in queue.records:
                if r.ended == "planned":
                    r.state, r.reason, r.ended = "not_tested", "interrupted", "skipped"
                elif r.ended == "interrupted":
                    r.state, r.reason = "tested", "interrupted"
            queue.save()  # still provisional: no replay, no `clean` (criterion 20)
            stop.tasks = queue.records
            stop.task_doc = taskrun.document(queue.plan.mode, queue.plan.digest, queue.records)
            stop.candidates = len(queue.totals.candidates)
            stop.commands = queue.totals.commands
    with contextlib.suppress(Exception):
        stop.notes = list(outcome.notes)
        _finish(prepared, flags, deps, redactor, stop, None, stdout)


def record_outcomes(outcome: Outcome, tools: HuntTools, hunt_dir: Path, redactor: Redactor) -> None:
    """AD-319, AD-325: the counts of the ledger entry, `hunt/outcomes.json`, the recordings and
    `hunt/coverage.json`, from the replay result, the refusals the tools recorded and the
    recorder's exchanges."""
    replay = outcome.replay or ReplayResult()
    flaky = {
        c.id
        for c, _ in replay.reproduced
        if replay.stats.get(c.id) is not None and replay.stats[c.id].reliability == "flaky"
    }
    document = outcomes_mod.build(
        tools.candidates,
        replay.reproduced,
        replay.discarded,
        replay.details,
        tools.rejections,
        flaky,
    )
    outcome.flaky = len(flaky)
    outcome.rejected = len(tools.rejections)
    outcome.rejections = reasons.count(r.code for r in tools.rejections)
    outcome.discards = reasons.count(code for _, code in replay.discarded)
    mask = redactor.text
    outcome.discard_list = [
        {
            "id": c.id,
            "title": mask(c.title),
            "code": code,
            "detail": mask(replay.details.get(c.id, "")),
        }
        for c, code in replay.discarded
    ]
    outcome.oracles = run_oracles(outcome)
    outcome.quotes = run_quotes(outcome, redactor.text)
    outcomes_mod.write(hunt_dir, document, redactor)
    outcome.coverage = coverage_mod.build(
        coverage_mod.read_urls(hunt_dir.parent),
        taskview.live_paths(outcome.recording),
        tools.candidates,
        taskview.cells(outcome.task_doc["tasks"]) if outcome.task_doc else None,
    )
    coverage_mod.write(hunt_dir, outcome.coverage, redactor)
    coverage_mod.write_recordings(hunt_dir, outcome.recording, redactor)


def run_oracles(outcome: Outcome) -> dict[str, dict[str, Any]]:
    """AD-323: the fact oracle of each reproduced candidate, over the recorder's exchanges of its
    passing runs (a candidate with `oob_claim`: over the canary's answer for those runs). No
    exchange of a run that was not labelled or not recorded is ever read."""
    replay = outcome.replay
    if replay is None:
        return {}
    results: dict[str, dict[str, Any]] = {}
    for candidate, _path in replay.reproduced:
        runs: list[oracles.OracleRun] = []
        oob: list[str | None] = []
        for rec in passing_runs(replay.records.get(candidate.id, [])):
            oob.append(rec.oob)
            label = run_label(candidate.id, rec.round)
            seen = [e for e in outcome.recording or [] if e.get("label") == label]
            ok = outcome.recording is not None and rec.marked
            runs.append(oracles.OracleRun(seen if ok else None, rec.nonce))
        if candidate.oob_claim:  # oob-canary S3: the callback replaces the class check
            results[candidate.id] = oracles.evaluate_oob(oob).json()
            continue
        results[candidate.id] = judge(replay, candidate, runs, outcome.recording)
    return results


def _replay_clock(
    started: float, max_minutes: float, now: Callable[[], float] = time.monotonic
) -> Callable[[], float]:
    """Seconds the replay may still use (AD-072): what is left of `max_minutes`, but never less than
    one PoC timeout counted from the start of the replay, so a hunt cut off by the time limit
    (criterion 26) still replays what it found."""
    replay_started = now()
    deadline = max(started + max_minutes * 60, replay_started + REPLAY_TIMEOUT_S)
    return lambda: deadline - now()


def _drive(
    driver: Driver,
    endpoint: Any,
    tools: HuntTools,
    caps: Caps,
    brief: str,
    source: str = "hunter",
) -> Outcome:
    kind = "driver" if source == "hunter" else None
    driver.start(brief, endpoint)  # DriverRefused propagates: exit 2 after the teardown
    reported = -1
    while True:
        progress = driver.progress()
        if tools.steps != reported:
            reported = tools.steps
            minutes = (caps.clock() - caps.started) / 60
            cost = _cost_text(progress.cost_usd, progress.estimated_usd)
            runlog.emit(
                source,
                f"progress: steps {tools.steps}/{caps.max_steps}, minutes {minutes:.1f}/"
                f"{caps.max_minutes:g}, cost {cost}",
                kind=kind,
            )
        if progress.finished:
            return Outcome("ran")
        if getattr(tools, "stop_turn", False):  # only the attack toolset ends its own turn (P5)
            return Outcome("ran")
        if tools.step_limit_hit:
            runlog.emit(source, f"ceilings reached: {STEPS}", kind=kind, level="warn")
            return Outcome("ran", STEPS)
        reason = caps.reached()  # budget (25) or time (26)
        if reason is not None:
            runlog.emit(source, f"ceilings reached: {reason}", kind=kind, level="warn")
            return Outcome("ran", reason)
        time.sleep(POLL_S)


def _cost_text(cost: float | None, estimate: float | None = None) -> str:
    if cost is not None:
        return f"${cost:.4f}"
    return "unknown" if estimate is None else f"~${estimate:.2f} est."


def _merge(outcome: Outcome, result: Any, caps: Caps, tools: HuntTools) -> Outcome:
    outcome.cost_usd = result.cost_usd
    outcome.structured = getattr(result, "structured", None)
    if result.status == "error":
        outcome.status, outcome.reason = "failed", result.reason or "driver error"
    elif getattr(result, "refused", False) and tools.commands == 0:
        outcome.status, outcome.reason = "failed", "model refused the task before the first command"
    elif result.status == "stopped" and outcome.reason is None:
        outcome.status, outcome.reason = "failed", "driver stopped without a result"
    elif outcome.reason is None:
        # the driver finished by itself: a ceiling the agent ran into still names the reason
        spent = result.cost_usd
        if caps.max_usd is not None and spent is not None and spent >= caps.max_usd:
            outcome.reason = BUDGET
        elif caps.time_reached():
            outcome.reason = TIME
        else:
            outcome.reason = tools.limit_hit
    return outcome


def _save_target_logs(session: HuntSession, hunt_dir: Path, redactor: Redactor) -> None:
    target = hunt_dir / "target"
    target.mkdir(parents=True, exist_ok=True)
    for service, text in session.target_logs().items():
        (target / f"{service}.log").write_text(redactor.text(text), encoding="utf-8")


def _flaky_note(outcome: Outcome, finding_id: str) -> str:
    """Criterion 22: ` - flaky 2/3` beside a finding that passed 1 to N-1 of N runs; criteria
    46 and 47: what the oracle said, never hidden."""
    rel = outcome.replay.stats.get(finding_id) if outcome.replay else None
    text = ""
    if rel is not None and rel.reliability == "flaky":
        text = f" - flaky {rel.passed}/{rel.runs}"
    said = oracles.note(outcome.oracles.get(finding_id))
    text += f" - {said}" if said else ""
    heard = quotes_mod.label(outcome.quotes.get(finding_id))
    return text + (f" - {heard}" if heard else "")


def _finish(
    prepared: Prepared,
    flags: HuntFlags,
    deps: HuntDeps,
    redactor: Redactor,
    outcome: Outcome,
    log_ref: str | None,
    stdout: TextIO,
) -> int:
    entry = ledger_entry(prepared.settings, outcome, log_ref, prepared.recipe.auth)
    reproduced = outcome.replay.reproduced if outcome.replay else []
    if prepared.memory is not None:
        run_name = run_dir_for(prepared.out).name
        for candidate, _path in reproduced:  # criterion 9: structured fields only
            record_technique(
                prepared.memory, cwe=candidate.cwe, rule=None, finding_id=candidate.id, run=run_name
            )
    code, reason = write_result(
        prepared,
        entry,
        flags.fail_on,
        redactor,
        deps.now(),
        reproduced,
        flags.sarif,
        flags.baseline,
        flags.snapshot,
        outcome.replay.stats if outcome.replay else None,
        outcome.oracles,
        outcome.quotes,
    )
    known = {f["id"] for f in prepared.document["findings"]}
    cost = "unknown" if outcome.cost_usd is None else f"${outcome.cost_usd:.4f}"
    if outcome.charged_usd is not None and outcome.charged_usd != outcome.cost_usd:
        cost += f" (budget charged ${outcome.charged_usd:.4f})"
    state = outcome.status + (f" ({outcome.reason})" if outcome.reason else "")
    if flags.json_out:
        report = outcomes_mod.hunt_json(
            outcome.status,
            outcome.reason,
            outcome.cost_usd,
            outcome.commands,
            outcome.candidates,
            outcome.reproduced,
            outcome.flaky,
            outcome.discard_list,
            outcome.rejections,
            code,
            **(
                {"coverage": coverage_mod.counts(outcome.coverage)}
                if outcome.coverage is not None
                else {}
            ),
            **({"egress": egress_summary(outcome.egress)} if outcome.egress is not None else {}),
            **(taskview.json_entries(outcome.task_doc) if outcome.task_doc else {}),
            **(
                {"charged_usd": round(outcome.charged_usd, 6)}
                if outcome.charged_usd is not None
                else {}
            ),
            **({"wrapup": wrapup_block(outcome.wrapup)} if outcome.wrapup is not None else {}),
            quotes=quote_counts(outcome),
        )
        print(json.dumps(redactor.walk(report), ensure_ascii=False), file=stdout)
        return code
    lines = [
        f"hunter: {state}",
        f"  driver {prepared.settings.driver}, model {prepared.settings.model}, cost {cost}, "
        f"time {outcome.seconds:.0f}s",
        f"  commands {outcome.commands}, candidates {outcome.candidates}, "
        f"reproduced {outcome.reproduced}, discarded {outcome.discarded}",
        *(
            line
            for line in (
                outcomes_mod.proof_line("not_proven", outcome.discards, outcome.rejections),
                outcomes_mod.proof_line("refused", outcome.discards, outcome.rejections),
                coverage_mod.summary(outcome.coverage) if outcome.coverage else None,
                taskrun.summary_line(outcome.tasks, prepared.plan.mode == "queue")
                if outcome.tasks is not None and prepared.plan is not None
                else None,
                taskrun.MODE_NOTE if prepared.plan is not None else None,
                egress_line(outcome.egress),
                wrapup_line(outcome, prepared.settings.max_usd),
            )
            if line
        ),
        *(
            f"  new {c.severity} {c.title} - poc {path}{_flaky_note(outcome, c.id)}"
            for c, path in reproduced
            if c.id not in known
        ),
        *(
            f"  merged {c.severity} {c.title} - poc {path}{_flaky_note(outcome, c.id)}"
            for c, path in reproduced
            if c.id in known
        ),
        f"output: {prepared.out}",
        f"exit {code}: {reason}",
    ]
    print(redactor.text("\n".join(lines)), file=stdout)
    return code


HOOKS = taskflow.Hooks(_drive, _merge, make_driver, Outcome)
