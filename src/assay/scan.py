"""Steps 2-7 of the path: checkout, static and dynamic stages, normalization, ledger, gate.
Writes nothing itself."""

from __future__ import annotations

import os
import re
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay import __version__, config_trust, repo_tool_config, rules, runlog, scope_trust, suppress
from assay.base_missed import FIELD as MISSED_FIELD
from assay.base_missed import missed_by_base, notice
from assay.checkout import Target, open_target
from assay.config import (
    CONFIG_NAME,
    FileConfig,
    ScanOptions,
    UsageError,
    default_tools,
    load_config,
    trigger_scoped,
)
from assay.controls import trust as controls_trust
from assay.controls.advisory import advisory
from assay.controls.probes.apply import merge_probes
from assay.dynamic import probes_stage
from assay.dynamic.docker import DockerOps
from assay.dynamic.probes_stage import ProbesResult
from assay.dynamic.recipe import (
    Compose,
    load_compose,
    validate_auth,
    validate_base_url,
    validate_compose,
)
from assay.dynamic.stage import Clock, DynamicResult, run_stage, tools_for
from assay.gate import (
    DEFAULT_FAIL_ON,
    NO_RECIPE,
    NO_SOCKET,
    STATIC_ONLY,
    UNTRUSTED_RECIPE,
    Verdict,
    annotate,
    decide,
    decide_new_only,
    stale_text,
)
from assay.globalconfig import load_global
from assay.grounding import LIMIT, GroundingContext, ground_document
from assay.grounding.fingerprint import compute_all
from assay.merge import link_osv, link_sast, link_sqli, link_xss, merge_by_id
from assay.model import SCHEMA_VERSION, CoverageEntry, Finding, sort_findings
from assay.noise import classify_document
from assay.noise import policy as noise_policy
from assay.noise_learn import load_priors
from assay.osvscan import remedy
from assay.output import assay_base
from assay.redact import Redactor, token_values
from assay.runner import Runner, run_binary
from assay.scope import (
    DEFAULT_INCLUDE,
    GlobError,
    Scope,
    filter_findings,
    resolve_paths,
    resolve_scope,
    restrict_scope,
    scoped_files,
)
from assay.speed import incremental
from assay.speed.budget import default_jobs, rule_workers
from assay.speed.budget import shares as budget_shares
from assay.speed.cache import RUNNER_CACHED, CachingRunner, ToolCache
from assay.speed.plan import PHASE_A
from assay.speed.sched import run_phases
from assay.speed.skips import skipped_tools
from assay.speed.store import Store, tools_root
from assay.supply_chain.policy.settings import resolve as resolve_policy
from assay.tools import (
    agent_config,
    checkov,
    codeql,
    controls,
    gitleaks,
    kube_linter,
    opengrep,
    osv,
    semgrep,
    sg_coverage,
    supply_chain,
    trivy,
    trufflehog,
    zizmor,
)
from assay.tools import (
    licenses as licenses_tool,
)
from assay.tools.base import ToolContext, ToolRun, parse_version
from assay.tools.locate import binary_note
from assay.tools.locate import locate as locate_binary

ToolFn = Callable[[ToolContext], ToolRun]

# order of the static stage; each entry: (name, kinds it covers, adapter)
STATIC_TOOLS: list[tuple[str, list[str], ToolFn]] = [
    ("trivy", ["sca", "iac"], trivy.run),
    ("gitleaks", ["secret"], gitleaks.run),
    ("trufflehog", ["secret"], trufflehog.run),
    ("semgrep", ["sast"], semgrep.run),
    ("opengrep", ["sast"], opengrep.run),
    ("codeql", ["sast"], codeql.run),
    ("zizmor", ["iac"], zizmor.run),
    ("checkov", ["iac"], checkov.run),
    ("kube-linter", ["iac"], kube_linter.run),
    ("licenses", ["license"], licenses_tool.run),
    ("supply-chain", ["supply-chain"], supply_chain.run),
    ("osv", ["sca"], osv.run),
    ("agent-config", ["agent-config"], agent_config.run),
    # last: it reads the CodeQL and Semgrep findings of the same run (app-controls S3a)
    ("controls", ["sast"], controls.run),
]


BINARY_TOOLS = frozenset(
    {
        "trivy",
        "gitleaks",
        "trufflehog",
        "semgrep",
        "opengrep",
        "codeql",
        "zizmor",
        "checkov",
        "kube-linter",
    }
)
STATIC_NAMES = frozenset(name for name, _kinds, _fn in STATIC_TOOLS)

IMAGE_ENV = "ASSAY_IN_IMAGE"  # set to 1 by docker/assay/Dockerfile
DOCKER_SOCKET = "/var/run/docker.sock"


@dataclass
class Environment:
    """Where assay itself runs: on a host, or inside the assay image (door 10)."""

    in_container: bool = False
    docker_socket: bool = True


def detect_environment() -> Environment:
    """Inside the image, the dynamic stage needs the Docker socket mounted at its usual path."""
    if os.environ.get(IMAGE_ENV) == "1":
        return Environment(in_container=True, docker_socket=Path(DOCKER_SOCKET).exists())
    return Environment()


@dataclass
class Deps:
    runner: Runner = run_binary
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    static_tools: list[tuple[str, list[str], ToolFn]] = field(
        default_factory=lambda: list(STATIC_TOOLS)
    )
    docker: Callable[[Runner], DockerOps] = DockerOps
    clock: Clock = field(default_factory=Clock)
    environment: Environment = field(default_factory=detect_environment)
    http: Any = None  # supply-chain HTTP fetcher; None means the real one
    code_analysis: bool = True  # supply-chain S3: download and read every package
    dependency_policy: bool = True  # dependency-policy: cooldown and withdrawn warnings
    cache_dir: Path | None = None  # supply-chain cache root; None: the default (door 5)
    # the `paths` block of ~/.assay/config.yaml (global-config feature): a PathsConfig or the
    # same mapping. None until that file is read.
    global_paths: Any = None
    # the parsed ~/.assay/config.yaml (a GlobalConfig); None: read it from $ASSAY_HOME
    global_config: Any = None
    # cve-enrichment: the HTTP fetcher of `--intel-refresh` (None: the real one) and the vulndb
    # directory (None: ASSAY_VULNDB_DIR or ~/.assay/vulndb)
    intel_http: Any = None
    intel_dir: Path | None = None
    # where a tool binary comes from, for the ledger (criterion 26)
    locate: Callable[[str], tuple[str, str] | None] = locate_binary


@dataclass
class ScanResult:
    document: dict[str, Any]
    verdict: Verdict
    runs: list[ToolRun]
    redactor: Redactor
    findings: list[Finding]
    coverage: list[CoverageEntry]
    dynamic: DynamicResult | None = None
    # the target's own assay.yaml narrows the scope: the summary says so (review P3)
    repo_scope: bool = False
    # --baseline: how many findings the run introduced, and the base tools that could not run
    introduced: int | None = None
    baseline_incomplete: tuple[str, ...] = ()
    not_rechecked: str = ""  # --baseline: base findings a tool that did not run could not re-check
    # suppressions: lines for stderr (ignored file, expired suppressions); never a secret value
    warnings: list[str] = field(default_factory=list)
    snapshot: suppress.Snapshot | None = None  # the suppressions this scan applied (criterion 37)


Progress = Callable[[str, ToolRun], None]


def merge_options(
    opts: ScanOptions,
    file_cfg: FileConfig,
    flags_given: set[str],
    global_cfg: Any = None,
    from_repo: bool = False,
    recipe_inside: bool = False,
) -> ScanOptions:
    """A flag wins over assay.yaml, assay.yaml over ~/.assay/config.yaml, that over the default."""
    for name in ("fail_on", "tools"):
        if name in flags_given:
            continue
        value = getattr(file_cfg, name)
        if value is None and global_cfg is not None:
            value = getattr(global_cfg, name)
        if value is not None:
            setattr(opts, name, list(value) if name == "tools" else value)
            if getattr(file_cfg, name) is not None and from_repo:  # head-config-trust door 1
                setattr(opts, f"repo_{name}", list(value) if name == "tools" else value)
    _merge_rules(opts, file_cfg, flags_given, global_cfg, from_repo)
    # triggers (criterion 8): a trigger scan is static and never reads the repository's recipe
    # --static-only: the same, asked for by the caller
    static = opts.trigger is not None or opts.static_only
    if opts.recipe is None and file_cfg.run is not None and not static:
        # a recipe the target carries builds and starts the target's code: only when the operator
        # says so (AD-270 for a pull request, AD-560 for every scan)
        pr_mode = opts.baseline is not None or opts.untrusted_repo_config
        if recipe_inside and not opts.trust_repo_recipe:
            opts.recipe_untrusted = file_cfg.run.compose
        else:
            opts.recipe = file_cfg.run
            opts.recipe_by_flag = recipe_inside and pr_mode
    opts.paths = file_cfg.paths
    opts.repo_dependency_policy = file_cfg.repo_dependency_policy
    return opts


def _merge_rules(
    opts: ScanOptions,
    file_cfg: FileConfig,
    flags_given: set[str],
    global_cfg: Any,
    from_repo: bool,
) -> None:
    """`codeql.suite` and `semgrep.rulesets`: flag over file over global. The repository's own
    file is not a trusted layer: its value is kept apart and can only broaden (see `execute`)."""
    for key, attr, sub in (
        ("codeql.suite", "codeql_suite", ("codeql", "suite")),
        ("semgrep.rulesets", "semgrep_rulesets", ("semgrep", "rulesets")),
    ):
        if key in flags_given:
            continue

        def pick(cfg: Any, sub: tuple[str, str] = sub) -> Any:
            block = getattr(cfg, sub[0], None) if cfg is not None else None
            return getattr(block, sub[1], None) if block is not None else None

        mine = pick(file_cfg)
        value = pick(global_cfg)
        if mine is not None and from_repo:
            setattr(opts, f"repo_{attr}", list(mine) if isinstance(mine, list) else mine)
        elif mine is not None:
            value = mine
        if value is not None:
            setattr(opts, attr, list(value) if isinstance(value, list) else value)
    mine = getattr(file_cfg, "controls", None)
    opts.controls = getattr(global_cfg, "controls", None) if global_cfg is not None else None
    if mine is not None and from_repo:
        opts.repo_controls = mine  # broaden only; its `accepted` is ignored in `execute`
    elif mine is not None:  # a --config file the caller chose is a trusted layer
        opts.controls = mine
    lic = getattr(file_cfg, "licenses", None)
    opts.licenses = getattr(global_cfg, "licenses", None) if global_cfg is not None else None
    if lic is not None and from_repo:
        opts.repo_licenses = lic
    elif lic is not None:
        opts.licenses = lic


def resolve_config(
    opts: ScanOptions, target: Target, flags_given: set[str], global_cfg: Any = None
) -> ScanOptions:
    path = opts.config if opts.config is not None else target.path / CONFIG_NAME
    if opts.config is not None or path.exists():
        file_cfg = load_config(path)
        if opts.recipe_root is None and file_cfg.run is not None and opts.trigger is None:
            opts.recipe_root = path.parent.resolve()
        inside = opts.config is None or config_trust.config_inside(path, target.path)
        return merge_options(
            opts, file_cfg, flags_given, global_cfg, opts.config is None, recipe_inside=inside
        )
    return merge_options(opts, FileConfig(), flags_given, global_cfg)


def _engine_version(
    tool: str, opts: ScanOptions, deps: Any, kinds: tuple[str, ...] = ("sast",)
) -> tuple[bool, str | None]:
    """(installed, version) of `semgrep` / `opengrep`, read once per run and only when the tool is
    selected. A tool that does not run, or that is not installed, has no say (the missing binary
    is already `failed: not installed`)."""
    if _selected(opts, tool, list(kinds)) is not None:
        return False, None
    out = deps.runner([tool, "version" if tool == "kube-linter" else "--version"], timeout=60)
    if out.missing:
        return False, None
    return True, parse_version(out.stdout + "\n" + out.stderr) if out.rc == 0 else None


def iac_engines() -> tuple[str, ...]:
    return (checkov.NAME, kube_linter.NAME)


def iac_pin(tool: str) -> str | None:
    return (checkov if tool == checkov.NAME else kube_linter).pinned_version()


def _default_ignore(
    tool: str, target: Path, harden: bool, probe: tuple[bool, str | None]
) -> tuple[bool, str | None]:
    """AD-279: (flag on, loud note) for the tool's built-in default ignore; nothing when the tool
    does not run or is not installed."""
    installed_ok, installed = probe
    if not installed_ok:
        return False, None
    mod = semgrep if tool == "semgrep" else opengrep
    pinned = mod.pinned_version()
    return sg_coverage.default_plan(
        tool, target, harden, pinned is not None and installed == pinned, installed, pinned
    )


def _selected(opts: ScanOptions, tool: str, kinds: list[str]) -> str | None:
    """Why a tool does not run, or None when it runs."""
    if tool not in opts.tools:
        return "disabled"
    if opts.only is not None and not set(kinds) & set(opts.only):
        return "disabled by --only"
    return None


def prepare_recipe(opts: ScanOptions, target: Target, env: Environment) -> Compose | None:
    """Load and check the recipe before any tool or container runs (criterion 33: exit 2)."""
    if opts.recipe is None:
        return None
    root = opts.recipe_root or target.path
    compose = load_compose(opts.recipe, root)
    validate_compose(compose, target.path, sibling_mode=env.in_container)
    validate_base_url(opts.recipe, compose)
    validate_auth(opts.recipe, compose)
    return compose


def execute(
    opts: ScanOptions,
    deps: Deps,
    flags_given: set[str] | None = None,
    progress: Progress | None = None,
    on_start: Callable[[], None] | None = None,
) -> ScanResult:
    started = deps.now()
    env_secrets = (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "ASSAY_NVD_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
    )
    redactor = Redactor(os.environ.get(k) for k in env_secrets)
    runs: list[ToolRun] = []
    dynamic: DynamicResult | None = None
    with open_target(
        opts.target, opts.ref, deps.runner, follow_redirects=not opts.untrusted_repo_config
    ) as target:
        global_cfg = deps.global_config if deps.global_config is not None else load_global()
        opts = resolve_config(opts, target, flags_given or set(), global_cfg)
        # AD-108: one snapshot of the user's suppressions, read here and never again
        snapshot = suppress.load_for_scan(
            assay_base(opts.target).parent, target.path, opts.suppressions
        )
        compose = prepare_recipe(opts, target, deps.environment)
        agent_policy, agent_warnings = _agent_policy(opts, global_cfg, target.path)
        policy_settings = None
        if deps.dependency_policy:  # AD-227: the operator's block; the repository may only raise
            policy_settings, policy_warnings = resolve_policy(
                getattr(global_cfg, "dependency_policy", None), opts.repo_dependency_policy
            )
            for line in policy_warnings:
                print(line, file=sys.stderr)
        # AD-153: the trust rule is for the file the target carries; a `--config` file was chosen
        # by the caller (a base-ref copy, say), so its `paths` is a trusted layer
        ignored: list[dict[str, str]] = []
        if opts.config is None:
            opts.paths, ignored = scope_trust.apply(
                opts.paths,
                opts.baseline.document if opts.baseline is not None else None,
                drop_all=opts.no_repo_scope or opts.untrusted_repo_config,
            )
        # head-config-trust (AD-235): a head `tools` or `fail_on` may not lower coverage or the gate
        config_ignored: list[dict[str, str]] = []
        if opts.config is None:
            opts.tools, opts.fail_on, config_ignored = config_trust.apply(
                opts.repo_tools,
                opts.repo_fail_on,
                opts.baseline.document if opts.baseline is not None else None,
                untrusted=opts.untrusted_repo_config,
                fallback_tools=list(global_cfg.tools) if global_cfg.tools else default_tools(),
                fallback_fail_on=global_cfg.fail_on or DEFAULT_FAIL_ON,
                tools=opts.tools,
                fail_on=opts.fail_on,
            )
        # app-controls S1 (AD-296, AD-297): the repository may only broaden the CodeQL suite and
        # add Semgrep rulesets; the flag and the global config may narrow
        opts.codeql_suite, suite_ignored = rules.resolve_suite(
            opts.codeql_suite, opts.repo_codeql_suite
        )
        opts.semgrep_rulesets, set_ignored = rules.resolve_rulesets(
            opts.semgrep_rulesets, opts.repo_semgrep_rulesets
        )
        config_ignored += suite_ignored + set_ignored
        # app-controls S3a (criteria 29, 30): the repository may only enable more controls or turn
        # a gate on; `controls.accepted` comes from the global config or the base run only
        controls_settings, controls_ignored = controls_trust.resolve(
            _controls_layer(opts.controls),
            _controls_layer(opts.repo_controls),
            (opts.repo_controls.accepted or []) if opts.repo_controls is not None else [],
            opts.baseline.document if opts.baseline is not None else None,
            untrusted=opts.untrusted_repo_config,
        )
        config_ignored += controls_ignored
        # sbom-licences S2 (AD-313): the repository may only add to `licenses.deny`
        licenses_policy, licenses_ignored = licenses_tool.resolve(
            _licenses_layer(opts.licenses),
            _licenses_layer(opts.repo_licenses),
            untrusted=opts.untrusted_repo_config,
        )
        config_ignored += licenses_ignored
        if opts.recipe_untrusted is not None:
            config_ignored.append(
                {
                    "key": "run",
                    "value": opts.recipe_untrusted,
                    "effective": "none (dynamic tools skipped)",
                    "reason": UNTRUSTED_RECIPE,
                }
            )
        config_added: list[dict[str, str]] = []
        config_gaps: list[str] = []
        if opts.config is None and not opts.untrusted_repo_config and opts.baseline is not None:
            base_doc = opts.baseline.document
            fb = list(global_cfg.tools) if global_cfg.tools else default_tools()
            config_added = config_trust.additions(opts.repo_tools, base_doc, fb)
            config_gaps = config_trust.baseline_gaps(opts.repo_tools, opts.repo_fail_on, base_doc)
        global_paths = deps.global_paths if deps.global_paths is not None else global_cfg.paths
        paths_kw: dict[str, Any] = {
            "global_layer": global_paths,
            "flag_include": opts.include,
            "flag_exclude": opts.exclude,
            "include_ignored": opts.include_ignored,
            "flag_skip": opts.skip,
            "flag_scan": opts.scan,
        }
        try:
            scope = resolve_scope(
                target.path,
                target.is_git,
                deps.runner,
                resolve_paths(repo=opts.paths, **paths_kw),
                opts.restrict_to,
            )
            repo_ledger = _repo_ledger(opts, target, deps, scope, paths_kw, ignored)
        except GlobError as exc:
            raise UsageError(f"scope: {exc}") from exc
        # head-config-trust (AD-236): a baseline run or --untrusted-repo-config starts the tools
        # as if the repository's own config and ignore files were absent
        harden = (
            opts.baseline is not None or opts.untrusted_repo_config or opts.harden_tool_config
        ) and not opts.trust_repo_tool_config
        # AD-239: one `--version` per selected engine and run decides the internal ignore flag
        probes = {t: _engine_version(t, opts, deps) for t in ("semgrep", "opengrep")}

        def pin_ok(tool: str, mod: Any) -> bool:
            pinned = mod.pinned_version()
            return probes[tool][0] and pinned is not None and probes[tool][1] == pinned

        semgrep_pin_ok = pin_ok("semgrep", semgrep)
        semgrep_off = harden and semgrep_pin_ok
        # AD-256: the same for Opengrep, which reads the same `.semgrepignore` files
        opengrep_pin_ok = pin_ok("opengrep", opengrep)
        opengrep_off = harden and opengrep_pin_ok
        # AD-279: the engines' own built-in default ignore is off in every mode (or says it is on)
        semgrep_default = _default_ignore("semgrep", target.path, harden, probes["semgrep"])
        opengrep_default = _default_ignore("opengrep", target.path, harden, probes["opengrep"])
        # Checkov and kube-linter always run on a sanitised copy when hardened,
        # even if the installed version differs from the pin (never fail open).
        iac_probes = {t: _engine_version(t, opts, deps, ("iac",)) for t in iac_engines()}
        iac_running = {t for t in iac_probes if _selected(opts, t, ["iac"]) is None}
        iac_closed = {
            t for t, (ok, _ver) in iac_probes.items() if harden and ok and t in iac_running
        }
        readers = [
            (n, off)
            for n, off in (("semgrep", semgrep_off), ("opengrep", opengrep_off))
            if n in opts.tools
        ]
        # the file is `neutralized` in the ledger only when every running reader has its flag
        ignore_closed = bool(readers) and all(off for _n, off in readers)
        tool_files = repo_tool_config.detect(
            target.path,
            harden,
            list(scoped_files(target.path, scope)) if harden else (),
            trusted_flag=opts.trust_repo_tool_config and opts.baseline is not None,
            semgrep_ignore_off=ignore_closed,
            gitleaksignore_closed=gitleaks.hardened_source(
                target.path, target.is_git, opts.history, harden
            ),
            iac_running=iac_running,
            iac_closed=iac_closed,
        )
        if on_start is not None:
            on_start()
        runner = deps.runner
        log = runlog.current()
        if log is not None:
            log.redactor = redactor  # the log masks with what this run learns
            runner = runlog.LoggingRunner(deps.runner, log)
        inc_decision, inc_scope = _incremental(opts, target, deps, scope, probes)
        with tempfile.TemporaryDirectory(prefix="assay-work-") as work:
            ctx = ToolContext(
                target=target.path,
                is_git=target.is_git,
                history=opts.history,
                history_refs=opts.history_refs,
                verification=opts.verification,
                active=opts.active,
                runner=runner,
                redactor=redactor,
                workdir=Path(work),
                http=deps.http,
                env={k: os.environ[k] for k in ("GITHUB_TOKEN",) if os.environ.get(k)},
                code_analysis=deps.code_analysis,
                dependency_policy=policy_settings,
                clock=deps.now,
                cache_dir=deps.cache_dir,
                scope=scope,
                agent_policy=agent_policy,
                harden_tool_config=harden,
                semgrep_ignore_off=semgrep_off,
                opengrep_ignore_off=opengrep_off,
                semgrep_default=semgrep_default,
                opengrep_default=opengrep_default,
                engine_version={t: p[1] for t, p in probes.items() if p[0]},
                codeql_suite=opts.codeql_suite,
                semgrep_rulesets=list(opts.semgrep_rulesets),
                controls=controls_settings,
                licenses=licenses_policy,
                osv_mode=global_cfg.osv.mode if global_cfg.osv is not None else "online",
                prior_runs=runs,
                # the pom.xml of a repository nobody trusts does not choose the servers to ask
                trivy_offline=opts.trivy_offline or opts.untrusted_repo_config,
                tool_scopes={n: inc_scope for n in incremental.ENGINES} if inc_scope else {},
            )
            speed = _static_stage(opts, deps, ctx, runs, progress)
            if inc_decision is not None:
                speed["incremental"] = inc_decision.active
                speed["incremental_detail"] = inc_decision.to_json()
            dynamic = _dynamic(ctx, opts, compose, deps)
            merge_probes(runs, dynamic)  # app-controls S3b: probe results and ZAP evidence
            for run in dynamic.runs:
                if run.status == "failed":
                    _log_status(run)
                runs.append(run)
                if progress is not None:
                    progress(run.tool, run)
        findings, coverage, dropped = _collect(runs, opts, scope)
        tracked = scope_trust.tracked_hidden(target.path, deps.runner, scope)
        if opts.baseline is not None:
            unread = scope_trust.unread_changes(
                target.path, deps.runner, scope, tracked, opts.baseline.document
            )
            if unread is not None:
                coverage.append(unread)
        # grounding S5 (criterion 49): the second match key, from this checkout, before it goes
        by_id = {f.id: f for f in findings}
        ground_ctx = GroundingContext(target.path)  # one read per source file for both uses
        fps = compute_all([f.to_json() for f in findings], ground_ctx)
        for fp_id, fp in fps.items():
            by_id[fp_id].snippet_fp = fp
        snapshot.today = started.astimezone(UTC).date()
        part = suppress.partition(findings, snapshot.entries, snapshot.today)
        findings = part.findings
        counted = [f for f in findings if f.id not in part.suppressed]
        # controls are advisory: only a control named in `controls.gate_ids` under `gate: true`
        # counts in the gate (criterion 29); the findings stay in the file either way
        counted = [f for f in counted if not _control_advisory(f, controls_settings)]
        new = None
        missed: frozenset[str] = frozenset()
        if opts.baseline is not None:
            missed = missed_by_base(
                opts.baseline.document,
                [f.to_json() for f in counted],
                target.path,
                deps.runner,
                opts.as_json(),
                __version__,
                {t: p[1] for t, p in probes.items() if p[0] and p[1]},
                {c.tool for c in coverage if c.status == "ran"},
            )
            if missed:
                print(f"assay: {notice(len(missed))}", file=sys.stderr)
            verdict, new = decide_new_only(counted, coverage, opts.fail_on, opts.baseline, missed)
        else:
            verdict = decide(counted, coverage, opts.fail_on)
        # criterion 36: under --baseline an expiry never changes the reason (it is a warning)
        expired_now = (
            [] if opts.baseline is not None else suppress.blocking_expired(part, opts.fail_on)
        )
        verdict = annotate(verdict, len(part.suppressed), expired_now)
        document = _document(
            opts, target, runs, findings, coverage, verdict, started, deps.now(), scope, dropped
        )
        document["run"]["speed"] = speed
        if repo_ledger is not None:
            document["scope"]["repo"] = repo_ledger
        if tracked is not None:
            document["scope"]["tracked_hidden"] = tracked
        repo_config = _repo_config(
            config_ignored, tool_files, config_added, config_gaps, opts.recipe_by_flag
        )
        if repo_config is not None:
            document["run"]["repo_config"] = repo_config
        controls_block = next((r.controls for r in runs if r.controls is not None), None)
        if controls_block is not None:  # additive v1 field (door 1)
            document["controls"] = controls_block
        _enrich_sca_inventory(document["findings"], runs)
        if upgrades := remedy.for_scan(document["findings"], runs):  # AD-465, additive v1
            document["remediation"] = upgrades
        if snapshot.exists:
            document["run"]["suppressions"] = part.summary(snapshot.source)
        # grounding S2 (criteria 16, 23, 25): while the checkout still exists
        skipped = ground_document(document, target.path, ctx=ground_ctx)
        if skipped:
            print(f"grounding skipped for {skipped} finding(s): limit {LIMIT}", file=sys.stderr)
            document["run"]["grounding"] = {"skipped": skipped}
        # false-positive-reduction S1 (criterion 1): advisory, never read by the gate above
        # S4: the user's own rule priors (home only, weak, never for a floor); corrupt = none
        rule_priors, priors_warning = load_priors()
        if priors_warning:
            print(f"assay: warning: {priors_warning}", file=sys.stderr)
        classify_document(
            document, {f.id: f.noise_facts for f in findings if f.noise_facts}, rule_priors
        )
        policy_below = _gate_policy(opts, global_cfg)
        if policy_below is not None:  # S7 (AD-131): opt-in, home or flag only, never silent
            verdict = _policy_verdict(
                document, counted, coverage, opts, policy_below, part, expired_now, new, missed
            )
        intel_lines = _intel(document, opts, deps, global_cfg, started)
        intel_lines += _attack_map(document, deps)  # attack-map: display only
        if new is not None:
            document["run"]["baseline"] = {
                "id": opts.baseline.id,
                "commit": opts.baseline.document.get("target", {}).get("commit"),
                "introduced": len(new.ids),
                "new_ids": sorted(new.ids),
                "moved": new.moved,
            }
            if missed:  # additive: what the comment, the check and a re-gate read
                document["run"]["baseline"][MISSED_FIELD] = sorted(missed)
            if new.not_rechecked:  # dynamic-trust (AD-271): open, not Fixed
                document["run"]["baseline"]["not_rechecked"] = list(new.not_rechecked)
                # what a re-gate of this document needs to keep the same verdict
                document["run"]["baseline"]["not_rechecked_gate"] = [
                    [tool, severity, verified] for tool, severity, verified in new.stale
                ]
            if new.moved:
                print(f"{new.moved} finding(s) moved (same code, new line)", file=sys.stderr)
    redactor.add(*sorted(token_values(document)))
    block = redactor.document_block()
    if block is not None:  # the memory limits of the masking, counted and visible (never silent)
        document["run"]["redaction"] = block
    document = redactor.walk(document)
    return ScanResult(
        document,
        verdict,
        runs,
        redactor,
        findings,
        coverage,
        dynamic,
        repo_scope=opts.config is None and _repo_narrows(opts.paths),
        introduced=len(new.ids) if new is not None else None,
        baseline_incomplete=new.incomplete if new is not None else (),
        not_rechecked=stale_text(new.stale) if new is not None else "",
        warnings=[
            *[scope_trust.warning(item) for item in ignored],
            *config_trust.warnings(config_ignored),
            *snapshot.warnings,
            *agent_warnings,
            *suppress.expired_notes(part),
            *suppress.ambiguous_notes(part),
            *intel_lines,
        ],
        snapshot=snapshot,
    )


def _incremental(
    opts: ScanOptions,
    target: Target,
    deps: Deps,
    scope: Scope,
    probes: dict[str, tuple[bool, str | None]],
) -> tuple[incremental.Decision | None, Scope | None]:
    """`--incremental` (scan-speed S4): the decision and, when active, the scope Semgrep and
    Opengrep read. Anything unsafe is a full scan with the reason on stderr, never an error."""
    if not opts.incremental:
        return None, None
    if opts.baseline is None:
        raise UsageError("--incremental needs --baseline")
    doc = opts.baseline.document
    base = str((doc.get("target") or {}).get("commit") or "")
    head = target.commit if target.is_git else None
    ancestor = changed = None
    if base and head:
        ancestor = incremental.is_ancestor(target.path, base, deps.runner)
        if ancestor:
            changed = incremental.changed_files(target.path, base, deps.runner)
    versions = {t: p[1] for t, p in probes.items() if p[0] and p[1]}
    decision = incremental.decide(
        doc, head, ancestor, changed, opts.as_json(), __version__, versions
    )
    narrowed = None
    if decision.active:
        try:
            narrowed = restrict_scope(target.path, scope, list(decision.files))
        except GlobError as exc:
            decision = incremental.Decision(False, f"the changed files leave no scope: {exc}")
    if narrowed is not None:
        print(f"assay: warning: {incremental.WARNING}", file=sys.stderr)
    else:
        print(
            f"assay: incremental scan not used ({decision.reason}); running a full scan",
            file=sys.stderr,
        )
    return decision, narrowed


def _static_stage(
    opts: ScanOptions,
    deps: Deps,
    ctx: ToolContext,
    runs: list[ToolRun],
    progress: Progress | None,
) -> dict[str, Any]:
    """Run the static tools phase by phase (scan-speed door 1) and fill `runs` in `static_tools`
    order, whatever order they finish in. Returns the additive `run.speed` block."""
    entries = deps.static_tools
    names = [name for name, _kinds, _fn in entries]
    jobs = opts.jobs if opts.jobs is not None else default_jobs()
    why_not = [_selected(opts, name, kinds) for name, kinds, _fn in entries]
    running = [n for n, why in zip(names, why_not, strict=True) if why is None]
    threads = budget_shares(jobs, running)
    seconds: dict[str, float] = {}
    cache = ToolCache(
        Store(tools_root(deps.cache_dir), off=opts.no_cache),
        ctx.target,
        ctx.scope,
        ctx.redactor,
        ctx.harden_tool_config,
        ctx.workdir,
        per_file=not ctx.tool_scopes,  # scan-speed-4: `--incremental` narrows by its own rules
    )

    def work(index: int) -> ToolRun:
        name, kinds, fn = entries[index]
        if why_not[index] is not None:
            return ToolRun(name, list(kinds)).skip(why_not[index] or "")  # no log source
        folder = ctx.workdir / name  # concurrent tools never share a writable folder
        folder.mkdir(parents=True, exist_ok=True)
        tool_ctx = replace(ctx, workdir=folder, threads=threads.get(name), cache=cache)
        if name == "supply-chain":
            tool_ctx = replace(tool_ctx, rule_workers=rule_workers(threads.get(name)))
        if name in ctx.tool_scopes:  # S4: this tool alone reads the narrowed scope
            tool_ctx = replace(tool_ctx, scope=ctx.tool_scopes[name])
        if name in RUNNER_CACHED:
            tool_ctx = replace(
                tool_ctx,
                runner=CachingRunner(ctx.runner, cache, name, ctx.engine_version.get(name)),
            )
        started = time.monotonic()
        if name not in BINARY_TOOLS:
            runlog.emit(name, f"{name} started", event="start")
        try:
            run = fn(tool_ctx)
        except Exception as exc:  # a crashing adapter is a failed tool, not a crash
            run = ToolRun(name, list(kinds)).fail(f"{name} adapter error: {exc}")
        seconds[name] = round(time.monotonic() - started, 1)
        hit = cache.summary(name)
        if hit is not None and hit["cache"] == "hit" and run.status == "ran":
            run.notes.append(hit["reason"])  # criterion 16: `from cache <key[:12]>`
        elif (
            hit is not None and hit["reason"].startswith("per-file reuse (") and run.status == "ran"
        ):
            run.notes.append("cache: " + hit["reason"])  # scan-speed-4 S1
        return run

    def done(index: int, run: ToolRun) -> None:
        name = entries[index][0]
        if run.status == "ran" and name in BINARY_TOOLS:
            note = binary_note(name, deps.locate)  # criterion 26: which binary ran
            if note:
                run.notes.append(note)
        if why_not[index] is None:
            _log_status(run, closes=name not in BINARY_TOOLS)
        if progress is not None:
            progress(name, run)

    def settle(results: dict[int, ToolRun]) -> None:
        # the readers of earlier runs (osv, controls) see them in `static_tools` order
        runs[:] = [results[i] for i in sorted(results)]

    def failed(index: int, exc: Exception) -> ToolRun:
        name, kinds, _fn = entries[index]
        return ToolRun(name, list(kinds)).fail(f"{name} adapter error: {exc}")

    run_phases(names, jobs, work, done, settle, failed)
    selected = {n for n, why in zip(names, why_not, strict=True) if why is None}
    secret = [r for r in runs if r.tool in PHASE_A and r.tool in selected]  # AD-538
    cache.flush(bool(secret) and all(r.status == "ran" for r in secret))
    skipped = skipped_tools(runs)
    return {
        **({"skipped": skipped} if skipped else {}),
        "jobs": jobs,
        "concurrent": jobs > 1,
        "threads": dict(sorted(threads.items())),
        "seconds": dict(sorted(seconds.items())),
        "cache": "off" if opts.no_cache else "on",
        "tools": {n: v for n in sorted(cache.events) if (v := cache.summary(n)) is not None},
    }


def _enrich_sca_inventory(findings: list[dict[str, Any]], runs: list[ToolRun]) -> None:
    """Attach `ecosystem`, `scope` and `direct` from the supply-chain inventory onto `sca`
    findings that omit them (Trivy/OSV), so priority scoring can distinguish dev vs prod and
    direct vs transitive dependencies."""
    inventory = next((r.inventory for r in runs if r.inventory is not None), None)
    if inventory is None:
        return
    by_exact: dict[tuple[str, str, str], Any] = {}
    by_pkg: dict[tuple[str, str], Any] = {}
    for dep in inventory.dependencies:
        norm_name = re.sub(r"[-_.]+", "-", dep.name).lower()
        norm_ver = (
            dep.version[1:]
            if len(dep.version) > 1 and dep.version[0] in ("v", "V") and dep.version[1].isdigit()
            else dep.version
        )
        by_exact[(dep.path, norm_name, norm_ver)] = dep
        by_pkg.setdefault((norm_name, norm_ver), dep)
    for f in findings:
        if f.get("kind") != "sca":
            continue
        loc = f.get("location")
        if not isinstance(loc, dict):
            continue
        pkg = loc.get("package")
        ver = loc.get("installed_version")
        if not (isinstance(pkg, str) and pkg and isinstance(ver, str) and ver):
            continue
        norm_name = re.sub(r"[-_.]+", "-", pkg).lower()
        norm_ver = ver[1:] if len(ver) > 1 and ver[0] in ("v", "V") and ver[1].isdigit() else ver
        dep = by_exact.get((str(loc.get("path") or ""), norm_name, norm_ver)) or by_pkg.get(
            (norm_name, norm_ver)
        )
        if dep is None:
            continue
        if loc.get("ecosystem") is None and dep.ecosystem:
            loc["ecosystem"] = dep.ecosystem
        if loc.get("scope") is None and dep.scope in ("production", "development", "ci", "build"):
            loc["scope"] = dep.scope
        if loc.get("direct") is None and isinstance(dep.direct, bool):
            loc["direct"] = dep.direct


def _licenses_layer(cfg: Any) -> licenses_tool.Layer | None:
    if cfg is None:
        return None
    return licenses_tool.Layer(
        tuple(cfg.allow) if cfg.allow is not None else None,
        tuple(cfg.deny) if cfg.deny is not None else None,
    )


def _controls_layer(cfg: Any) -> controls_trust.Layer | None:
    if cfg is None:
        return None
    return controls_trust.Layer(
        tuple(cfg.enabled) if cfg.enabled is not None else None,
        cfg.gate,
        tuple(cfg.gate_ids) if cfg.gate_ids is not None else None,
        tuple(cfg.accepted) if cfg.accepted is not None else None,
        getattr(cfg, "probes", None),
        getattr(cfg, "access", None),
    )


def _control_advisory(f: Finding, settings: controls_trust.Settings) -> bool:
    """True for a finding of the controls stage that the gate must not count."""
    return advisory(
        [s.tool for s in f.sources],
        str(f.references.get("control", "")),
        settings.gate,
        settings.gate_ids,
        f.rule_id,
        f.state,
    )


def _repo_config(
    ignored: list[dict[str, str]],
    tool_files: dict[str, Any] | None,
    added: list[dict[str, str]],
    gaps: list[str],
    recipe_by_flag: bool = False,
) -> dict[str, Any] | None:
    """`run.repo_config` (head-config-trust door 3): only the parts that have something to say."""
    out: dict[str, Any] = {}
    if ignored:
        out["ignored"] = ignored
    if added:
        out["additions"] = added
    if gaps:
        out["baseline_gaps"] = gaps
    if tool_files:
        out["tool_files"] = tool_files
    if recipe_by_flag:
        out["recipe"] = config_trust.RECIPE_HONORED
    return out or None


def _repo_ledger(
    opts: ScanOptions,
    target: Target,
    deps: Deps,
    scope: Scope,
    paths_kw: dict[str, Any],
    ignored: list[dict[str, str]],
) -> dict[str, Any] | None:
    """`scope.repo` (paths-exclude-trust door 2): what the repository's own `paths` block hid, and
    the entries of it that were ignored."""
    if opts.config is not None:  # a trusted --config file is not the repository's (AD-153)
        return None
    if not scope_trust.narrowing(opts.paths):
        return scope_trust.ledger(opts.paths, ignored, None)
    without = resolve_paths(repo=scope_trust.widened(opts.paths), **paths_kw)
    hidden = scope_trust.hidden_files(
        target.path, target.is_git, deps.runner, scope, without, opts.restrict_to
    )
    return scope_trust.ledger(opts.paths, ignored, hidden)


def _agent_policy(opts: ScanOptions, global_cfg: Any, target: Path) -> tuple[Any, list[str]]:
    """The MCP allowlist (AD-204): `~/.assay/config.yaml` `agent_config` and `--mcp-allow FILE`,
    never the repository. A bad list or a file inside the target is a `UsageError` (exit 2)
    before any tool runs."""
    from assay.agent_config import policy as mcp_policy

    block = getattr(global_cfg, "agent_config", None)
    home = None
    enforce = bool(block and block.mcp_allow_enforce)
    if block is not None and block.mcp_allow is not None:
        home = mcp_policy.parse_entries(block.mcp_allow, "agent_config.mcp_allow")
    flag = None
    if opts.mcp_allow is not None:
        try:
            flag, from_file = mcp_policy.load_file(opts.mcp_allow, target)
        except mcp_policy.PolicyError as exc:
            raise UsageError(str(exc)) from exc
        enforce = enforce or bool(from_file)
    enforce = enforce or opts.mcp_allow_enforce
    built = mcp_policy.build(home, flag, enforce=enforce)
    warnings = []
    if built is None and opts.mcp_allow_enforce:
        warnings.append("--mcp-allow-enforce has no effect: no MCP allowlist is configured")
    return built, warnings


def _gate_policy(opts: ScanOptions, global_cfg: Any) -> str | None:
    """The severity of the opt-in gate policy: the flag, else `~/.assay/config.yaml`; never the
    repository (its `noise` key is dropped when the file is read). None means off."""
    if opts.noise_gate_ignore_below is not None:
        return opts.noise_gate_ignore_below
    block = getattr(global_cfg, "noise", None)
    return block.gate_ignore_below if block is not None else None


def _policy_verdict(
    document: dict[str, Any],
    counted: list[Finding],
    coverage: list[Any],
    opts: ScanOptions,
    below: str,
    part: Any,
    expired_now: Any,
    new: Any,
    missed: frozenset[str] = frozenset(),
) -> Verdict:
    """The verdict again over the findings the policy does not leave out (S7, criteria 56, 60):
    under `--baseline` the rule applies to the introduced set. The reason names the count; the
    ignored ids go to `run.noise.policy`; the document's other fields are untouched."""
    among = new.ids if new is not None else {f.id for f in counted}
    ids = noise_policy.ignored_ids(document["findings"], below, among, opts.fail_on)
    kept = [f for f in counted if f.id not in ids]
    if opts.baseline is not None:
        verdict, _ = decide_new_only(kept, coverage, opts.fail_on, opts.baseline, missed)
    else:
        verdict = decide(kept, coverage, opts.fail_on)
    verdict = annotate(verdict, len(part.suppressed), expired_now)
    if ids:
        verdict = Verdict(verdict.code, verdict.reason + noise_policy.suffix(len(ids), below))
    noise_policy.record(document, below, ids)
    document["run"]["exit_code"] = verdict.code
    document["run"]["exit_reason"] = verdict.reason
    return verdict


def _intel(
    document: dict[str, Any], opts: ScanOptions, deps: Deps, global_cfg: Any, now: datetime
) -> list[str]:
    """cve-enrichment (AD-118): annotate from the vulndb cache when asked by `--intel`,
    `--intel-refresh` or the global `intel.enabled`; refresh first only with `--intel-refresh` or
    the global `intel.refresh`. Advisory: nothing here can change the verdict or the exit code, and
    a failure is a stderr line."""
    cfg = getattr(global_cfg, "intel", None)
    refresh = opts.intel_refresh or bool(cfg and cfg.refresh)
    if not (opts.intel or refresh or (cfg and cfg.enabled)):
        return []
    from assay.intel import update
    from assay.intel.annotate import annotate
    from assay.intel.store import Store

    max_age = cfg.max_age_days if cfg else 7
    lines: list[str] = []
    try:
        store = Store(deps.intel_dir) if deps.intel_dir is not None else Store()
        if refresh:
            try:
                http = deps.intel_http if deps.intel_http is not None else update.default_http()
                result = update.refresh_for(
                    document,
                    store,
                    http,
                    now,
                    max_age,
                    nvd_on=bool(cfg and cfg.nvd),
                    nvd_key=os.environ.get("ASSAY_NVD_API_KEY") or None,
                )
                lines += [*result.failures, *result.notes]
            except Exception as exc:  # the cache still annotates (criterion 23)
                lines.append(f"intel: refresh: {type(exc).__name__}: {exc}")
        lines += annotate(document, store, now.date(), max_age)
    except Exception as exc:  # intel is advisory: never a reason to fail a scan
        lines.append(f"intel: {type(exc).__name__}: {exc}")
    return lines


def _attack_map(document: dict[str, Any], deps: Deps) -> list[str]:
    """attack-map (AD-490): when `assay intel update --source capec --source attack` built the
    CWE index, name the ATT&CK techniques of each finding that has a CWE. No index: nothing is
    done and nothing is said. Display only; a failure is a stderr line, never a failed scan."""
    from assay.attackmap.annotate import annotate_document
    from assay.intel.store import Store

    try:
        return annotate_document(
            document, Store(deps.intel_dir) if deps.intel_dir is not None else Store()
        )
    except Exception as exc:
        return [f"attack: {type(exc).__name__}: {exc}"]


def _log_status(run: ToolRun, closes: bool = False) -> None:
    """The last event of a source says how it ended: `skip` and `fail` carry the reason;
    `closes` also ends a source whose adapter runs no binary (the supply-chain stage)."""
    from assay.output import log_stem

    source = log_stem(run.tool, run.kinds[0])
    if run.status == "skipped":
        runlog.emit(source, f"skipped: {run.reason}", event="skip")
    elif run.status == "failed":
        runlog.emit(source, f"failed: {run.reason}", event="fail", level="error")
    elif closes:
        runlog.emit(source, f"{run.tool} finished", event="end", rc=0)


def _repo_narrows(paths: Any) -> bool:
    """Does the repository's own `paths` block differ from the default scope?"""
    if paths is None:
        return False
    include = paths.include
    return bool(
        (include is not None and tuple(include) != DEFAULT_INCLUDE)
        or paths.exclude
        or paths.skip
        or paths.scan
        or paths.git_ignored == "scan"
    )


def _dynamic(
    ctx: ToolContext, opts: ScanOptions, compose: Compose | None, deps: Deps
) -> DynamicResult:
    named = tools_for(opts.tools)  # the opt-in tools only when they are named (AD-188)
    selected = {name: _selected(opts, name, kinds) for name, kinds in named}
    if opts.static_only:
        why = STATIC_ONLY
    elif compose is None or opts.recipe is None:
        why = UNTRUSTED_RECIPE if opts.recipe_untrusted else NO_RECIPE
    elif deps.environment.in_container and not deps.environment.docker_socket:
        why = NO_SOCKET
    else:
        try:
            return run_stage(
                ctx,
                opts.recipe,
                compose,
                selected,
                deps.docker(ctx.runner),
                deps.clock,
                opts.kept_images if opts.keep_target_images else None,
            )
        except Exception as exc:  # the stage cleans up in its own finally blocks
            runs = [ToolRun(n, list(k)) for n, k in named]
            for run in runs:
                if selected[run.tool] is not None:
                    run.skip(selected[run.tool] or "disabled")
                else:
                    run.fail(f"dynamic stage error: {exc}")
            return DynamicResult(runs)
    runs = []
    for name, kinds in named:
        runs.append(ToolRun(name, list(kinds)).skip(selected[name] or why))
    result = DynamicResult(runs)
    if opts.recipe_untrusted:  # AD-270: the probes are skipped for the same reason as ZAP
        result.probes = ProbesResult(
            skipped=why, notes=["access-probes: skipped: untrusted recipe"]
        )
    elif probes_stage.wanted(ctx)[0]:  # criterion 38: the exact reason, not the generic one
        result.probes = ProbesResult(
            skipped=why if why in (NO_SOCKET, STATIC_ONLY) else "no endpoint detected"
        )
    return result


def _collect(
    runs: list[ToolRun], opts: ScanOptions, scope: Scope
) -> tuple[list[Finding], list[CoverageEntry], dict[str, int]]:
    findings: list[Finding] = []
    coverage: list[CoverageEntry] = []
    dropped: dict[str, int] = {}
    for run in runs:
        kinds = run.kinds
        if run.status == "ran" and opts.only is not None:
            for kind in kinds:
                if kind not in opts.only:
                    run.kind_status.setdefault(kind, ("skipped", "disabled by --only"))
        for kind in kinds:
            status, reason = run.kind_status.get(kind, (run.status, run.reason))
            coverage.append(CoverageEntry(run.tool, kind, status, reason, list(run.notes)))
        ran_kinds = {k for k in kinds if run.kind_status.get(k, (run.status, None))[0] == "ran"}
        usable = ran_kinds or (
            set(kinds) if run.status == "failed" and run.keep_findings else set()
        )
        kept, count = filter_findings([f for f in run.findings if f.kind in usable], scope)
        if run.status == "ran" and run.tool in STATIC_NAMES:
            dropped[run.tool] = dropped.get(run.tool, 0) + count
        findings.extend(kept)
        if run.status == "ran" or (run.status == "failed" and run.keep_findings):
            findings.extend(run.unfiltered)  # a failed run must not hide coverage findings
    linked = link_osv(link_sast(link_sqli(link_xss(findings))))
    return sort_findings(merge_by_id(linked)), coverage, dropped


def _tools(runs: list[ToolRun]) -> list[dict[str, Any]]:
    seen: dict[str, str | None] = {}
    for run in runs:
        if run.status == "ran" and (run.tool not in seen or seen[run.tool] is None):
            seen[run.tool] = run.version
    return [{"name": name, "version": version} for name, version in seen.items()]


def _document(
    opts: ScanOptions,
    target: Target,
    runs: list[ToolRun],
    findings: list[Finding],
    coverage: list[CoverageEntry],
    verdict: Verdict,
    started: datetime,
    finished: datetime,
    scope: Scope,
    dropped: dict[str, int],
) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run": {
            "assay_version": __version__,
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": finished.isoformat(timespec="seconds"),
            "exit_code": verdict.code,
            "exit_reason": verdict.reason,
            "fail_on": opts.fail_on,
            "options": opts.as_json(),
        },
        "target": {"source": target.source, "commit": target.commit, "ref": target.ref},
        "tools": _tools(runs),
        "findings": [f.to_json() for f in findings],
        "coverage": [c.to_json() for c in coverage],
        "scope": scope.to_json(dropped),
    }
    if opts.trigger is not None:  # triggers door 2: absent on a manual run
        document["run"]["trigger"] = {
            "kind": opts.trigger,
            "scoped": trigger_scoped(opts.trigger),
        }
    return document


def release_images(opts: ScanOptions) -> None:
    """Remove the images `scan --hunt` kept (after the hunt, or when the scan raised)."""
    from assay.dynamic.images import remove_kept

    remove_kept(opts)
