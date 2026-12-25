"""Step 1: the `assay` command. Exit codes are the contract: 0 passed, 1 gate failed, 2 usage or
configuration, 3 incomplete."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import signal
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

import typer

from assay import rules, runlog
from assay.cli_alerts import alerts_app
from assay.cli_attack import explain_attack_command
from assay.cli_attackmap import attack_command
from assay.cli_cache import cache_app
from assay.cli_controls import controls_app
from assay.cli_depcheck import dependency_check_command
from assay.cli_fixes import fixes_command
from assay.cli_fp import fp_app
from assay.cli_insight import (
    finding_command,
    history_command,
    overview_command,
    trends_command,
)
from assay.cli_intel import intel_app
from assay.cli_inventory import inventory_command
from assay.cli_logs import logs_command
from assay.cli_memory import memory_app
from assay.cli_notes import diff_command, notes_app
from assay.cli_outdated import outdated_command
from assay.cli_pr import pr_comment_command
from assay.cli_pr_check import pr_check_command
from assay.cli_projects import projects_app
from assay.cli_rdjson import rdjson_command
from assay.cli_retest import retest_command
from assay.cli_sbom import sbom_command
from assay.cli_schedule import schedule_app
from assay.cli_suppress import suppress_app
from assay.cli_triggers import hook_app, runs_app, watch_command
from assay.config import (
    TRIGGER_KINDS,
    ScanOptions,
    UsageError,
    check_fail_on,
    parse_kinds,
    parse_tools,
    trigger_scoped,
)
from assay.extras import EXTRA_OF, missing_text
from assay.findings_io import write_document
from assay.gate import EXIT_USAGE
from assay.home import ensure_home
from assay.output import (
    attach_logs,
    point_latest,
    reserve_run,
    run_dir_for,
    summary,
    write_run_dir,
)
from assay.rdjson import left_out_text, recorded_new_ids, write_rdjson
from assay.redact import mask_output
from assay.rundir_mask import mask_run_dir, note_masking_limits
from assay.sarif import write_sarif
from assay.scan import Deps, Progress, ScanResult, execute, release_images
from assay.scope import GlobError, check_glob, check_presets
from assay.speed.budget import MAX_JOBS

if TYPE_CHECKING:
    from assay.bench import HuntJob
    from assay.gate import Baseline
    from assay.hunt.run import HuntDeps, HuntFlags
    from assay.report.guide import GuideDeps
    from assay.supply_chain.triage import TriageDeps

app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False)

EXIT_INTERRUPTED = 130
EXIT_INTERNAL = 4  # AD-275: a crash is not a failed gate (1)

PANEL_CORE = "Core"
PANEL_REMEDIATE = "Remediation & Triage"
PANEL_CI = "CI & Pull Requests"
PANEL_INTEL = "Alerts & Intelligence"
PANEL_OPS = "Workspace & Automation"
PANEL_ADV = "Interactive & Advanced"

app.command("fixes", rich_help_panel=PANEL_CORE)(fixes_command)
app.command("outdated", rich_help_panel=PANEL_CORE)(outdated_command)
app.command("dependency-check", rich_help_panel=PANEL_CORE)(dependency_check_command)
app.command("retest", rich_help_panel=PANEL_REMEDIATE)(retest_command)
app.command("finding", rich_help_panel=PANEL_REMEDIATE)(finding_command)
app.command("overview", rich_help_panel=PANEL_REMEDIATE)(overview_command)
app.command("history", rich_help_panel=PANEL_REMEDIATE)(history_command)
app.command("trends", rich_help_panel=PANEL_REMEDIATE)(trends_command)
app.command("diff", rich_help_panel=PANEL_REMEDIATE)(diff_command)
app.add_typer(notes_app, name="notes", rich_help_panel=PANEL_REMEDIATE)
app.add_typer(suppress_app, name="suppress", rich_help_panel=PANEL_REMEDIATE)
app.add_typer(fp_app, name="fp", rich_help_panel=PANEL_REMEDIATE)
app.command("pr-comment", rich_help_panel=PANEL_CI)(pr_comment_command)
app.command("pr-check", rich_help_panel=PANEL_CI)(pr_check_command)
app.command("rdjson", rich_help_panel=PANEL_CI)(rdjson_command)
app.command("sbom", rich_help_panel=PANEL_CI)(sbom_command)
app.command("inventory", rich_help_panel=PANEL_CI)(inventory_command)
app.add_typer(controls_app, name="controls", rich_help_panel=PANEL_CI)
app.add_typer(alerts_app, name="alerts", rich_help_panel=PANEL_INTEL)
app.add_typer(intel_app, name="intel", rich_help_panel=PANEL_INTEL)
app.add_typer(projects_app, name="projects", rich_help_panel=PANEL_INTEL)
app.command("attack", rich_help_panel=PANEL_INTEL)(attack_command)
app.command("explain-attack", rich_help_panel=PANEL_INTEL)(explain_attack_command)
app.command("watch", rich_help_panel=PANEL_OPS)(watch_command)
app.add_typer(hook_app, name="hook", rich_help_panel=PANEL_OPS)
app.add_typer(schedule_app, name="schedule", rich_help_panel=PANEL_OPS)
app.add_typer(runs_app, name="runs", rich_help_panel=PANEL_OPS)
app.add_typer(cache_app, name="cache", rich_help_panel=PANEL_OPS)
app.command("logs", rich_help_panel=PANEL_OPS)(logs_command)
app.add_typer(memory_app, name="memory", rich_help_panel=PANEL_ADV)


def _version_text() -> str:
    from assay.buildinfo import version_line
    from assay.versions import container_tool_versions, installed_sqlmap_version, tool_versions

    lines = [version_line()]
    for name, version in tool_versions().items():
        lines.append(f"{name} {version or 'not installed'}")
    containers = container_tool_versions(sqlmap_version=installed_sqlmap_version())
    for name, version in containers.items():
        lines.append(f"{name} {version} (container)" if version else f"{name} not installed")
    return "\n".join(lines)


@app.callback(invoke_without_command=True)
def root(
    version: bool = typer.Option(False, "--version", help="Print assay and tool versions."),
) -> None:
    ensure_home()  # criterion 5: `~/.assay/` is 0700 on every run
    if version:
        typer.echo(_version_text())
        raise typer.Exit(0)


def run_scan(
    opts: ScanOptions,
    flags_given: set[str],
    deps: Deps | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    progress: Progress | None = None,
    hunt: HuntFlags | None = None,
    hunt_deps: HuntDeps | None = None,
    triage: HuntFlags | None = None,
    triage_deps: TriageDeps | None = None,
    html_lang: str | None = None,
    reports: tuple[str, ...] = (),
    fix_guide: HuntFlags | None = None,
    guide_deps: GuideDeps | None = None,
    no_memory: bool = False,
) -> int:
    """The scan command without the argument parsing: what the CLI and the MCP server share.
    With `hunt` flags, the hunt runs on the same run after findings.json is written (criteria
    32-36), and the exit code is the gate over every finding, the hunter's included."""
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    deps = deps or Deps()
    ensure_home()
    from assay.installer import stale_install_warning

    if (warning := stale_install_warning()) is not None:
        print(f"assay: warning: {warning}", file=stderr)
    out = opts.out
    try:
        _check_rdjson_path(opts)
    except UsageError as exc:
        print(f"assay: error: {exc}", file=stderr)
        return EXIT_USAGE
    if html_lang is not None:
        from assay.report.i18n import check_lang

        try:
            check_lang(html_lang)
            if fix_guide is not None:
                # criterion 20: no `hunt` block means exit 2 before the scan runs
                from assay.report.guide import GuideDeps
                from assay.supply_chain.triage import check_settings

                guide_deps = guide_deps or GuideDeps()
                check_settings(
                    opts.target,
                    fix_guide.config or opts.config,
                    fix_guide,
                    guide_deps,
                    task="fix-guide",
                )
        except UsageError as exc:
            print(f"assay: error: {exc}", file=stderr)
            return EXIT_USAGE
    if hunt is not None:
        # F6: a bad recipe or `hunt` block is exit 2 before the scan runs and before any file
        from assay.hunt.run import precheck_scan_hunt

        try:
            hunt_config = hunt.config or opts.config
            precheck_scan_hunt(opts.target, hunt_config, hunt, hunt_deps)
            _check_hunt_recipe(opts, hunt_config)
        except UsageError as exc:
            print(f"assay: error: {exc}", file=stderr)
            return EXIT_USAGE

    triage_settings = None
    if triage is not None:
        # criterion 26: no `hunt` block (driver, model, ceilings) means exit 2 before the scan
        from assay.supply_chain.triage import TriageDeps, check_settings

        triage_deps = triage_deps or TriageDeps()
        try:
            triage_settings = check_settings(
                opts.target, triage.config or opts.config, triage, triage_deps
            )
        except UsageError as exc:
            print(f"assay: error: {exc}", file=stderr)
            return EXIT_USAGE

    def clear_previous() -> None:
        nonlocal out
        if out is None:  # AD-081: a new run folder, reserved once the target is known good
            out = opts.out = reserve_run(opts.target, deps.now())
            opts.keep_latest = True
        out.unlink(missing_ok=True)
        if opts.sarif is not None:
            opts.sarif.unlink(missing_ok=True)
        if opts.rdjson is not None:
            opts.rdjson.unlink(missing_ok=True)
        if reports or html_lang is not None:
            from assay.report.formats import NAMES

            for name in (*reports, *(("html",) if html_lang is not None else ())):
                (out.parent / NAMES[name]).unlink(missing_ok=True)
        shutil.rmtree(run_dir_for(out), ignore_errors=True)
        # live-logs: from here on the scan writes `findings.run/logs/` (door 1) and `live.json`
        runlog.set_current(runlog.RunLog(run_dir_for(out), "scan", stderr=stderr).start())

    def end_log(state: str) -> None:
        log = runlog.current()
        if log is not None:
            log.close(state)
            runlog.set_current(None)

    try:
        result = _scan_and_write(opts, deps, flags_given, progress, clear_previous, stderr)
    except BaseException:
        end_log("failed")
        _drop_unfinished_run(opts)
        raise
    if result is None:
        end_log("failed")
        _drop_unfinished_run(opts)
        return EXIT_USAGE
    end_log("done")
    out = opts.out
    assert out is not None
    if result.baseline_incomplete:
        print(
            f"baseline incomplete: {', '.join(result.baseline_incomplete)}; "
            "their findings count as new",
            file=stderr,
        )
    if result.not_rechecked:
        print(f"assay: warning: {result.not_rechecked}", file=stderr)
    # a scoped trigger run (a few files) never becomes `latest`
    scoped = opts.trigger is not None and trigger_scoped(opts.trigger)
    if opts.keep_latest and not scoped:
        try:
            point_latest(out)
        except OSError as exc:
            print(f"assay: warning: could not update .assay/latest: {exc}", file=stderr)
    _register_project(opts, result, out, deps, stderr)
    from assay.notes import NOTES_NAME, load_notes, summary_lines
    from assay.output import assay_base

    for line in result.warnings:  # suppressions: an ignored file, an expired suppression
        print(result.redactor.text(line), file=stderr)

    skipped = (result.document.get("run", {}).get("speed") or {}).get("skipped") or {}
    if skipped:
        names = ", ".join(f"{n} ({why})" for n, why in sorted(skipped.items()))
        print(f"assay: skipped tools (no input): {names}", file=stderr)
    note_lines = summary_lines(result.document, load_notes(assay_base(opts.target) / NOTES_NAME))
    print(
        result.redactor.text(
            summary(result.document, out, repo_scope=result.repo_scope, note_lines=note_lines)
        ),
        file=stdout,
    )
    code = result.verdict.code

    def emit_html() -> None:
        """S2: the report is written last and never changes the exit code."""
        if html_lang is None and not reports:
            return
        from assay.report.run import run_report

        for name in reports:
            run_report(out, None, "en", stdout, stderr, fmt=name)
        if html_lang is None:
            return
        if fix_guide is not None and fix_guide.config is None:
            fix_guide.config = opts.config
        if fix_guide is not None:
            fix_guide.no_memory = no_memory
        run_report(out, None, html_lang, stdout, stderr, fix_guide, False, guide_deps)

    if code == EXIT_USAGE or (hunt is None and triage is None):
        if code != EXIT_USAGE:
            emit_html()
        return code
    try:
        if hunt is not None:
            from assay.hunt.run import run_hunt

            hunt.out, hunt.sarif = out, opts.sarif
            hunt.no_memory = no_memory
            hunt.baseline = opts.baseline
            hunt.snapshot = result.snapshot
            hunt.take_images(result.dynamic)
            if hunt.config is None:
                hunt.config = opts.config
            code = run_hunt(out, hunt, hunt_deps, stdout=stdout, stderr=stderr)
            if code == EXIT_USAGE:
                return code
        if triage is not None:
            from assay.supply_chain.code.cache import default_root
            from assay.supply_chain.triage import run_triage

            assert triage_settings is not None and triage_deps is not None
            root = triage_deps.cache_root or deps.cache_dir or default_root()
            from assay.memory.service import memory_use

            code = run_triage(
                out,
                triage_settings,
                triage_deps,
                triage.fail_on,
                opts.sarif,
                stdout,
                stderr,
                root,
                memory_use(opts.target, opts.config, no_memory, deps.runner),
                opts.baseline,
                triage.triage_max or 25,
            )
        _refresh_rdjson(opts, out, stderr)
        emit_html()
        return code
    except KeyboardInterrupt:
        print("assay: interrupted; findings.json left as the scan wrote it", file=stderr)
        return EXIT_INTERRUPTED


def _scan_baseline_ref(opts: ScanOptions, given: set[str], ref: str, keep: Path | None) -> Baseline:
    """`--baseline-ref`: the base commit scanned first, with the same options and its own output."""
    from assay.baseline_ref import scan_base

    def scan(base: ScanOptions) -> tuple[int, str]:
        print(f"assay: scanning the base of {ref} first (--baseline-ref)", file=sys.stderr)
        err = io.StringIO()
        code = run_scan(base, set(given), stdout=io.StringIO(), stderr=err)
        return code, err.getvalue()

    return scan_base(opts, ref, Deps().runner, scan, keep)


@app.command(
    help="Scan a path or git URL, write findings.json, and exit with the gate result.",
    rich_help_panel=PANEL_CORE,
)
def scan(
    target: str = typer.Argument(..., help="Local path or git URL."),
    ref: str | None = typer.Option(None, "--ref", help="Commit or branch (git URL only)."),
    out: Path | None = typer.Option(
        None,
        "--out",
        help="The findings.json file to write (a file, not a directory). Default: "
        "<target>/.assay/runs/<UTC timestamp>/findings.json (./.assay/ for a git URL), with "
        ".assay/latest pointing at it.",
    ),
    sarif: Path | None = typer.Option(None, "--sarif", help="Also write SARIF 2.1.0 here."),
    rdjson: Path | None = typer.Option(
        None,
        "--rdjson",
        help="Also write reviewdog rdjson here (with --baseline, only the new findings).",
    ),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="critical|high|medium|low|info|never"
    ),
    config: Path | None = typer.Option(None, "--config", help="assay.yaml to use."),
    only: str | None = typer.Option(None, "--only", help="Comma-separated kinds."),
    tools: str | None = typer.Option(None, "--tools", help="Comma-separated tools."),
    include: list[str] | None = typer.Option(
        None,
        "--include",
        help="Scan only paths matching this gitignore-style glob, relative to the target "
        "(repeatable; adds to paths.include of assay.yaml).",
    ),
    exclude: list[str] | None = typer.Option(
        None,
        "--exclude",
        help="Skip paths matching this gitignore-style glob (repeatable; adds to "
        "paths.exclude of assay.yaml). Exclude wins over include.",
    ),
    skip: list[str] | None = typer.Option(
        None,
        "--skip",
        help="Skip a preset of paths: tests, docs, vendor, generated, logs, worktrees "
        "(repeatable; overrides paths.skip and paths.scan of the config files).",
    ),
    scan_preset: list[str] | None = typer.Option(
        None,
        "--scan",
        help="Scan a preset even when a config file skips it (worktrees is skipped by default). "
        "Wins over --skip.",
    ),
    include_ignored: bool = typer.Option(
        False,
        "--include-ignored",
        help="Also scan paths the repository's .gitignore files ignore (skipped by default).",
    ),
    no_repo_scope: bool = typer.Option(
        False,
        "--no-repo-scope",
        help="Ignore every paths.include, paths.exclude and paths.skip of the target's own "
        "assay.yaml (a pull request's head can hide files with them). Under --baseline only "
        "entries the base run recorded are kept even without this flag.",
    ),
    no_registry: bool = typer.Option(
        False,
        "--no-registry",
        help="Do not record this project's public dependencies in ~/.assay/projects/.",
    ),
    untrusted_repo_config: bool = typer.Option(
        False,
        "--untrusted-repo-config",
        help="Treat the target's own files as untrusted (CI without --baseline): ignore its "
        "assay.yaml paths narrowing, tools and fail_on, and run Gitleaks, Semgrep, Trivy and "
        "TruffleHog without the repository's config and ignore files where they allow it.",
    ),
    trust_repo_tool_config: bool = typer.Option(
        False,
        "--trust-repo-tool-config",
        help="With --baseline, keep honouring the repository's .gitleaks.toml, .trivyignore and "
        "the like (by default a baseline run ignores them). Operator only.",
    ),
    trust_repo_recipe: bool = typer.Option(
        False,
        "--trust-repo-recipe",
        help="Use the run recipe of the target's own assay.yaml (or of a --config file inside the "
        "target). By default it is not used and ZAP, Nuclei and sqlmap are skipped (untrusted "
        "recipe). It builds and starts the target's code through the Docker daemon: set it only "
        "for code you trust.",
    ),
    jobs: int | None = typer.Option(
        None,
        "--jobs",
        help="How many static tools may run at once, and how many cores Semgrep, Opengrep and "
        "CodeQL share (1 to 64; default: the machine's cores minus one). --jobs 1 runs the "
        "tools one at a time. The findings are the same either way.",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Do not read or write the result cache of Semgrep, Opengrep, CodeQL, zizmor, "
        "Checkov and kube-linter (see `assay cache`). The findings are the same either way.",
    ),
    trivy_offline: bool = typer.Option(
        False,
        "--trivy-offline",
        help="Run Trivy with --offline-scan: it issues no API requests to identify "
        "dependencies (Maven Central can answer 429). "
        "Findings for dependencies that need that lookup can be missing; off by default.",
    ),
    incremental: bool = typer.Option(
        False,
        "--incremental",
        help="With --baseline: Semgrep and Opengrep read only the files changed since the "
        "baseline run's commit (CodeQL, Trivy, supply-chain, OSV and the secret tools still run "
        "in full). Cross-file findings outside those files are not re-checked. Falls back to a "
        "full scan, saying why, when that is unsafe. Off by default.",
    ),
    no_history: bool = typer.Option(False, "--no-history", help="Current files only."),
    static_only: bool = typer.Option(
        False,
        "--static-only",
        help="Read the code, never start it: ZAP, Nuclei, image scans and the other dynamic tools "
        "are skipped even when assay.yaml has a run recipe. No Docker is needed.",
    ),
    history_refs: str | None = typer.Option(
        None,
        "--history-refs",
        help="Which refs the secret scan reads: `all` (default: every branch and tag the clone "
        "has) or `head` (only the commits reachable from HEAD, so a pull request run compares "
        "like with like). Recorded in the ledger and in the PR comment.",
    ),
    no_verification: bool = typer.Option(
        False, "--no-verification", help="TruffleHog contacts no provider."
    ),
    active: bool = typer.Option(False, "--active", help="Full active ZAP scan."),
    hunt: bool = typer.Option(
        False, "--hunt", help="After the scan, let an LLM agent hunt on the same run."
    ),
    html: bool = typer.Option(
        False,
        "--html",
        help="After the scan (and hunt, triage), write report.html in the run folder.",
    ),
    report_formats: str | None = typer.Option(
        None,
        "--report",
        help="After the scan, write these reports beside findings.json, comma-separated: html, "
        "txt, json, gitlab, bitbucket, bitbucket-annotations. The exit code stays the scan's.",
    ),
    lang: str | None = typer.Option(None, "--lang", help="Report language: en|pt-BR (default en)."),
    fix_guide: bool = typer.Option(
        False,
        "--fix-guide",
        help="With --html: an LLM writes a short fix guide per problem (needs the `hunt` block).",
    ),
    triage: bool = typer.Option(
        False,
        "--triage",
        help="After the scan, let an LLM give a verdict on each supply-chain finding "
        "(needs the `hunt` block).",
    ),
    triage_max: int | None = typer.Option(
        None,
        "--triage-max",
        help="With --triage: the most needs_review findings sent to the model (default 25, "
        "highest severity first, at most 100).",
    ),
    driver: str | None = typer.Option(
        None, "--driver", help="hunt.driver (with --hunt, --triage or --fix-guide)."
    ),
    model: str | None = typer.Option(
        None, "--model", help="hunt.model (with --hunt, --triage or --fix-guide)."
    ),
    max_usd: float | None = typer.Option(
        None, "--max-usd", help="hunt.max_usd (with --hunt, --triage or --fix-guide)."
    ),
    max_minutes: float | None = typer.Option(
        None, "--max-minutes", help="hunt.max_minutes (with --hunt, --triage or --fix-guide)."
    ),
    max_steps: int | None = typer.Option(
        None, "--max-steps", help="hunt.max_steps (with --hunt, --triage or --fix-guide)."
    ),
    replay_runs: int | None = typer.Option(
        None, "--replay-runs", help="Hunter PoC replay runs, 1 to 5 (with --hunt)."
    ),
    open_hunt: bool = typer.Option(
        False, "--open", help="With --hunt: run the single open hunt (no task queue)."
    ),
    max_tasks: int | None = typer.Option(
        None, "--max-tasks", help="With --hunt: tasks in the queue, 1 to 40 (default 12)."
    ),
    no_memory: bool = typer.Option(
        False, "--no-memory", help="LLM briefs carry no memories and none are written."
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        help="A run id, run folder or findings.json to compare with: the exit code then covers "
        "only the findings this run introduces (new id, higher severity, newly confirmed secret).",
    ),
    baseline_ref: str | None = typer.Option(
        None,
        "--baseline-ref",
        help="A git ref or commit, for example the target branch of a pull request: scan the "
        "commit HEAD started from first and use it as --baseline. The secret history is read from "
        "HEAD only, on both sides. Needs the full history in the checkout.",
    ),
    baseline_out: Path | None = typer.Option(
        None,
        "--baseline-out",
        help="With --baseline-ref: keep the findings.json of the base scan here, for "
        "`assay pr-comment --baseline`.",
    ),
    restrict_to: list[str] | None = typer.Option(
        None,
        "--restrict-to",
        hidden=True,
        help="Narrow the scope to files matching this glob (repeatable): an intersection with "
        "paths.include, not a union like --include.",
    ),
    suppressions: Path | None = typer.Option(
        None,
        "--suppressions",
        help="Use this suppression file instead of ~/.assay/suppressions/ (it must be outside "
        "the scanned target).",
    ),
    noise_gate_ignore_below: str | None = typer.Option(
        None,
        "--noise-gate-ignore-below",
        help="Opt-in gate policy: leave likely-noise findings below this severity (medium, low "
        "or info; never high or critical) out of the gate count. They stay listed and the "
        "verdict says how many. Off by default; ~/.assay/config.yaml noise.gate_ignore_below "
        "sets it too; a repository cannot.",
    ),
    mcp_allow: Path | None = typer.Option(
        None,
        "--mcp-allow",
        help="An MCP allowlist file (YAML: mcp_allow entries with name, launcher or url "
        "patterns) outside the target: each declared MCP server it does not allow is an "
        "agent-mcp-not-allowed finding (medium, advisory). ~/.assay/config.yaml "
        "agent_config.mcp_allow sets it too; a repository cannot.",
    ),
    mcp_allow_enforce: bool = typer.Option(
        False,
        "--mcp-allow-enforce",
        help="Opt in: agent-mcp-not-allowed is high, so the severity gate counts it.",
    ),
    intel: bool = typer.Option(
        False,
        "--intel",
        help="Add finding.intel (ids, links, CVSS, KEV, EPSS, fixed-in) from ~/.assay/vulndb/; "
        "reads the cache only, no network.",
    ),
    intel_refresh: bool = typer.Option(
        False,
        "--intel-refresh",
        help="Like --intel, after refreshing stale sources; a failed refresh is a warning.",
    ),
    codeql_suite: str | None = typer.Option(
        None,
        "--codeql-suite",
        help="codeql.suite: code-scanning, security-extended (default) or security-and-quality. "
        "A repository's assay.yaml can only broaden it, never narrow it.",
    ),
    semgrep_rulesets: str | None = typer.Option(
        None,
        "--semgrep-rulesets",
        help="semgrep.rulesets, comma-separated, from: "
        + ", ".join(rules.RULESETS)
        + " (default: p/default,p/owasp-top-ten). A repository's assay.yaml can only add.",
    ),
    trigger: str | None = typer.Option(
        None,
        "--trigger",
        hidden=True,
        help="Record run.trigger (what started this scan): " + ", ".join(TRIGGER_KINDS) + ".",
    ),
) -> None:
    given: set[str] = set()
    try:
        opts = ScanOptions(
            target=target, ref=ref, out=out, sarif=sarif, rdjson=rdjson, config=config
        )
        if baseline is not None:
            from assay.runs import load_baseline

            local = Path(target).expanduser()
            opts.baseline = load_baseline(baseline, local if local.is_dir() else Path.cwd())
        if fail_on is not None:
            opts.fail_on = check_fail_on(fail_on)
            given.add("fail_on")
        if only is not None:
            opts.only = parse_kinds(only)
        if tools is not None:
            opts.tools = parse_tools(tools)
            given.add("tools")
        if trigger is not None and trigger not in TRIGGER_KINDS:
            raise UsageError(
                f"unknown --trigger {trigger!r}; use one of {', '.join(TRIGGER_KINDS)}"
            )
        opts.trigger = trigger
        if codeql_suite is not None:
            try:
                opts.codeql_suite = rules.check_suite(codeql_suite)
            except ValueError as exc:
                raise UsageError(f"--codeql-suite: {exc}") from exc
            given.add("codeql.suite")
        if semgrep_rulesets is not None:
            try:
                names = [x.strip() for x in semgrep_rulesets.split(",") if x.strip()]
                opts.semgrep_rulesets = rules.check_rulesets(names)
                if not names:
                    raise ValueError("--semgrep-rulesets needs at least one name")
            except ValueError as exc:
                raise UsageError(str(exc)) from exc
            given.add("semgrep.rulesets")
        opts.suppressions = suppressions
        opts.mcp_allow = mcp_allow
        opts.mcp_allow_enforce = mcp_allow_enforce
        if noise_gate_ignore_below is not None:
            from assay.noise.policy import parse as parse_policy

            try:
                opts.noise_gate_ignore_below = parse_policy(noise_gate_ignore_below)
            except ValueError as exc:
                raise UsageError(str(exc)) from exc
        opts.intel = intel or intel_refresh
        opts.intel_refresh = intel_refresh
        for glob in [*(include or []), *(exclude or []), *(restrict_to or [])]:
            try:
                check_glob(glob)
            except GlobError as exc:
                raise UsageError(f"invalid glob {exc}") from exc
        opts.include, opts.exclude = list(include or []), list(exclude or [])
        try:
            opts.skip, opts.scan = check_presets(skip or []), check_presets(scan_preset or [])
        except GlobError as exc:
            raise UsageError(str(exc)) from exc
        opts.restrict_to = list(restrict_to or [])
        if config is not None and not config.is_file():
            raise UsageError(f"config not found: {config}")
        hunt_given = [driver, model, max_usd, max_minutes, max_steps]
        if not (hunt or triage or fix_guide) and any(v is not None for v in hunt_given):
            raise UsageError(
                "--driver, --model, --max-usd, --max-minutes and --max-steps need --hunt, "
                "--triage or --fix-guide"
            )
        if replay_runs is not None:
            from assay.hunt.settings import check_replay_runs

            check_replay_runs(replay_runs)
            if not hunt:
                raise UsageError("--replay-runs needs --hunt")
        if (open_hunt or max_tasks is not None) and not hunt:
            raise UsageError("--open and --max-tasks need --hunt")
        if max_tasks is not None:
            from assay.hunt.tasks import check_max_tasks

            check_max_tasks(max_tasks)
        if jobs is not None and not 1 <= jobs <= MAX_JOBS:
            raise UsageError(f"--jobs must be between 1 and {MAX_JOBS}")
        if history_refs not in (None, "all", "head"):
            raise UsageError("--history-refs must be all or head")
        if untrusted_repo_config and trust_repo_tool_config:
            raise UsageError(
                "--untrusted-repo-config and --trust-repo-tool-config contradict each other"
            )
        if history_refs == "head" and no_history:
            raise UsageError("--history-refs needs the history: drop --no-history")
        if triage_max is not None and not triage:
            raise UsageError("--triage-max needs --triage")
        if triage_max is not None and not 1 <= triage_max <= 100:
            raise UsageError("--triage-max must be between 1 and 100")
        if incremental and baseline is None and baseline_ref is None:
            raise UsageError("--incremental needs --baseline or --baseline-ref")
        if baseline_ref is not None and baseline is not None:
            raise UsageError("--baseline and --baseline-ref contradict each other")
        if baseline_ref is not None and history_refs == "all" and not no_history:
            raise UsageError(
                "--baseline-ref reads the history of HEAD on both sides: drop --history-refs all"
            )
        if baseline_out is not None and baseline_ref is None:
            raise UsageError("--baseline-out needs --baseline-ref")
        if static_only and (active or hunt or trust_repo_recipe):
            raise UsageError("--static-only contradicts --active, --hunt and --trust-repo-recipe")
        reports: tuple[str, ...] = ()
        if report_formats is not None:
            from assay.report.formats import check_formats

            reports = check_formats(report_formats.split(","))
        html = html or "html" in reports
        if fix_guide and not html:
            raise UsageError("--fix-guide needs --html")
        if lang is not None and not html:
            raise UsageError("--lang needs --html")
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    opts.history = not no_history
    opts.jobs = jobs
    opts.no_cache = no_cache
    opts.trivy_offline = trivy_offline
    opts.incremental = incremental
    # with --baseline-ref both scans read HEAD's history, so the difference is what HEAD adds
    opts.history_refs = history_refs or ("head" if baseline_ref is not None else "all")
    opts.static_only = static_only
    opts.include_ignored = include_ignored
    opts.no_repo_scope = no_repo_scope
    opts.untrusted_repo_config = untrusted_repo_config
    opts.no_registry = no_registry
    opts.trust_repo_tool_config = trust_repo_tool_config
    opts.trust_repo_recipe = trust_repo_recipe
    opts.verification = not no_verification
    opts.active = active
    from assay.hunt.run import HuntFlags

    flags = (
        HuntFlags(
            driver=driver,
            model=model,
            max_usd=max_usd,
            max_minutes=max_minutes,
            max_steps=max_steps,
            replay_runs=replay_runs,
            open=True if open_hunt else None,
            max_tasks=max_tasks,
        )
        if hunt
        else None
    )
    triage_flags = (
        HuntFlags(
            driver=driver,
            model=model,
            max_usd=max_usd,
            max_minutes=max_minutes,
            max_steps=max_steps,
            fail_on=opts.fail_on if "fail_on" in given else None,
            triage_max=triage_max,
        )
        if triage
        else None
    )
    guide_flags = (
        HuntFlags(
            config=config,
            driver=driver,
            model=model,
            max_usd=max_usd,
            max_minutes=max_minutes,
            max_steps=max_steps,
        )
        if fix_guide
        else None
    )
    opts.keep_target_images = flags is not None  # only `scan --hunt` keeps the images
    try:
        if baseline_ref is not None:
            opts.baseline = _scan_baseline_ref(opts, given, baseline_ref, baseline_out)
        code = run_scan(
            opts,
            given,
            hunt=flags,
            triage=triage_flags,
            html_lang=(lang or "en") if html else None,
            reports=tuple(r for r in reports if r != "html"),
            fix_guide=guide_flags,
            no_memory=no_memory,
        )
    except UsageError as exc:  # only --baseline-ref raises here; run_scan returns its code
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    except KeyboardInterrupt as exc:
        print("assay: interrupted; no findings.json written", file=sys.stderr)
        raise typer.Exit(EXIT_INTERRUPTED) from exc
    finally:
        release_images(opts)
    raise typer.Exit(code)


@app.command(rich_help_panel=PANEL_ADV)
def bench(
    case: str | None = typer.Option(None, "--case", help="Run only this case."),
    out: Path = typer.Option(
        Path("bench-out"), "--out", help="Where per-case output and bench.json go."
    ),
    active: bool = typer.Option(False, "--active", help="Full active ZAP scan."),
    cases_dir: Path = typer.Option(Path("benchmark"), "--cases-dir", help="Directory of cases."),
    hunt_flag: bool = typer.Option(
        False, "--hunt", help="Also hunt each case and score the `needs: hunter` items."
    ),
    runs: int = typer.Option(1, "--runs", help="With --hunt: hunts per case."),
    config: Path | None = typer.Option(
        None, "--config", help="With --hunt: an assay.yaml whose `hunt` block configures the hunts."
    ),
    yes: bool = typer.Option(
        False, "--yes", help="With --hunt: accept summed hunt ceilings above US$ 20."
    ),
    tasks: bool = typer.Option(
        False,
        "--tasks",
        help="With --hunt: run the task queue and free task instead of the open hunt "
        "(scores are not comparable with open ones; bench.json records the mode).",
    ),
) -> None:
    """Scan the pinned benchmark apps and report how much of `expected` was found."""
    from assay.bench import load_hunt_config, run_bench

    def scan(opts: ScanOptions) -> int:
        print(f"assay bench: scanning {opts.target} at {opts.ref}", file=sys.stderr)
        return run_scan(opts, set(), stdout=io.StringIO())

    hunt_runner = None
    hunt_cfg = None
    try:
        if hunt_flag:
            from assay.hunt.run import run_hunt
            from assay.hunt.settings import resolve_hunt

            if config is None:
                raise UsageError("--hunt needs --config <assay.yaml> with a `hunt` block")
            hunt_cfg = load_hunt_config(config)
            resolve_hunt(hunt_cfg, env=os.environ)  # exit 2 before any scan

            def hunt_runner(job: HuntJob) -> int:
                print(f"assay bench: hunting {job.findings.parent.name}", file=sys.stderr)
                return run_hunt(job.findings, bench_hunt_flags(job), stdout=io.StringIO())

        elif runs != 1 or yes or config is not None or tasks:
            raise UsageError("--runs, --config, --yes and --tasks only apply with --hunt")
        code = run_bench(
            cases_dir, out, scan, case, active, sys.stdout, hunt_runner, hunt_cfg, runs, yes, tasks
        )
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    except KeyboardInterrupt as exc:
        print("assay: interrupted", file=sys.stderr)
        raise typer.Exit(EXIT_INTERRUPTED) from exc
    raise typer.Exit(code)


def bench_hunt_flags(job: HuntJob) -> HuntFlags:
    """`assay bench --hunt` runs the open hunt whatever `hunt.mode` says (AD-399), so scores stay
    comparable with the benchmarks before the default changed; `--tasks` (AD-459) opts into the
    queue, sized by the global `max_tasks`."""
    from assay.hunt.run import HuntFlags

    return HuntFlags(out=job.out, config=job.config, open=not getattr(job, "tasks", False))


@app.command(rich_help_panel=PANEL_ADV)
def hunt(
    findings: Path = typer.Argument(
        ...,
        help="findings.json of a previous scan, a run folder, or a scanned folder (newest run).",
    ),
    out: Path | None = typer.Option(None, "--out", help="Where the new findings.json goes."),
    sarif: Path | None = typer.Option(None, "--sarif", help="Also write SARIF 2.1.0 here."),
    config: Path | None = typer.Option(None, "--config", help="assay.yaml to use."),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="critical|high|medium|low|info|never"
    ),
    driver: str | None = typer.Option(None, "--driver", help="hunt.driver for this run."),
    model: str | None = typer.Option(None, "--model", help="hunt.model for this run."),
    max_usd: float | None = typer.Option(None, "--max-usd", help="hunt.max_usd for this run."),
    max_minutes: float | None = typer.Option(
        None, "--max-minutes", help="hunt.max_minutes for this run."
    ),
    max_steps: int | None = typer.Option(None, "--max-steps", help="hunt.max_steps for this run."),
    replay_runs: int | None = typer.Option(
        None, "--replay-runs", help="PoC replay runs per candidate, 1 to 5 (default 3)."
    ),
    no_memory: bool = typer.Option(
        False, "--no-memory", help="The brief carries no memories and none are written."
    ),
    json_out: bool = typer.Option(
        False, "--json", help="Print one JSON object on stdout instead of the summary."
    ),
    focus: list[str] = typer.Option(
        [],
        "--focus",
        help="Run only the matching tasks: a class (sqli, xss_reflected, open_redirect, "
        "file_read, access_control), 'METHOD /path' or a finding id. Repeatable.",
    ),
    open_hunt: bool = typer.Option(
        False, "--open", help="Run the single open hunt (no task queue)."
    ),
    max_tasks: int | None = typer.Option(
        None, "--max-tasks", help="Tasks in the queue, 1 to 40 (default 12)."
    ),
) -> None:
    """Experimental. Let an LLM agent look for what the scan missed, inside an attack box that
    sees only the target. Reads findings.json and its run directory; records the hunt in the
    coverage ledger."""
    from assay.hunt.run import HuntFlags, run_hunt
    from assay.hunt.settings import check_replay_runs
    from assay.hunt.tasks import check_max_tasks, resolve_mode

    try:
        flags = HuntFlags(
            out=out,
            sarif=sarif,
            config=config,
            fail_on=check_fail_on(fail_on) if fail_on is not None else None,
            driver=driver,
            model=model,
            max_usd=max_usd,
            max_minutes=max_minutes,
            max_steps=max_steps,
            replay_runs=check_replay_runs(replay_runs),
            no_memory=no_memory,
            json_out=json_out,
            open=True if open_hunt else None,
            focus=list(focus),
            max_tasks=check_max_tasks(max_tasks),
        )
        resolve_mode(flags.open, flags.focus)
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    try:
        from assay.runs import resolve_findings_arg

        findings = resolve_findings_arg(findings)
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    try:
        code = run_hunt(findings, flags)
    except KeyboardInterrupt as exc:
        print("assay: interrupted; findings.json left as it was", file=sys.stderr)
        raise typer.Exit(EXIT_INTERRUPTED) from exc
    raise typer.Exit(code)


@app.command(rich_help_panel=PANEL_CORE)
def report(
    findings: Path = typer.Argument(..., help="findings.json of a previous scan."),
    out: Path | None = typer.Option(
        None,
        "--out",
        help="Where the report goes, or - for stdout. Default: report.html (report.txt, "
        "report.json, ...) beside findings.json.",
    ),
    fmt: str = typer.Option(
        "html",
        "--format",
        help="html (one offline page), txt, json, gitlab (Code Quality), bitbucket (Code Insights "
        "report) or bitbucket-annotations (its annotations).",
    ),
    lang: str = typer.Option("en", "--lang", help="Language of the HTML report: en|pt-BR."),
    fix_guide: bool = typer.Option(
        False,
        "--fix-guide",
        help="An LLM writes a short fix guide per problem (needs the `hunt` block); guides are "
        "cached in ~/.assay/cache/fix-guides/.",
    ),
    refresh: bool = typer.Option(
        False, "--refresh", help="With --fix-guide: regenerate guides already in the cache."
    ),
    config: Path | None = typer.Option(None, "--config", help="assay.yaml with the `hunt` block."),
    driver: str | None = typer.Option(None, "--driver", help="hunt.driver (with --fix-guide)."),
    model: str | None = typer.Option(None, "--model", help="hunt.model (with --fix-guide)."),
    max_usd: float | None = typer.Option(None, "--max-usd", help="hunt.max_usd (--fix-guide)."),
    max_minutes: float | None = typer.Option(
        None, "--max-minutes", help="hunt.max_minutes (with --fix-guide)."
    ),
    max_steps: int | None = typer.Option(
        None, "--max-steps", help="hunt.max_steps (with --fix-guide): at most this many guides."
    ),
    no_memory: bool = typer.Option(
        False, "--no-memory", help="With --fix-guide: the brief carries no memories."
    ),
    fixable_only: bool = typer.Option(
        False,
        "--fixable-only",
        help="List only findings with a fixed version (a view: findings.json is untouched and "
        "the report says how many were left out).",
    ),
) -> None:
    """Write a report from a findings.json: one offline HTML page (filters, fixes per problem),
    text, JSON, or the file GitLab and Bitbucket read.
    Exit 0 written, 2 usage, 3 written but --fix-guide did not cover every problem."""
    from assay.hunt.run import HuntFlags
    from assay.report.formats import check_formats
    from assay.report.run import run_report

    flags = None
    given = [driver, model, max_usd, max_minutes, max_steps]
    if not fix_guide and (refresh or any(v is not None for v in given)):
        print(
            "assay: error: --refresh, --driver, --model, --max-usd, --max-minutes and "
            "--max-steps need --fix-guide",
            file=sys.stderr,
        )
        raise typer.Exit(EXIT_USAGE)
    try:
        check_formats([fmt])
        if lang != "en" and fmt != "html":
            raise UsageError("--lang needs --format html")
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    if fix_guide:
        flags = HuntFlags(
            config=config,
            driver=driver,
            model=model,
            max_usd=max_usd,
            max_minutes=max_minutes,
            max_steps=max_steps,
            no_memory=no_memory,
        )
    raise typer.Exit(
        run_report(
            findings,
            out,
            lang,
            fix_guide=flags,
            refresh=refresh,
            fixable_only=fixable_only,
            fmt=fmt,
        )
    )


@app.command(rich_help_panel=PANEL_CORE)
def config(
    show: bool = typer.Option(
        False, "--show", help="Print the merged config and where each field came from."
    ),
    as_json: bool = typer.Option(False, "--json", help="With --show: machine-readable output."),
    repo: Path | None = typer.Option(
        None, "--repo", help="With --show: the repository whose assay.yaml is merged."
    ),
    fail_on: str | None = typer.Option(None, "--fail-on", help="With --show: a flag value."),
    driver: str | None = typer.Option(None, "--driver", help="Answer (or, with --show, a flag)."),
    model: str | None = typer.Option(None, "--model", help="Answer (or, with --show, a flag)."),
    max_usd: float | None = typer.Option(None, "--max-usd", help="Answer / flag: USD ceiling."),
    max_minutes: float | None = typer.Option(
        None, "--max-minutes", help="Answer / flag: minutes ceiling."
    ),
    max_steps: int | None = typer.Option(None, "--max-steps", help="Answer / flag: step ceiling."),
    base_url: str | None = typer.Option(None, "--base-url", help="Wizard answer: hunt.base_url."),
    api_key_env: str | None = typer.Option(
        None, "--api-key-env", help="Wizard answer: the NAME of the key variable, never the key."
    ),
    price_input: float | None = typer.Option(
        None, "--price-input", help="Wizard answer: USD per million input tokens."
    ),
    price_output: float | None = typer.Option(
        None, "--price-output", help="Wizard answer: USD per million output tokens."
    ),
    lang: str | None = typer.Option(None, "--lang", help="Wizard answer: en or pt-BR."),
    tools: str | None = typer.Option(
        None, "--tools", help="Wizard answer: comma-separated tools, or all."
    ),
    wordlists: str | None = typer.Option(
        None, "--wordlists", help="Wizard answer: none, curated or full (attack box wordlists)."
    ),
    skip_presets: str | None = typer.Option(
        None,
        "--skip-presets",
        help="Wizard answer: scope presets to skip by default, comma separated "
        "(tests, docs, vendor, generated, logs; none: skip nothing).",
    ),
    yes: bool = typer.Option(False, "--yes", help="Wizard: write without the final question."),
) -> None:
    """Set up `~/.assay/config.yaml` with questions (a terminal, or every answer by flag), or
    show (`--show`) the merged configuration: flag > assay.yaml > ~/.assay/config.yaml >
    default. Exit 0, or 2 for an invalid answer, file or flag, or no terminal."""
    from assay.config import CONFIG_NAME, load_config
    from assay.globalconfig import effective_config, load_global, render_config

    if not show:
        from assay.wizard import ConfigFlags, run_config_wizard

        raise typer.Exit(
            run_config_wizard(
                ConfigFlags(
                    driver=driver,
                    model=model,
                    max_minutes=max_minutes,
                    max_steps=max_steps,
                    max_usd=max_usd,
                    base_url=base_url,
                    api_key_env=api_key_env,
                    price_input=price_input,
                    price_output=price_output,
                    lang=lang,
                    tools=tools,
                    wordlists=wordlists,
                    skip=skip_presets,
                    yes=yes,
                )
            )
        )
    try:
        if fail_on is not None:
            check_fail_on(fail_on)
        glob = load_global()
        repo_cfg = None
        if repo is not None:
            path = repo / CONFIG_NAME
            repo_cfg = load_config(path) if path.is_file() else None
        flags = {
            "fail_on": fail_on,
            "hunt.driver": driver,
            "hunt.model": model,
            "hunt.max_usd": max_usd,
            "hunt.max_minutes": max_minutes,
            "hunt.max_steps": max_steps,
        }
        rows = effective_config(repo_cfg, glob, {k: v for k, v in flags.items() if v is not None})
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    typer.echo(render_config(rows, as_json))


@app.command(rich_help_panel=PANEL_CORE)
def init(
    repo: Path = typer.Argument(Path("."), help="The repository to write assay.yaml for."),
    compose: str | None = typer.Option(None, "--compose", help="Answer: the compose file."),
    service: str | None = typer.Option(None, "--service", help="Answer: the service to scan."),
    port: int | None = typer.Option(None, "--port", help="Answer: the service's port."),
    ready_path: str | None = typer.Option(None, "--ready-path", help="Answer: readiness path."),
    ready_status: int | None = typer.Option(
        None, "--ready-status", help="Answer: readiness status."
    ),
    include: list[str] | None = typer.Option(
        None, "--include", help="Answer: a folder or glob to scan (repeatable)."
    ),
    exclude: list[str] | None = typer.Option(
        None, "--exclude", help="Answer: a folder or glob to skip (repeatable)."
    ),
    skip: list[str] | None = typer.Option(
        None,
        "--skip",
        help="Answer: a preset to skip (tests, docs, vendor, generated, logs; repeatable).",
    ),
    no_recipe: bool = typer.Option(False, "--no-recipe", help="Do not write a run recipe."),
    auth_header_env: str | None = typer.Option(
        None, "--auth-header-env", help="Answer: run.auth header method, the variable's NAME."
    ),
    yes: bool = typer.Option(False, "--yes", help="Write without the final question."),
    no_test: bool = typer.Option(False, "--no-test", help="Skip the test of the recipe."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing assay.yaml."),
) -> None:
    """Write a repository's assay.yaml: detects lockfiles, compose files and code folders,
    proposes the `run` recipe, shows the file, tests the recipe, then writes it. Exit 0; 2 for a
    usage problem (file exists, no terminal, bad answer); 3 when the recipe fails its test."""
    from assay.init_wizard import InitFlags, run_init

    flags = InitFlags(
        compose=compose,
        service=service,
        port=port,
        ready_path=ready_path,
        ready_status=ready_status,
        include=list(include) if include else None,
        exclude=list(exclude) if exclude else None,
        skip=list(skip) if skip else None,
        no_recipe=no_recipe,
        auth_header_env=auth_header_env,
        yes=yes,
        no_test=no_test,
        force=force,
    )
    raise typer.Exit(run_init(repo, flags))


@app.command(rich_help_panel=PANEL_CORE)
def install(
    tools: str | None = typer.Option(
        None,
        "--tools",
        help="Comma-separated tools to install (default: every required one; codeql only when "
        "named here). zap, nuclei, curl and attack-box run as container images: use --images.",
    ),
    images: bool = typer.Option(
        False,
        "--images",
        help="Also pull the pinned ZAP, Nuclei and curl images and build the "
        "attack box (needs 15 GB free).",
    ),
    force: bool = typer.Option(False, "--force", help="Download again even when installed."),
    refresh_rules: bool = typer.Option(
        False,
        "--refresh-rules",
        help="Download the Semgrep rulesets again and move the pin in semgrep-rules.lock "
        "(a plain install keeps rulesets that are already pinned). Alone, it installs no tool.",
    ),
    allow_shrink: bool = typer.Option(
        False,
        "--allow-shrink",
        help="With --refresh-rules: accept a ruleset with under 70% of the rules now pinned "
        "(the default refuses it; exit 3).",
    ),
    wordlists: str | None = typer.Option(
        None,
        "--wordlists",
        help="Install only the attack box's wordlists: none, curated (a pinned SecLists subset, "
        "about 10 MB) or full (the whole SecLists, about 2 GB unpacked, asks first). They go to "
        "~/.assay/wordlists/ and the box mounts them read-only.",
    ),
    wordlists_dir: str | None = typer.Option(
        None,
        "--wordlists-dir",
        help="Use your own directory as the box's wordlists (mounted read-only, not copied; "
        "recorded in ~/.assay/config.yaml).",
    ),
    wordlists_url: list[str] | None = typer.Option(
        None,
        "--wordlists-url",
        help="Fetch a wordlist over https (repeatable; 50 MB per file, 200 MB in all). The "
        "sha256 of each is recorded in ~/.assay/wordlists/MANIFEST.json.",
    ),
    yes: bool = typer.Option(False, "--yes", help="With --wordlists full: skip the question."),
) -> None:
    """Install the tools Assay depends on, at pinned versions checked by sha256, into
    ~/.assay/tools/. Exit 0; 2 for an unknown tool; 3 when a download or hash failed (the failed
    tool is named; nothing partial stays installed). With --wordlists, --wordlists-dir or
    --wordlists-url it manages only the attack box's wordlists."""
    if wordlists or wordlists_dir or wordlists_url:
        from assay.wordlists import run_wordlists_install

        raise typer.Exit(
            run_wordlists_install(wordlists, wordlists_dir, wordlists_url or [], yes=yes)
        )
    from assay.installer import run_install

    names = [x.strip() for x in tools.split(",") if x.strip()] if tools else None
    raise typer.Exit(
        run_install(
            names,
            with_images=images,
            force=force,
            say=typer.echo,
            refresh_rules=refresh_rules,
            allow_shrink=allow_shrink,
        )
    )


@app.command(rich_help_panel=PANEL_CORE)
def doctor(
    as_json: bool = typer.Option(False, "--json", help="Machine-readable report."),
) -> None:
    """Report each tool (version, where it comes from, or missing), Docker and ~/.assay/.
    Exit 0 when every required tool is installed, 1 when one is missing."""
    from assay.doctor import run_doctor

    code, text = run_doctor(as_json)
    typer.echo(text)
    raise typer.Exit(code)


@app.command(rich_help_panel=PANEL_ADV)
def web(
    repo: Path = typer.Argument(Path("."), help="The repository whose .assay/runs/ to show."),
    port: int = typer.Option(
        0, "--port", help="Fixed port (default: a free one, chosen at start)."
    ),
    no_open: bool = typer.Option(False, "--no-open", help="Only print the URL."),
    lang: str = typer.Option("en", "--lang", help="Dashboard language: en|pt-BR (default en)."),
) -> None:
    """Serve a local dashboard of the repository's runs on 127.0.0.1, behind a one-time token
    printed in the URL. Ctrl-C stops it. Exit 0, or 2 when the repository has no .assay/runs/."""
    try:
        from assay.web.server import run_web
    except ImportError as exc:
        print(
            "assay: error: web dashboard requires the web extra "
            '(install with: pip install "assay-sec[web]")',
            file=sys.stderr,
        )
        raise typer.Exit(EXIT_USAGE) from exc

    raise typer.Exit(run_web(str(repo), port, open_browser=not no_open, lang=lang))


@app.command(rich_help_panel=PANEL_ADV)
def chat(
    run: str = typer.Argument(
        ..., help="A run id of the repository, a run folder or findings.json."
    ),
    repo: Path = typer.Option(
        Path("."), "--repo", help="The scanned repository (default: current directory)."
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="One JSON object per event on stdout ({seq, event, data}); commands come in as "
        "JSON lines on stdin.",
    ),
) -> None:
    """Experimental. Talk to the hunter about a run in the terminal: it reads the findings, the
    logs and the code (read-only) and, when you confirm at the prompt, tests live in an isolated
    session. Uses the `hunt` block of assay.yaml or ~/.assay/config.yaml (claude-code, openai or
    anthropic). Suggested actions are numbered (`/do <n>` runs one, `/skip <n>` dismisses it);
    patches are printed as diffs and never applied. Exit 0 after a clean end, 2 for an unknown
    run or no usable driver, 130 after Ctrl-C."""
    from assay.cli_chat import run_chat

    raise typer.Exit(run_chat(run, repo, json_mode=as_json))


@app.command(rich_help_panel=PANEL_ADV)
def mcp(
    trust_repo_recipe: bool = typer.Option(
        False,
        "--trust-repo-recipe",
        help="Let `hunt_start` build and start the code of a repository through its own `run` "
        "recipe. Without it the hunt tools refuse. Only for code you trust.",
    ),
) -> None:
    """Serve the scan as MCP tools over stdio."""
    try:
        from assay.mcp_server import serve
    except ImportError as exc:
        print(
            "assay: error: MCP server requires the mcp extra "
            '(install with: pip install "assay-sec[mcp]")',
            file=sys.stderr,
        )
        raise typer.Exit(EXIT_USAGE) from exc

    serve(trust_repo_recipe=trust_repo_recipe)


def _check_hunt_recipe(opts: ScanOptions, config: Path | None) -> None:
    """The hunt after a scan starts the recipe too, so it needs the same yes (AD-560)."""
    from assay.config_trust import config_inside

    if opts.trust_repo_recipe:
        return
    if config is None or config_inside(config, Path(opts.target)):
        raise UsageError(
            "--hunt builds and starts the code of the scanned repository through its run recipe: "
            "add --trust-repo-recipe, only for code you trust (or pass --config with a file "
            "outside the repository)"
        )


def _internal_error(exc: Exception) -> int:
    """One masked line on stderr (the traceback only under `ASSAY_DEBUG=1`), and the code 4."""
    from assay.redact import mask_secrets

    detail = " ".join(mask_secrets(f"{type(exc).__name__}: {exc}").split())[:300]
    print(f"assay: internal error: {detail} (set ASSAY_DEBUG=1 for the traceback)", file=sys.stderr)
    if os.environ.get("ASSAY_DEBUG") == "1":
        import traceback

        traceback.print_exception(exc, file=sys.stderr)
    return EXIT_INTERNAL


_signals_seen: list[int] = []


def _on_stop_signal(signum: int, frame: object) -> None:
    """SIGINT, SIGTERM and SIGHUP (a closed terminal) end the run like Ctrl-C: the first one raises
    `KeyboardInterrupt` so the run tears down and writes its outcome (AD-427); a later one says
    on stderr that it may cut the teardown short."""
    _signals_seen.append(signum)
    if len(_signals_seen) > 1:
        with contextlib.suppress(OSError, ValueError):
            print(
                "assay: second stop signal: aborting; the teardown may be incomplete "
                "(containers, network or volumes may be left running)",
                file=sys.stderr,
            )
    raise KeyboardInterrupt


def _install_signal_handlers() -> None:
    _signals_seen.clear()
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        if (sig := getattr(signal, name, None)) is not None:
            signal.signal(sig, _on_stop_signal)


def main(argv: list[str] | None = None) -> None:
    _install_signal_handlers()
    command = typer.main.get_command(app)
    try:
        code = command.main(args=argv, prog_name="assay", standalone_mode=False)
    except typer.TyperException as exc:  # click's UsageError family, exit_code 2
        if exc.format_message():
            print(f"assay: error: {exc.format_message()}", file=sys.stderr)
        code = getattr(exc, "exit_code", EXIT_USAGE)
    except (typer.Abort, KeyboardInterrupt):
        print("assay: interrupted; no findings.json written", file=sys.stderr)
        code = EXIT_INTERRUPTED
    except typer.Exit as exc:  # a typer.Exit raised outside typer's own command wrapper
        code = exc.exit_code
    except ModuleNotFoundError as exc:
        if exc.name not in EXTRA_OF:
            code = _internal_error(exc)
        else:
            print(f"assay: error: {missing_text(exc.name, 'this command')}", file=sys.stderr)
            code = EXIT_USAGE
    except Exception as exc:  # AD-275: a crash exits 4, never 1 (the gate failed)
        code = _internal_error(exc)
    sys.exit(code if isinstance(code, int) else 0)


def _scan_and_write(
    opts: ScanOptions,
    deps: Deps,
    flags_given: set[str],
    progress: Progress | None,
    clear_previous: Callable[[], None],
    stderr: TextIO,
) -> ScanResult | None:
    """Scan, then write the run directory, findings.json and SARIF. None on a usage error."""
    try:
        result = execute(opts, deps, flags_given, progress=progress, on_start=clear_previous)
    except UsageError as exc:
        print(f"assay: error: {exc}", file=stderr)
        return None
    out = opts.out
    notes: list[str] = []
    log = runlog.current()
    with log.hold() if log is not None else contextlib.nullcontext():
        write_run_dir(
            out,
            result.runs,
            result.dynamic,
            lambda text: mask_output(result.redactor, text),
            lambda directory: notes.extend(
                mask_run_dir(deps.runner, directory, result.redactor, result.dynamic)
            ),
        )
    result.document = result.redactor.walk(result.document)
    note_masking_limits(result.document, notes)
    if log is not None and log.unavailable is not None:
        runlog.note_ledger(result.document, [f"live logs unavailable: {log.unavailable}"])
    attach_logs(result.document, out)
    write_document(out, result.document)
    if opts.sarif is not None:
        write_sarif(opts.sarif, result.document)
    if opts.rdjson is not None:
        _write_rdjson_noting(opts, result.document, stderr)
    return result


def _register_project(
    opts: ScanOptions, result: ScanResult, out: Path, deps: Deps, stderr: TextIO
) -> None:
    """AD-261: a full local scan leaves a private snapshot in ~/.assay/projects/. It never
    fails the scan: a global config that cannot be read means the default (on)."""
    from assay.alerts import capture
    from assay.globalconfig import load_global

    try:
        glob = deps.global_config if deps.global_config is not None else load_global()
        registry_on = glob.alerts is None or glob.alerts.registry
    except UsageError:
        registry_on = True
    capture.after_scan(
        opts,
        result.document,
        result.runs,
        out,
        registry_on=registry_on,
        in_container=deps.environment.in_container,
        stderr=stderr,
    )


def _check_rdjson_path(opts: ScanOptions) -> None:
    """`--out`, `--sarif` and `--rdjson` are files, never a directory, and `--rdjson` must be
    writable and not a file the run writes: exit 2 before the scan."""
    for flag, given in (("--out", opts.out), ("--sarif", opts.sarif), ("--rdjson", opts.rdjson)):
        if given is not None and given.expanduser().resolve().is_dir():
            raise UsageError(f"cannot write {given}: {flag} is a file, not a directory")
    path = opts.rdjson
    if path is None:
        return
    resolved = path.expanduser().resolve()
    for flag, other in (("--out", opts.out), ("--sarif", opts.sarif)):
        if other is not None and other.expanduser().resolve() == resolved:
            raise UsageError(f"--rdjson and {flag} are the same file: {path}")
    if resolved.is_dir():
        raise UsageError(f"cannot write {path}: it is a directory")
    parent = resolved.parent
    while not parent.exists() and parent != parent.parent:
        parent = parent.parent
    if not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK):
        raise UsageError(f"cannot write {path}: {parent} is not a writable directory")


def _write_rdjson_noting(opts: ScanOptions, document: dict, stderr: TextIO) -> None:
    assert opts.rdjson is not None
    count, left = write_rdjson(opts.rdjson, document, recorded_new_ids(document))
    if left:
        print(f"assay: rdjson: {count} written, left out: {left_out_text(left)}", file=stderr)


def _refresh_rdjson(opts: ScanOptions, out: Path, stderr: TextIO) -> None:
    """After a hunt or triage the findings changed: rewrite the rdjson from the final document."""
    if opts.rdjson is None or not out.is_file():
        return
    try:
        document = json.loads(out.read_text(encoding="utf-8"))
        _write_rdjson_noting(opts, document, stderr)
    except (OSError, ValueError) as exc:
        print(f"assay: warning: could not rewrite {opts.rdjson}: {exc}", file=stderr)


def _drop_unfinished_run(opts: ScanOptions) -> None:
    """A reserved `.assay/runs/<ts>/` whose scan never wrote findings.json is removed, so an
    interrupted or failed run leaves no empty folder behind (AD-081)."""
    if not opts.keep_latest or opts.out is None:
        return
    run = opts.out.parent
    if run.is_dir() and not opts.out.exists():
        shutil.rmtree(run, ignore_errors=True)
