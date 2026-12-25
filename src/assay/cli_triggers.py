"""`assay hook ...` (triggers S1, S2): the local git hook trigger. Exit codes of `hook run`: 0
(also with findings), 1 (a configured pre-push block), 2 (usage; only without --from-hook), 3
(incomplete coverage; only without --from-hook). `install`, `uninstall` and `status` exit 0, or 2
for a refusal, and never run `git config`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.globalconfig import load_global
from assay.runner import run_binary
from assay.triggers import hookfile, retention, watch
from assay.triggers.hookrun import HookOptions, run_hook

hook_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Scan what changed from a git hook: install, uninstall, status, run.",
)


@hook_app.command(
    "run", context_settings={"allow_extra_args": True, "ignore_unknown_options": True}
)
def hook_run(
    event: str = typer.Option(..., "--event", help="pre-push, post-commit or manual."),
    repo: Path = typer.Option(Path("."), "--repo", help="The repository (default: here)."),
    since: str | None = typer.Option(
        None, "--since", help="With --event manual: scan the files of REV..HEAD."
    ),
    from_hook: bool = typer.Option(
        False,
        "--from-hook",
        help="Called by the installed hook: every problem is a line and exit 0.",
    ),
    timeout: float | None = typer.Option(
        None, "--timeout", help="Seconds before the scan is stopped (5 to 600, default 60)."
    ),
    block_on: str | None = typer.Option(
        None,
        "--block-on",
        help="critical|high|medium|low|info: block a pre-push on a new finding at or above it "
        "(default: triggers.block_on of ~/.assay/config.yaml, else never block).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result object, not text."),
) -> None:
    """Scan the files of an event with a static scan and print the findings it introduced
    against the newest full run. Reads the pre-push ref lines from stdin."""
    code = run_hook(
        HookOptions(
            event=event,
            repo=repo,
            since=since,
            from_hook=from_hook,
            timeout=timeout,
            block_on=block_on,
            as_json=as_json,
        )
    )
    raise typer.Exit(code)


REPO_HELP = "The repository (default: here)."


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _events(value: str | None, default: list[str]) -> list[str]:
    names = [x.strip() for x in value.split(",") if x.strip()] if value is not None else default
    bad = [n for n in names if n not in hookfile.EVENTS]
    if bad or not names:
        raise UsageError(
            f"unknown event {(bad or [value])[0]!r} for --events; use {', '.join(hookfile.EVENTS)}"
        )
    return list(dict.fromkeys(names))


def _target(repo: Path) -> hookfile.HookTarget:
    return hookfile.locate(run_binary, repo.expanduser())


def _refuse_hooks_path(target: hookfile.HookTarget, events: list[str], assay: str) -> None:
    """Criterion 27: never write where core.hooksPath points; print the line to add by hand."""
    if target.hooks_path is None:
        return
    lines = [hookfile.run_line(assay, e) for e in events]
    hand = (
        lines[0]
        if len(lines) == 1
        else "; ".join(f"{e}: {x}" for e, x in zip(events, lines, strict=True))
    )
    raise hookfile.HookError(
        f"core.hooksPath is set ({target.hooks_path}); assay will not edit git config or write "
        f"there. Add this line to your hook by hand: {hand}"
    )


@hook_app.command("install")
def hook_install(
    repo: Path = typer.Argument(Path("."), help=REPO_HELP),
    events: str | None = typer.Option(
        None,
        "--events",
        help="Comma-separated: pre-push, post-commit (default: triggers.events of "
        "~/.assay/config.yaml, else pre-push).",
    ),
    chain: bool = typer.Option(
        False,
        "--chain",
        help="Keep a hook that is not Assay's as <event>.pre-assay and run it first.",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Print what would be written; write nothing."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Write the git hook that scans what a push or commit changed. Never edits git config,
    never overwrites a hook that is not Assay's (use --chain), refuses core.hooksPath.
    Exit 0, or 2 for a refusal."""
    try:
        picked = _events(
            events, list(getattr(load_global().triggers, "events", None) or ["pre-push"])
        )
        target = _target(repo)
        assay = hookfile.assay_executable()
        _refuse_hooks_path(target, picked, assay)
        plans = hookfile.plan_install(target, picked, assay, chain)
        problems = [p.problem for p in plans if p.action == "conflict"]
        if problems:
            raise hookfile.HookError("; ".join(problems))
    except (UsageError, hookfile.HookError) as exc:
        raise _fail(str(exc)) from exc
    if not dry_run:
        try:
            hookfile.apply_install(target, plans)
        except OSError as exc:
            raise _fail(f"cannot write {target.hooks_dir}: {exc.strerror or exc}") from exc
    if as_json:
        rows = [
            {
                "event": p.event,
                "path": str(p.path),
                "action": p.action,
                "chained": p.action == "chain",
            }
            for p in plans
        ]
        print(json.dumps({"repo": str(target.root), "dry_run": dry_run, "events": rows}))
        return
    for plan in plans:
        if plan.action == "already":
            print(f"already installed: {plan.path}")
        elif dry_run:
            print(
                f"would write {plan.path}"
                + (" (chaining the existing hook)" if plan.action == "chain" else "")
            )
            print(plan.content, end="")
        else:
            note = (
                f" (existing hook kept as {plan.event}{hookfile.CHAINED})"
                if plan.action == "chain"
                else ""
            )
            print(f"{plan.path}{note}")


@hook_app.command("uninstall")
def hook_uninstall(
    repo: Path = typer.Argument(Path("."), help=REPO_HELP),
    events: str | None = typer.Option(
        None, "--events", help="Comma-separated: pre-push, post-commit (default: both)."
    ),
    force: bool = typer.Option(
        False, "--force", help="Also remove a hook of ours that was edited."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Remove the hooks Assay installed and put a chained hook back. Hooks that are not
    Assay's are never touched. Exit 0 (also when nothing is installed), or 2 for a refusal."""
    try:
        picked = _events(events, list(hookfile.EVENTS))
        target = _target(repo)
        _refuse_hooks_path(target, picked, hookfile.assay_executable())
        removals = hookfile.plan_uninstall(target, picked, force)
        edited = [r.detail for r in removals if r.action == "edited"]
        if edited:
            raise hookfile.HookError("; ".join(edited))
    except (UsageError, hookfile.HookError) as exc:
        raise _fail(str(exc)) from exc
    try:
        hookfile.apply_uninstall(target, removals)
    except OSError as exc:
        raise _fail(f"cannot change {target.hooks_dir}: {exc.strerror or exc}") from exc
    done = [r for r in removals if r.action in ("remove", "restore")]
    if as_json:
        rows = [{"event": r.event, "path": str(r.path), "action": r.action} for r in removals]
        print(json.dumps({"repo": str(target.root), "events": rows}))
        return
    if not done:
        print("not installed")
    for item in done:
        back = f" (restored {item.event}{hookfile.CHAINED})" if item.action == "restore" else ""
        print(f"removed {item.path}{back}")


@hook_app.command("status")
def hook_status(
    repo: Path = typer.Argument(Path("."), help=REPO_HELP),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Per event: installed, chained, foreign, edited or absent; and core.hooksPath when set."""
    try:
        target = _target(repo)
    except hookfile.HookError as exc:
        raise _fail(str(exc)) from exc
    states = {event: hookfile.state_of(target, event) for event in hookfile.EVENTS}
    if as_json:
        print(
            json.dumps(
                {
                    "repo": str(target.root),
                    "hooks_dir": str(target.hooks_dir),
                    "hooks_path": target.hooks_path,
                    "events": states,
                }
            )
        )
        return
    for event, state in states.items():
        print(f"{event}: {state}")
    if target.hooks_path is not None:
        print(f"core.hooksPath: {target.hooks_path}")


runs_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Manage the run history of a repository: prune.",
)


@runs_app.command("prune")
def runs_prune(
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    keep: int | None = typer.Option(None, "--keep", help="Keep the N newest runs."),
    older_than: int | None = typer.Option(
        None, "--older-than", help="Delete runs that finished more than DAYS days ago."
    ),
    scoped_only: bool = typer.Option(
        False, "--scoped-only", help="Only runs of hooks and watch (run.trigger.scoped)."
    ),
    yes: bool = typer.Option(False, "--yes", help="Delete. Without it, only show."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Delete old runs. Without --yes it only shows what it would delete. Never deletes the run
    `.assay/latest` points to, one in progress or the newest base. Without --keep and
    --older-than it applies `retention` of ~/.assay/config.yaml to trigger runs only (defaults
    20 for hook and watch, 30 for schedule); manual runs are deleted only when a flag asks.
    Exit 0, 1 (a folder could not be deleted), 2 (usage)."""
    try:
        if keep is not None and keep < 1:
            raise UsageError("--keep must be 1 or more")
        if older_than is not None and older_than < 1:
            raise UsageError("--older-than must be 1 or more")
        root = repo.expanduser().resolve()
        if not root.is_dir():
            raise UsageError(f"{repo} is not a directory")
        cfg = load_global()
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    planned = retention.plan(
        root, keep=keep, older_than=older_than, scoped_only=scoped_only, cfg=cfg
    )
    deleted: list[str] = []
    failed: list[str] = []
    if yes:
        deleted, failed = retention.delete(root, planned)
    ids = [r.id for r in planned.delete]
    if as_json:
        print(
            json.dumps(
                {
                    "dry_run": not yes,
                    "deleted": deleted,
                    "would_delete": ids if not yes else [],
                    "bytes": planned.bytes,
                    "kept": planned.kept,
                    "protected": planned.protected,
                    "skipped": planned.skipped,
                    "failed": failed,
                }
            )
        )
    else:
        verb = "deleted" if yes else "would delete"
        for run in planned.delete:
            if not yes or run.id in deleted:
                print(f"{verb}: {run.id}  ({run.family}, {retention.human_bytes(run.bytes)})")
        for run_id in planned.protected:
            print(f"protected: {run_id}")
        for run_id in planned.skipped:
            print(f"skipped (not a real run folder): {run_id}")
        for run_id in failed:
            print(f"failed: {run_id}")
        print(f"{verb} {len(deleted if yes else ids)} runs, {retention.human_bytes(planned.bytes)}")
        if not yes and ids:
            print("nothing was deleted; rerun with --yes to delete")
    raise typer.Exit(1 if failed else 0)


def watch_command(
    repo: Path = typer.Argument(Path("."), help=REPO_HELP),
    debounce: float = typer.Option(
        watch.DEFAULT_DEBOUNCE, "--debounce", help="Quiet seconds before a scan, 1 to 60."
    ),
    interval: float = typer.Option(
        watch.DEFAULT_INTERVAL, "--interval", help="Seconds between polls, 1 to 60."
    ),
    max_runs: int | None = typer.Option(
        None, "--max-runs", help="Stop after N scans (default: until Ctrl-C)."
    ),
    as_json: bool = typer.Option(False, "--json", help="One JSON object per event on stdout."),
) -> None:
    """Rescan the files that change, in the foreground, until Ctrl-C (exit 0, 2 or 3)."""
    if not 1 <= debounce <= 60 or not 1 <= interval <= 60:
        raise _fail("--debounce and --interval must be between 1 and 60 seconds")
    if max_runs is not None and max_runs < 1:
        raise _fail("--max-runs must be 1 or more")
    with watch.stop_on_signals():
        code = watch.run_watch(watch.WatchOptions(repo, debounce, interval, max_runs, as_json))
    raise typer.Exit(code)
