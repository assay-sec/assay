"""`assay schedule ...` (triggers S5): a user-level launchd agent or cron block that runs a full
static scan on a schedule. `install` and `uninstall` only show what they would do until `--yes`.
Exit 0, 2 (usage, missing backend, a file or block that is not Assay's, root), 3 (`run` only:
incomplete coverage)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer

from assay.gate import EXIT_USAGE
from assay.triggers import schedule, schedule_alerts
from assay.triggers.schedulerun import run_schedule

schedule_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Run a full static scan on a schedule (launchd or cron): install, uninstall, list, run.",
)

_BACKEND = typer.Option(
    "auto", "--backend", help="auto (launchd on macOS, else cron), launchd, cron."
)
_YES = typer.Option(False, "--yes", help="Write it. Without it, only show what would change.")
_JSON = typer.Option(False, "--json", help="Print the result as JSON.")


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _env() -> schedule.Env:
    return schedule.Env()


@schedule_app.command("install")
def schedule_install(
    repo: Path = typer.Argument(..., help="The repository to scan."),
    every: str = typer.Option("day", "--every", help="day or week."),
    at: str = typer.Option("03:00", "--at", help="HH:MM, 24 h."),
    weekday: str = typer.Option("mon", "--weekday", help="With --every week: mon..sun."),
    backend: str = _BACKEND,
    yes: bool = _YES,
    as_json: bool = _JSON,
) -> None:
    """Show (and with --yes write) the launchd plist or cron block that calls `assay schedule
    run REPO`. User level only; a file or block that is not Assay's is never touched."""
    env = _env()
    try:
        schedule.guard(env)
        spec = schedule.make_spec(repo, every, at, weekday, env)
        chosen = schedule.pick_backend(backend, env)
        lines = schedule.install(spec, chosen, yes, env)
    except schedule.ScheduleError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        print(
            json.dumps(
                {
                    "slug": spec.slug,
                    "repo": str(spec.repo),
                    "backend": chosen,
                    "dry_run": not yes,
                    "every": every,
                    "at": at,
                    "weekday": weekday if every == "week" else None,
                    "output": lines,
                }
            )
        )
        return
    print("\n".join(lines))


@schedule_app.command("uninstall")
def schedule_uninstall(
    repo: Path = typer.Argument(..., help="The scheduled repository."),
    backend: str = _BACKEND,
    yes: bool = _YES,
    as_json: bool = _JSON,
) -> None:
    """Show (and with --yes do) the removal of the schedule of REPO: `launchctl bootout` and the
    plist, or only the Assay block of the crontab."""
    env = _env()
    try:
        schedule.guard(env)
        chosen = schedule.pick_backend(backend, env)
        lines = schedule.uninstall(repo, chosen, yes, env)
    except schedule.ScheduleError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        print(json.dumps({"backend": chosen, "dry_run": not yes, "output": lines}))
        return
    print("\n".join(lines))


@schedule_app.command("list")
def schedule_list(as_json: bool = _JSON) -> None:
    """The schedules Assay installed (launchd plists with the marker and crontab blocks)."""
    rows = schedule.list_schedules(_env())
    if as_json:
        print(json.dumps(rows))
        return
    if not rows:
        print("no schedules")
    for r in rows:
        when = f"{r['every']} {r['at']}" + (f" {r['weekday']}" if r["weekday"] else "")
        print(f"{r['slug']}  {r['backend']}  {when}  {r['repo']}")


@schedule_app.command("run")
def schedule_run(
    repo: Path = typer.Argument(..., help="The repository to scan."),
    hunt: bool = typer.Option(False, "--hunt", hidden=True),
    triage: bool = typer.Option(False, "--triage", hidden=True),
    fix_guide: bool = typer.Option(False, "--fix-guide", hidden=True),
    as_json: bool = _JSON,
) -> None:
    """The full static scan the scheduler calls: no container, no model provider. Exit 0, 2
    (usage), or 3 (incomplete coverage); 0 with `skipped` when another trigger scan runs."""
    if hunt or triage or fix_guide:
        raise _fail("schedule run never runs --hunt, --triage or --fix-guide")
    raise typer.Exit(run_schedule(repo, as_json=as_json))


@schedule_app.command("install-alerts")
def schedule_install_alerts(
    every: str = typer.Option("day", "--every", help="day or week."),
    at: str = typer.Option("08:00", "--at", help="HH:MM, 24 h."),
    weekday: str = typer.Option("mon", "--weekday", help="With --every week: mon..sun."),
    backend: str = _BACKEND,
    yes: bool = _YES,
    as_json: bool = _JSON,
) -> None:
    """Show (and with --yes write) the launchd plist or cron block that runs `assay alerts
    update` on a schedule. It names no repository. User level only; a file or block that is not
    Assay's is never touched; the log is ~/.assay/schedule/alerts.log."""
    env = _env()
    try:
        schedule.guard(env)
        spec = schedule_alerts.make_spec(every, at, weekday, env)
        chosen = schedule.pick_backend(backend, env)
        lines = schedule_alerts.install(spec, chosen, yes, env)
    except schedule.ScheduleError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        print(
            json.dumps(
                {
                    "backend": chosen,
                    "dry_run": not yes,
                    "every": every,
                    "at": at,
                    "weekday": weekday if every == "week" else None,
                    "output": lines,
                }
            )
        )
        return
    print("\n".join(lines))


@schedule_app.command("uninstall-alerts")
def schedule_uninstall_alerts(
    backend: str = _BACKEND,
    yes: bool = _YES,
    as_json: bool = _JSON,
) -> None:
    """Show (and with --yes do) the removal of the alerts schedule: only Assay's own plist or
    crontab block."""
    env = _env()
    try:
        schedule.guard(env)
        chosen = schedule.pick_backend(backend, env)
        lines = schedule_alerts.uninstall(chosen, yes, env)
    except schedule.ScheduleError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        print(json.dumps({"backend": chosen, "dry_run": not yes, "output": lines}))
        return
    print("\n".join(lines))


@schedule_app.command("status-alerts")
def schedule_status_alerts(as_json: bool = _JSON) -> None:
    """Whether the alerts schedule is installed, and when it runs (reads the plist or the
    crontab; never launchctl)."""
    found = schedule_alerts.status(_env())
    if as_json:
        print(json.dumps(found))
        return
    if found.get("damaged"):
        print(f"alerts schedule: damaged: {found['damaged']}")
        return
    if not found["installed"]:
        print("alerts schedule: not installed")
        return
    when = f"{found['every']} {found['at']}" + (f" {found['weekday']}" if found["weekday"] else "")
    print(f"alerts schedule: {when} ({found['backend']}), runs `assay alerts update`")
