"""The repo-less schedule of `assay alerts update` (S5, criterion 45, AD-288): a user launchd agent
`com.assay.alerts` or one crontab block `alerts`, built with the same rules as `assay schedule
install` (marker, `check_text`, `quote`, dry run by default, never root, never a file or block that
is not Assay's), but with no repository: the one command is `assay alerts update --scheduled`.
Everything that touches the system goes through the injected `schedule.Env`."""

from __future__ import annotations

import plistlib
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from assay.triggers import schedule
from assay.triggers.schedule import PLIST_MARKER, ScheduleError

LABEL = "com.assay.alerts"
SLUG = schedule.ALERTS_SLUG  # a repository slug ends in `-<8 hex>`: they never collide


@dataclass(frozen=True)
class AlertsSpec:
    assay: str
    every: str
    at: tuple[int, int]
    weekday: str
    log: Path
    path_env: str
    home_env: str

    @property
    def argv(self) -> list[str]:
        return [self.assay, "alerts", "update", "--scheduled"]


def log_path() -> Path:
    return schedule.schedule_dir() / "alerts.log"


def make_spec(every: str, at: str, weekday: str, env: schedule.Env) -> AlertsSpec:
    if every not in schedule.EVERY:
        raise ScheduleError("--every must be day or week")
    if weekday not in schedule.WEEKDAYS:
        raise ScheduleError(f"--weekday must be one of {', '.join(schedule.WEEKDAYS)}")
    from assay.triggers.hookfile import assay_executable

    assay = env.assay or assay_executable()
    for label, value in (("assay path", assay), ("PATH", env.path_env())):
        schedule.check_text(label, value)
    return AlertsSpec(
        assay,
        every,
        schedule.parse_at(at),
        weekday,
        log_path(),
        env.path_env(),
        str(env.home()),
    )


def render_plist(spec: AlertsSpec) -> str:
    interval: dict[str, int] = {"Hour": spec.at[0], "Minute": spec.at[1]}
    if spec.every == "week":
        interval = {"Weekday": schedule.WEEKDAYS.index(spec.weekday), **interval}
    body = {
        "Label": LABEL,
        "ProgramArguments": spec.argv,
        "StartCalendarInterval": interval,
        "StandardOutPath": str(spec.log),
        "StandardErrorPath": str(spec.log),
        "EnvironmentVariables": {"PATH": spec.path_env, "HOME": spec.home_env},
    }
    text = plistlib.dumps(body, sort_keys=False).decode("utf-8")
    return text.replace("<plist", f"{PLIST_MARKER}\n<plist", 1)


def render_cron_block(spec: AlertsSpec) -> str:
    hour, minute = spec.at
    day = str(schedule.WEEKDAYS.index(spec.weekday)) if spec.every == "week" else "*"
    command = f"{schedule.quote(spec.assay)} alerts update --scheduled"
    prefix = f"PATH={schedule.quote(spec.path_env)} " if spec.path_env else ""
    line = f"{minute} {hour} * * {day} {prefix}{command} >> {schedule.quote(str(spec.log))} 2>&1"
    block = [schedule.begin_marker(SLUG), schedule._cron_text(line), schedule.end_marker(SLUG)]
    return "\n".join(block) + "\n"


def plist_path(env: schedule.Env) -> Path:
    return schedule.agents_dir(env) / f"{LABEL}.plist"


def install(spec: AlertsSpec, backend: str, yes: bool, env: schedule.Env) -> list[str]:
    """Lines to print. Without `yes` nothing is written and no changing command runs."""
    schedule.guard(env)
    uid = env.uid()
    if backend == "launchd":
        path = plist_path(env)
        content = render_plist(spec)
        previous = path.read_bytes() if path.exists() else None
        existing = previous.decode("utf-8", "replace") if previous is not None else None
        if existing is not None and PLIST_MARKER not in existing:
            raise ScheduleError(f"{path} exists and is not Assay's; not touching it")
        commands = [f"launchctl bootstrap gui/{uid} {path}"]
        if existing is not None:
            commands.insert(0, f"launchctl bootout gui/{uid}/{LABEL}")
        lines = [f"path: {path}", content.rstrip("\n"), "commands:", *[f"  {c}" for c in commands]]
        if not yes:
            return [*lines, "dry run: nothing written; rerun with --yes to install"]
        if existing is not None:
            env.tools(["launchctl", "bootout", f"gui/{uid}/{LABEL}"], None)
        schedule.agents_dir(env).mkdir(parents=True, exist_ok=True)
        schedule.schedule_dir().mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(0o644)
        out = env.tools(["launchctl", "bootstrap", f"gui/{uid}", str(path)], None)
        if out.rc != 0:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(previous)
                env.tools(["launchctl", "bootstrap", f"gui/{uid}", str(path)], None)
            raise ScheduleError(f"launchctl bootstrap failed: {(out.stderr or out.stdout).strip()}")
        return [*lines[:2], f"installed {path}"]
    block = render_cron_block(spec)
    lines = [
        f"path: crontab (user {uid})",
        block.rstrip("\n"),
        "commands:",
        "  crontab -l",
        "  crontab -",
    ]
    if not yes:
        return [*lines, "dry run: nothing written; rerun with --yes to install"]
    merged = schedule.merge_cron(schedule._read_crontab(env), SLUG, block)
    schedule.schedule_dir().mkdir(parents=True, exist_ok=True)
    schedule._write_crontab(env, merged)
    return [*lines[:2], "installed in the crontab"]


def uninstall(backend: str, yes: bool, env: schedule.Env) -> list[str]:
    schedule.guard(env)
    uid = env.uid()
    if backend == "launchd":
        path = plist_path(env)
        if not path.exists():
            return ["not installed"]
        if PLIST_MARKER not in path.read_text(encoding="utf-8", errors="replace"):
            raise ScheduleError(f"{path} is not Assay's; not touching it")
        lines = [f"would run: launchctl bootout gui/{uid}/{LABEL}", f"would remove: {path}"]
        if not yes:
            return [*lines, "dry run: nothing changed; rerun with --yes to uninstall"]
        env.tools(["launchctl", "bootout", f"gui/{uid}/{LABEL}"], None)
        path.unlink()
        return [f"removed {path}"]
    existing = schedule._read_crontab(env)
    if schedule._block_span(schedule._lines(existing), SLUG) is None:
        return ["not installed"]
    if not yes:
        return [
            "would remove the assay-schedule block alerts from the crontab",
            "dry run: nothing changed; rerun with --yes to uninstall",
        ]
    schedule._write_crontab(env, schedule.merge_cron(existing, SLUG, None))
    return ["removed the block alerts from the crontab"]


def _entry(backend: str, hour: int, minute: int, wd: int | None, path: str) -> dict[str, Any]:
    return {
        "installed": True,
        "backend": backend,
        "every": "day" if wd is None else "week",
        "at": f"{hour:02d}:{minute:02d}",
        "weekday": None if wd is None else schedule.WEEKDAYS[wd % 7],
        "path": path,
    }


def parse_plist(text: str, path: str) -> dict[str, Any] | None:
    if PLIST_MARKER not in text:
        return None
    try:
        data = plistlib.loads(text.encode("utf-8"))
        when = data["StartCalendarInterval"]
        if data["Label"] != LABEL:
            return None
        wd = int(when["Weekday"]) if "Weekday" in when else None
        return _entry("launchd", int(when["Hour"]), int(when["Minute"]), wd, path)
    except Exception:  # expat errors are not one class
        return None


def _damaged(reason: str) -> dict[str, Any]:
    return {"installed": False, "damaged": reason}


def parse_cron(text: str, assay: str, log: Path) -> dict[str, Any] | None:
    """The block `render_cron_block` writes, read back. `None` when there is no BEGIN marker; a
    `{"installed": False, "damaged": reason}` when the block is not exactly what Assay renders
    (END marker present, one command line equal to the rendered command), never "installed"."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line == schedule.begin_marker(SLUG)]
    if not starts:
        return None
    i = starts[0]
    if len(starts) > 1:
        return _damaged("the crontab has more than one alerts block")
    if i + 2 >= len(lines) or lines[i + 2] != schedule.end_marker(SLUG):
        return _damaged("the block has no END marker after one command line")
    try:
        fields = lines[i + 1].replace("\\%", "%").split(None, 5)
        rest = shlex.split(fields[5])
        want = shlex.split(f"{schedule.quote(assay)} alerts update --scheduled")
        if rest and rest[0].startswith("PATH="):
            rest = rest[1:]
        tail = [">>", str(log), "2>&1"]
        if fields[2:4] != ["*", "*"] or rest != [*want, *tail]:
            return _damaged(
                "the command is not `assay alerts update --scheduled` with the Assay log"
            )
        day = fields[4]
        wd = None if day == "*" else int(day)
        return _entry("cron", int(fields[1]), int(fields[0]), wd, "crontab")
    except (IndexError, ValueError):
        return _damaged("the command line is not one Assay renders")


def status(env: schedule.Env) -> dict[str, Any]:
    """Read-only: the plist file, or the crontab block. Never `launchctl`."""
    path = plist_path(env)
    if path.is_file():
        try:
            found = parse_plist(path.read_text(encoding="utf-8", errors="replace"), str(path))
        except OSError:
            found = None
        if found:
            return found
    if env.which("crontab"):
        out = env.tools(["crontab", "-l"], None)
        if out.rc == 0 and re.search(r"^# BEGIN assay-schedule alerts\r?$", out.stdout, re.M):
            from assay.triggers.hookfile import assay_executable

            found = parse_cron(out.stdout, env.assay or assay_executable(), log_path())
            if found:
                return found
    return {"installed": False}
