"""`assay schedule` (S5, criteria 66-79): a user-level launchd agent or cron block that calls
`assay schedule run`. Assay keeps no daemon. Everything that touches the system goes through the
injected `Tools`, so tests use a fake `launchctl`/`crontab` and a temporary HOME.

The builders (`render_plist`, `render_cron_block`, `merge_cron`, `quote`, `slug_of`) are pure."""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from assay.home import assay_home
from assay.runner import Outcome, tool_env

LABEL_PREFIX = "com.assay.schedule."
PLIST_MARKER = "<!-- assay-schedule v1 -->"
ALERTS_SLUG = "alerts"  # the repo-less block of `assay schedule install-alerts`
WEEKDAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")  # launchd and cron: sunday is 0
EVERY = ("day", "week")
BACKENDS = ("auto", "launchd", "cron")
NO_CRONTAB = re.compile(r"no crontab", re.IGNORECASE)


class ScheduleError(Exception):
    """A refusal that is exit 2: the message is what the person reads."""


# -- pure pieces -----------------------------------------------------------------------------


def slug_of(repo: Path) -> str:
    """`<folder name>-<8 hex of sha256 of the absolute path>`."""
    name = re.sub(r"[^A-Za-z0-9._-]", "_", repo.name)[:40] or "repo"
    return f"{name}-{hashlib.sha256(str(repo).encode()).hexdigest()[:8]}"


def label_of(slug: str) -> str:
    return LABEL_PREFIX + slug


def parse_at(text: str) -> tuple[int, int]:
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", text)
    if not match or int(match[1]) > 23 or int(match[2]) > 59:
        raise ScheduleError(f"--at must be HH:MM, 24 h (got {text!r})")
    return int(match[1]), int(match[2])


def check_text(label: str, value: str) -> str:
    if any(c in value for c in "\n\r\0"):
        raise ScheduleError(f"the {label} has a line break or NUL; refusing")
    return value


def quote(value: str) -> str:
    """One shell word: always single-quoted, `'` written as `'\\''`."""
    return "'" + value.replace("'", "'\\''") + "'"


@dataclass(frozen=True)
class Spec:
    repo: Path
    assay: str
    every: str = "day"
    at: tuple[int, int] = (3, 0)
    weekday: str = "mon"
    log: Path = Path("schedule.log")
    path_env: str = ""
    home_env: str = ""

    @property
    def slug(self) -> str:
        return slug_of(self.repo)

    @property
    def label(self) -> str:
        return label_of(self.slug)

    @property
    def argv(self) -> list[str]:
        return [self.assay, "schedule", "run", str(self.repo)]


def render_plist(spec: Spec) -> str:
    interval: dict[str, int] = {"Hour": spec.at[0], "Minute": spec.at[1]}
    if spec.every == "week":
        interval = {"Weekday": WEEKDAYS.index(spec.weekday), **interval}
    body = {
        "Label": spec.label,
        "ProgramArguments": spec.argv,
        "StartCalendarInterval": interval,
        "StandardOutPath": str(spec.log),
        "StandardErrorPath": str(spec.log),
        "EnvironmentVariables": {"PATH": spec.path_env, "HOME": spec.home_env},
    }
    text = plistlib.dumps(body, sort_keys=False).decode("utf-8")
    return text.replace("<plist", f"{PLIST_MARKER}\n<plist", 1)


def begin_marker(slug: str) -> str:
    return f"# BEGIN assay-schedule {slug}"


def end_marker(slug: str) -> str:
    return f"# END assay-schedule {slug}"


def _cron_text(value: str) -> str:
    return value.replace("%", "\\%")  # an unescaped % is a newline in a crontab command


def render_cron_block(spec: Spec) -> str:
    minute, hour = spec.at[1], spec.at[0]
    day = str(WEEKDAYS.index(spec.weekday)) if spec.every == "week" else "*"
    command = f"{quote(spec.assay)} schedule run {quote(str(spec.repo))}"
    # cron runs with PATH=/usr/bin:/bin: the installer's PATH goes on this one command, never as
    # a PATH= line that would also change the user's own jobs below the block
    prefix = f"PATH={quote(spec.path_env)} " if spec.path_env else ""
    line = f"{minute} {hour} * * {day} {prefix}{command} >> {quote(str(spec.log))} 2>&1"
    return "\n".join([begin_marker(spec.slug), _cron_text(line), end_marker(spec.slug)]) + "\n"


def _lines(text: str) -> list[str]:
    """Split on `\\n` only, keeping it: every other line separator (`\\r`, form feed) stays in
    its line, so joining the lines gives the crontab back byte for byte."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def _block_span(lines: list[str], slug: str) -> tuple[int, int] | None:
    begin, end = begin_marker(slug), end_marker(slug)
    starts = [i for i, x in enumerate(lines) if x.rstrip("\r\n") == begin]
    if not starts:
        return None
    stops = [i for i, x in enumerate(lines) if x.rstrip("\r\n") == end and i > starts[0]]
    if len(starts) != 1 or len(stops) != 1:
        raise ScheduleError(f"the crontab has a damaged assay-schedule block for {slug}")
    return starts[0], stops[0]


def merge_cron(existing: str, slug: str, block: str | None) -> str:
    """Replace, add (`block`) or remove (`None`) only the block of `slug`; every other line is
    kept byte for byte."""
    lines = _lines(existing)
    span = _block_span(lines, slug)
    if span is not None:
        lines[span[0] : span[1] + 1] = [block] if block else []
    elif block:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines.append(block)
    return "".join(lines)


def _entry(
    slug: str,
    repo: str,
    backend: str,
    every: str,
    hour: int,
    minute: int,
    wd: int | None,
    path: str,
) -> dict[str, Any]:
    return {
        "slug": slug,
        "repo": repo,
        "backend": backend,
        "every": every,
        "at": f"{hour:02d}:{minute:02d}",
        "weekday": WEEKDAYS[wd % 7] if wd is not None else None,
        "path": path,
    }


def parse_plist(text: str, path: str) -> dict[str, Any] | None:
    if PLIST_MARKER not in text:
        return None
    try:
        data = plistlib.loads(text.encode("utf-8"))
        args = data["ProgramArguments"]
        when = data["StartCalendarInterval"]
        label = str(data["Label"])
        return _entry(
            label.removeprefix(LABEL_PREFIX),
            str(args[3]),
            "launchd",
            "week" if "Weekday" in when else "day",
            int(when["Hour"]),
            int(when["Minute"]),
            int(when["Weekday"]) if "Weekday" in when else None,
            path,
        )
    except (plistlib.InvalidFileException, KeyError, IndexError, ValueError, TypeError):
        return None
    except Exception:  # expat errors are not one class
        return None


def parse_cron(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        match = re.fullmatch(r"# BEGIN assay-schedule (\S+)", line)
        if not match or match[1] == ALERTS_SLUG or i + 1 >= len(lines):
            continue
        try:
            fields = lines[i + 1].replace("\\%", "%").split(None, 5)
            words = shlex.split(fields[5])
            while words and re.fullmatch(r"[A-Za-z_]\w*=.*", words[0], re.DOTALL):
                words.pop(0)  # the `PATH=...` assignment of the block
            minute, hour, day = int(fields[0]), int(fields[1]), fields[4]
            wd = None if day == "*" else int(day)
            out.append(
                _entry(
                    match[1],
                    words[3],
                    "cron",
                    "day" if wd is None else "week",
                    hour,
                    minute,
                    wd,
                    "crontab",
                )
            )
        except (IndexError, ValueError):
            continue
    return out


# -- the system ----------------------------------------------------------------------------------

ToolRunner = Callable[[Sequence[str], str | None], Outcome]


def run_tool(argv: Sequence[str], stdin: str | None = None) -> Outcome:
    # bytes in and out: a crontab is any bytes (CRLF, Latin-1), and `surrogateescape` keeps the
    # ones that are not UTF-8 so what is written back equals what was read (criterion 71)
    try:
        done = subprocess.run(
            list(argv),
            input=None if stdin is None else stdin.encode("utf-8", "surrogateescape"),
            capture_output=True,
            env=tool_env(),
            timeout=60,
            check=False,
        )
    except FileNotFoundError:
        return Outcome(127, "", f"{argv[0]}: not installed", missing=True)
    except subprocess.TimeoutExpired:
        return Outcome(124, "", f"{argv[0]}: timed out")
    return Outcome(
        done.returncode,
        done.stdout.decode("utf-8", "surrogateescape"),
        done.stderr.decode("utf-8", "replace"),
    )


@dataclass
class Env:
    tools: ToolRunner = run_tool
    which: Callable[[str], str | None] = shutil.which
    platform: str = field(default_factory=lambda: sys.platform)
    euid: Callable[[], int] = lambda: os.geteuid()
    uid: Callable[[], int] = lambda: os.getuid()
    home: Callable[[], Path] = lambda: Path.home()
    assay: str | None = None
    path_env: Callable[[], str] = lambda: os.environ.get("PATH", "/usr/bin:/bin")


def pick_backend(backend: str, env: Env) -> str:
    if backend not in BACKENDS:
        raise ScheduleError(f"--backend must be one of {', '.join(BACKENDS)}")
    chosen = backend if backend != "auto" else ("launchd" if env.platform == "darwin" else "cron")
    binary = "launchctl" if chosen == "launchd" else "crontab"
    if env.which(binary) is None:
        raise ScheduleError(f"{binary} not found; cannot use the {chosen} backend")
    return chosen


def guard(env: Env) -> None:
    if env.euid() == 0:
        raise ScheduleError("assay schedule is user-level only; run it as your own user")


def agents_dir(env: Env) -> Path:
    return env.home() / "Library" / "LaunchAgents"


def schedule_dir() -> Path:
    return assay_home() / "schedule"


def make_spec(repo: Path, every: str, at: str, weekday: str, env: Env) -> Spec:
    if every not in EVERY:
        raise ScheduleError("--every must be day or week")
    if weekday not in WEEKDAYS:
        raise ScheduleError(f"--weekday must be one of {', '.join(WEEKDAYS)}")
    resolved = repo.expanduser().resolve()
    if not resolved.is_dir():
        raise ScheduleError(f"{repo} is not a directory")
    from assay.triggers.hookfile import assay_executable

    assay = env.assay or assay_executable()
    for label, value in (("repository path", str(resolved)), ("assay path", assay)):
        check_text(label, value)
    slug = slug_of(resolved)
    return Spec(
        resolved,
        assay,
        every,
        parse_at(at),
        weekday,
        schedule_dir() / f"{slug}.log",
        check_text("PATH", env.path_env()),
        str(env.home()),
    )


def plist_path(env: Env, slug: str) -> Path:
    return agents_dir(env) / f"{label_of(slug)}.plist"


def _read_crontab(env: Env) -> str:
    out = env.tools(["crontab", "-l"], None)
    if out.rc == 0:
        return out.stdout
    if NO_CRONTAB.search(out.stderr + out.stdout):
        return ""
    raise ScheduleError(f"crontab -l failed: {out.stderr.strip() or out.rc}")


def _write_crontab(env: Env, text: str) -> None:
    out = env.tools(["crontab", "-"], text) if text.strip() else env.tools(["crontab", "-r"], None)
    if out.rc != 0:
        raise ScheduleError(f"crontab failed: {out.stderr.strip() or out.rc}")


def install(spec: Spec, backend: str, yes: bool, env: Env) -> list[str]:
    """Lines to print. Without `yes` nothing is written and no changing command runs."""
    guard(env)
    uid = env.uid()
    if backend == "launchd":
        path = plist_path(env, spec.slug)
        content = render_plist(spec)
        commands = [f"launchctl bootstrap gui/{uid} {path}"]
        lines = [f"path: {path}", content.rstrip("\n"), "commands:"]
        previous = path.read_bytes() if path.exists() else None
        existing = previous.decode("utf-8", "replace") if previous is not None else None
        if existing is not None and PLIST_MARKER not in existing:
            raise ScheduleError(f"{path} exists and is not Assay's; not touching it")
        if existing is not None:
            commands.insert(0, f"launchctl bootout gui/{uid}/{spec.label}")
        lines += [f"  {c}" for c in commands]
        if not yes:
            return [*lines, "dry run: nothing written; rerun with --yes to install"]
        if existing is not None:
            env.tools(["launchctl", "bootout", f"gui/{uid}/{spec.label}"], None)
        agents_dir(env).mkdir(parents=True, exist_ok=True)
        schedule_dir().mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(0o644)
        out = env.tools(["launchctl", "bootstrap", f"gui/{uid}", str(path)], None)
        if out.rc != 0:
            if previous is None:
                path.unlink(missing_ok=True)
            else:  # a failed reinstall keeps the schedule that was there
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
    merged = merge_cron(_read_crontab(env), spec.slug, block)
    schedule_dir().mkdir(parents=True, exist_ok=True)
    _write_crontab(env, merged)
    return [*lines[:2], "installed in the crontab"]


def uninstall(repo: Path, backend: str, yes: bool, env: Env) -> list[str]:
    guard(env)
    slug = slug_of(repo.expanduser().resolve())
    uid = env.uid()
    if backend == "launchd":
        path = plist_path(env, slug)
        if not path.exists():
            return ["not installed"]
        if PLIST_MARKER not in path.read_text(encoding="utf-8", errors="replace"):
            raise ScheduleError(f"{path} is not Assay's; not touching it")
        lines = [
            f"would run: launchctl bootout gui/{uid}/{label_of(slug)}",
            f"would remove: {path}",
        ]
        if not yes:
            return [*lines, "dry run: nothing changed; rerun with --yes to uninstall"]
        env.tools(["launchctl", "bootout", f"gui/{uid}/{label_of(slug)}"], None)
        path.unlink()
        return [f"removed {path}"]
    existing = _read_crontab(env)
    if _block_span(_lines(existing), slug) is None:
        return ["not installed"]
    if not yes:
        return [
            f"would remove the assay-schedule block {slug} from the crontab",
            "dry run: nothing changed; rerun with --yes to uninstall",
        ]
    _write_crontab(env, merge_cron(existing, slug, None))
    return [f"removed the block {slug} from the crontab"]


def list_schedules(env: Env) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    folder = agents_dir(env)
    if folder.is_dir():
        for path in sorted(folder.glob(f"{LABEL_PREFIX}*.plist")):
            try:
                entry = parse_plist(path.read_text(encoding="utf-8", errors="replace"), str(path))
            except OSError:
                continue
            if entry:
                found.append(entry)
    if env.which("crontab"):
        out = env.tools(["crontab", "-l"], None)
        if out.rc == 0:
            found += parse_cron(out.stdout)
    return found
