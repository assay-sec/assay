"""The desktop notification of a scheduled update (criterion 46, AD-289). One notification, only
for new `malware` or `kev` alerts, saying how many alerts and for how many projects: never a
package, a project, an advisory id or any other text from the data. The only values placed in the
text are two integers. The command is an argv list (no shell); a missing notifier is logged, not
an error."""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from assay.runner import Outcome

KINDS = ("malware", "kev")
Run = Callable[[Sequence[str], str | None], Outcome]


def default_runner() -> Run:
    from assay.triggers.schedule import run_tool

    return run_tool


def message(count: int, projects: int) -> str:
    for value in (count, projects):
        if type(value) is not int:  # a bool, str or float could carry outside text
            raise TypeError("the notification text takes two integers only")
    alerts = f"{count} new alert{'' if count == 1 else 's'}"
    return f"Assay: {alerts} (malware or KEV) in {projects} project{'' if projects == 1 else 's'}"


def argv_for(platform: str, text: str, which: Callable[[str], str | None]) -> list[str] | None:
    if platform == "darwin":
        # the text is its own argv item, read by `on run argv`: it is never part of the script
        return [
            "osascript",
            "-e",
            "on run argv",
            "-e",
            'display notification (item 1 of argv) with title "Assay"',
            "-e",
            "end run",
            "--",
            text,
        ]
    if which("notify-send"):
        return ["notify-send", "Assay", text]
    return None


def maybe_notify(
    created: Sequence[Mapping[str, Any]],
    enabled: bool,
    platform: str,
    which: Callable[[str], str | None],
    run: Run,
    log: Callable[[str], None],
) -> bool:
    """True when a notification was raised."""
    hits = [a for a in created if a.get("type") in KINDS]
    if not enabled or not hits:
        return False
    text = message(len(hits), len({str(a.get("project")) for a in hits}))
    argv = argv_for(platform, text, which)
    if argv is None:
        log("alerts: notification skipped (notify-send is not installed)")
        return False
    done = run(argv, None)
    if done.rc != 0:
        log(f"alerts: notification failed ({argv[0]} exit {done.rc})")
        return False
    log("alerts: notification sent")
    return True


def platform() -> str:
    return sys.platform
