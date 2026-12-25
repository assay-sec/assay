"""Which selected tools had no input for this tree (scan-speed S3, criteria 21-22).

A tool is listed only when its adapter proved its input set empty (no workflow file, no IaC
file, no language CodeQL supports) and reported `skipped`; a tool the user turned off
(`disabled`, `disabled by --only`) is not a skip decision of ours and is not listed. Nothing here
decides to skip: a skipped tool never changes the findings, because it had nothing to read."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

_USER_CHOICE = ("disabled",)


def skipped_tools(runs: Iterable[Any]) -> dict[str, str]:
    """{tool: reason} for runs with status `skipped` that the user did not ask for (pure)."""
    out: dict[str, str] = {}
    for run in runs:
        reason = str(getattr(run, "reason", "") or "")
        if run.status == "skipped" and not reason.startswith(_USER_CHOICE):
            out.setdefault(run.tool, reason)
    return out
