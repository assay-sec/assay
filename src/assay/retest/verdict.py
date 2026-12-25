"""Criteria 3-10 and 16-20: the result of a retest, one pure function with no I/O (AD-387).

The order: a pass with a failing control (non-zero exit or timed out) is `still_reproducible`;
then the control (timeout, passes without the target), any timeout, no run executed, a PoC exit
code other than 0 or 1, the recorded answers of each run, runs missing; only then `fixed`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from assay.retest import reasons


@dataclass(frozen=True)
class Control:
    """The run with the target stopped."""

    rc: int
    timed_out: bool


@dataclass(frozen=True)
class RunIn:
    """One executed PoC run. `label` is the recorder label of its traffic; `marked` False means the
    recorder was not told to label it, so no exchange can be attributed to it."""

    rc: int
    timed_out: bool
    label: str
    marked: bool = True


@dataclass(frozen=True)
class Verdict:
    result: str
    reason: str | None
    passed: int
    detail: str = ""


def _passed(run: RunIn) -> bool:
    return run.rc == 0 and not run.timed_out


def _norm(path: str) -> str:
    return path.rstrip("/") or "/"


def _path_of(location: Mapping[str, Any]) -> tuple[str, str] | None:
    """(METHOD, path) of a request location; None for a code location (any path counts)."""
    if "url" not in location:
        return None
    path = urlsplit(str(location["url"])).path or "/"
    return str(location.get("method") or "").upper(), _norm(path)


FIXED_APP_STATUSES = frozenset({400, 401, 403, 405, 422})


def _status(item: Mapping[str, Any]) -> int | None:
    status = item.get("status")
    return status if isinstance(status, int) and not isinstance(status, bool) else None


def _fixed_app_answer(status: int | None) -> bool:
    """Criterion 16: an answer a fixed app gives. 404 and 429 are a removed route or a mis-booted
    target as much as a fix (criterion 16a)."""
    return status is not None and (200 <= status < 400 or status in FIXED_APP_STATUSES)


def _answers(
    run: RunIn, exchanges: Sequence[Mapping[str, Any]], place: tuple[str, str] | None
) -> tuple[str | None, list[int]]:
    """`(None, statuses)` when the run counts, else `(reason, statuses)`."""
    if not run.marked:
        return reasons.NO_RESPONSE_SEEN, []
    mine = [e for e in exchanges if e.get("label") == run.label]
    if place is not None:
        mine = [
            e
            for e in mine
            if str(e.get("method") or "").upper() == place[0]
            and _norm(str(e.get("path") or "/")) == place[1]
        ]
    if not mine:
        return reasons.NO_RESPONSE_SEEN, []
    statuses = [s for e in mine if (s := _status(e)) is not None]
    if any(_fixed_app_answer(_status(e)) for e in mine):
        return None, statuses
    if all((s := _status(e)) is None or s >= 500 for e in mine):
        return reasons.TARGET_ERROR, statuses
    return reasons.UNEXPECTED_STATUS, statuses


def _listed(statuses: list[int]) -> str:
    return "statuses " + ",".join(str(s) for s in sorted(set(statuses)))


def verdict(
    control: Control | None,
    runs: Sequence[RunIn | None],
    exchanges: Sequence[Mapping[str, Any]] | None,
    location: Mapping[str, Any],
    planned: int,
    not_ready_note: str = "",
) -> Verdict:
    """`runs` holds one entry per attempted round in order: a `RunIn`, or None when the target did
    not come back ready (not run). Rounds never attempted are absent (the time ran out).
    `exchanges` is None when the target is not recorded (https). `not_ready_note` is the masked
    why of a `target_not_ready`."""
    executed = [r for r in runs if r is not None]
    passes = sum(1 for r in executed if _passed(r))
    if control is not None and passes and (control.rc != 0 or control.timed_out):
        return Verdict(reasons.STILL_REPRODUCIBLE, None, passes)
    if control is None:
        return Verdict(reasons.CANNOT_CONFIRM, reasons.TIME_LIMIT, passes)
    if control.timed_out:
        return Verdict(reasons.CANNOT_CONFIRM, reasons.TIMEOUT, passes, "control run timed out")
    if control.rc == 0:
        return Verdict(reasons.CANNOT_CONFIRM, reasons.POC_PASSES_WITHOUT_TARGET, passes)
    if any(r.timed_out for r in executed):
        return Verdict(reasons.CANNOT_CONFIRM, reasons.TIMEOUT, passes)
    if not executed:
        if None in runs:
            return Verdict(
                reasons.CANNOT_CONFIRM,
                reasons.TARGET_NOT_READY,
                0,
                not_ready_note[: reasons.DETAIL_MAX],
            )
        return Verdict(reasons.CANNOT_CONFIRM, reasons.TIME_LIMIT, 0)
    bad = sorted({r.rc for r in executed if r.rc not in (0, 1)})
    if bad:
        return Verdict(
            reasons.CANNOT_CONFIRM, reasons.POC_ERROR, 0, "exit " + ", ".join(map(str, bad))
        )
    place = _path_of(location)
    seen: list[int] = []
    for run in executed:
        if exchanges is None:
            return Verdict(reasons.CANNOT_CONFIRM, reasons.NO_RESPONSE_SEEN, 0, "not_recorded")
        why, statuses = _answers(run, exchanges, place)
        seen += statuses
        if why is not None:
            return Verdict(reasons.CANNOT_CONFIRM, why, 0, _listed(statuses) if statuses else "")
    if len(executed) < planned:
        return Verdict(
            reasons.CANNOT_CONFIRM,
            reasons.INCOMPLETE,
            0,
            f"{len(executed)} of {planned}; {_listed(seen)}",
        )
    return Verdict(reasons.FIXED, None, 0, _listed(seen))
