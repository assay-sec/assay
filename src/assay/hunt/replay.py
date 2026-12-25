"""Door 3, criteria 16-19 and 23: every accepted candidate is replayed without any LLM. The PoC runs
in a fresh attack box first with the target stopped (it must fail), then against a freshly
recreated target (it must exit 0). The verdict is `candidate.replay_verdict`; this module only does
the I/O: the PoC file, the replay log, the two runs."""

from __future__ import annotations

import math
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from assay import runlog
from assay.hunt import reasons
from assay.hunt import twin as twin_mod
from assay.hunt.candidate import REPLAY_TIMEOUT_S, Candidate, Reliability, reliability_verdict
from assay.hunt.tools import STREAM_LIMIT
from assay.redact import Redactor
from assay.tools import canary as cy


class ReplaySession(Protocol):
    def stop_target(self) -> None: ...
    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]: ...
    def restart(self) -> str: ...


@dataclass(frozen=True)
class RunRecord:
    """One executed PoC run: the round, its result, the `ASSAY_NONCE` it had, and whether the
    recorder was told to label its traffic (`marked`, False: nothing is known about its traffic)."""

    round: int
    rc: int
    timed_out: bool
    nonce: str
    marked: bool
    oob: str | None = None  # oob-canary S3: hit | no_hit | unavailable, for an `oob_claim` pass


def passing_runs(records: list[RunRecord]) -> list[RunRecord]:
    """The runs that exited 0 inside their time: the ones an oracle reads."""
    return [r for r in records if r.rc == 0 and not r.timed_out]


def control_label(candidate_id: str) -> str:
    """The recorder label of one control run (target stopped)."""
    return f"control:{candidate_id}"


def run_label(candidate_id: str, round_no: int) -> str:
    """The recorder label of one PoC run."""
    return f"{candidate_id}:{round_no}"


@dataclass
class ReplayResult:
    reproduced: list[tuple[Candidate, str]] = field(default_factory=list)  # (candidate, poc path)
    discarded: list[tuple[Candidate, str]] = field(default_factory=list)  # (candidate, code)
    details: dict[str, str] = field(default_factory=dict)  # candidate id -> masked detail
    stats: dict[str, Reliability] = field(default_factory=dict)  # candidate id -> K of N
    records: dict[str, list[RunRecord]] = field(default_factory=dict)  # candidate id -> runs
    # retest: the control run (exit code, timed out), None when it did not start; the rounds whose
    # target did not come back ready, and why
    controls: dict[str, tuple[int, bool] | None] = field(default_factory=dict)
    not_ready: dict[str, list[str]] = field(default_factory=dict)  # candidate id -> notes
    # oracle-precision: the benign twin of each eligible candidate; `twin_asked` is True when the
    # caller turned twins on (the oracle then needs one for a SQL or file finding)
    twins: dict[str, twin_mod.TwinRecord] = field(default_factory=dict)
    twin_asked: bool = False


def _cut(text: str) -> str:
    if len(text) <= STREAM_LIMIT:
        return text
    return text[:STREAM_LIMIT] + f"\n[log cut: {len(text) - STREAM_LIMIT} more characters]"


def _section(title: str, rc: int | None, timed_out: bool, output: str) -> str:
    if rc is None:
        return f"== {title}: not run ==\n"
    status = "timeout" if timed_out else f"exit {rc}"
    return f"== {title}: {status} ==\n{output.rstrip()}\n"


def replay_all(
    session: ReplaySession,
    candidates: list[Candidate],
    hunt_dir: Path,
    base: str,
    redactor: Redactor,
    timeout_s: int = REPLAY_TIMEOUT_S,
    remaining_s: Callable[[], float] | None = None,
    runs: int = 1,
    new_nonce: Callable[[], str] = lambda: secrets.token_hex(6),
    new_token: Callable[[], str] = cy.mint_token,
    twin: bool = False,
) -> ReplayResult:
    """`base` is the run directory's name: PoC paths are recorded relative to findings.json.
    Each candidate gets one control run with the target stopped, then up to `runs` rounds of
    (recreate the target, run the PoC with its own `ASSAY_NONCE`), round 1 for every candidate
    before round 2 for any (criterion 17). `remaining_s` is what is left of `max_minutes`: no run
    may start once it is spent, and each run is cut at the smaller of `timeout_s` and what is
    left; a candidate with no run is discarded `time_limit`, one with a pass and fewer than
    `runs` runs is kept `flaky` with detail `incomplete` (criterion 18).
    When the session has a canary receiver (`canary_on`, oob-canary S3), every run, the control
    included, gets its own `CANARY_TOKEN` (never the model's, masked in every log); a passing
    run of a candidate with `oob_claim` is then asked `canary_oracle(token)` (criteria 29-33). The
    exit-code verdict is not changed by the answer.
    With `twin` (hunt, external MCP, chat; never retest) every SQL or file candidate that passed
    and shows its signature gets one benign twin run after the rounds (AD-444), never before one;
    its exit code is ignored."""
    canary_on = bool(getattr(session, "canary_on", False))

    def mint() -> dict[str, str]:
        """The extra `run_poc` argument of one run: a fresh token when the receiver is on."""
        if not canary_on:
            return {}
        token = new_token()
        redactor.add(token)
        return {"token": token}

    def budget() -> int | None:
        """The timeout for the next PoC run, or None when the time is spent."""
        if remaining_s is None:
            return timeout_s
        left = remaining_s()
        return None if left <= 0 else min(timeout_s, max(1, math.ceil(left)))

    result = ReplayResult()
    if not candidates:
        return result
    pocs, replays = hunt_dir / "pocs", hunt_dir / "replays"
    pocs.mkdir(parents=True, exist_ok=True)
    replays.mkdir(parents=True, exist_ok=True)
    for c in candidates:
        (pocs / f"{c.id}.sh").write_text(redactor.text(c.poc) + "\n", encoding="utf-8")
    session.stop_target()
    recorder = getattr(session, "recorder", None)  # the recording hop, when the run has one
    stopped: dict[str, tuple[int, str, bool] | None] = {}
    extra: dict[str, list[str]] = {c.id: [] for c in candidates}  # canary lines of the log
    for c in candidates:
        limit = budget()
        if limit is not None and recorder is not None:
            recorder.mark(control_label(c.id))  # control traffic is never the hunter's `live`
        control = mint()
        stopped[c.id] = (
            None if limit is None else session.run_poc(c.poc, limit, f"{c.id}-off", **control)
        )
        if stopped[c.id] is not None and c.oob_claim and control:
            note = session.canary_stopped_hit(control["token"])  # type: ignore[attr-defined]
            if note:  # criterion 33: ignored, only noted (with who sent it)
                extra[c.id].append(note if isinstance(note, str) else cy.STOPPED_NOTE)
    # (rc, output, timed out) per attempted round; None: the target did not come back ready
    attempts: dict[str, list[tuple[int, str, bool] | None]] = {c.id: [] for c in candidates}
    notes: dict[str, list[str]] = {c.id: [] for c in candidates}
    records: dict[str, list[RunRecord]] = {c.id: [] for c in candidates}
    live = [
        c
        for c in candidates
        if (first := stopped[c.id]) is not None and first[0] != 0 and not first[2]
    ]
    spent = False
    for round_no in range(1, runs + 1):
        for c in live:
            if spent or budget() is None:
                spent = True
                break
            ready = session.restart()
            if ready != "ready":
                attempts[c.id].append(None)
                notes[c.id].append(f"run {round_no}: target did not come back clean: {ready}")
                continue
            limit = budget()
            if limit is None:
                spent = True
                break
            nonce = new_nonce()
            marked = recorder.mark(run_label(c.id, round_no)) if recorder is not None else False
            run_args = mint()
            attempt = session.run_poc(c.poc, limit, f"{c.id}-on{round_no}", nonce=nonce, **run_args)
            attempts[c.id].append(attempt)
            oob = None
            if c.oob_claim and attempt[0] == 0 and not attempt[2]:
                if not run_args:
                    oob = cy.OOB_UNAVAILABLE
                elif remaining_s is None:
                    oob = session.canary_oracle(run_args["token"])  # type: ignore[attr-defined]
                else:  # the wait never passes `max_minutes`
                    oob = session.canary_oracle(  # type: ignore[attr-defined]
                        run_args["token"], max_wait=max(remaining_s(), 0.0)
                    )
                extra[c.id].append(f"run {round_no}: out-of-band {oob}")
            records[c.id].append(RunRecord(round_no, attempt[0], attempt[2], nonce, marked, oob))
        if spent:
            break
    if twin:
        result.twin_asked = True
        result.twins = _run_twins(session, recorder, candidates, records, budget)
    for c in candidates:
        first = stopped[c.id]
        result.controls[c.id] = None if first is None else (first[0], first[2])
        result.not_ready[c.id] = list(notes[c.id])
        if first is None:
            _discard_late(result, replays, c, redactor, runs)
            continue
        s_rc, s_out, s_timeout = first
        tries = attempts[c.id]
        rel = reliability_verdict(
            s_rc,
            s_timeout,
            [None if t is None else (t[0], t[2]) for t in tries],
            runs,
        )
        log = f"poc {c.id}\n" + _section("target stopped", s_rc, s_timeout, s_out)
        for number in range(1, runs + 1):
            if number <= len(tries) and tries[number - 1] is not None:
                rc, out, timed_out = tries[number - 1]  # type: ignore[misc]
                log += _section(f"run {number}/{runs}", rc, timed_out, out)
            else:
                log += _section(f"run {number}/{runs}", None, False, "")
        log += "".join(f"{n}\n" for n in notes[c.id] + extra[c.id])
        if c.id in result.twins:
            log += twin_mod.log_section(result.twins[c.id])
        outcome = f"reproduced ({rel.reliability})" if rel.reproduced else f"discarded: {rel.code}"
        log += f"verdict: {outcome}\nreliability: {rel.passed}/{rel.runs}\n"
        (replays / f"{c.id}.log").write_text(_cut(redactor.text(log)), encoding="utf-8")
        result.stats[c.id] = rel
        result.records[c.id] = records[c.id]
        if rel.reproduced:
            result.reproduced.append((c, f"{base}/hunt/pocs/{c.id}.sh"))
            if rel.detail:
                result.details[c.id] = rel.detail
            runlog.emit(
                "hunter",
                f"replay {c.id} confirmed ({rel.reliability} {rel.passed}/{rel.runs})",
                kind="replay",
            )
        else:
            code = rel.code or reasons.NOT_REPRODUCED
            result.discarded.append((c, code))
            if code == reasons.TARGET_NOT_READY and notes[c.id]:
                result.details[c.id] = redactor.text(notes[c.id][0].split(": ", 1)[1])[
                    : reasons.DETAIL_MAX
                ]
            runlog.emit(
                "hunter",
                f"replay {c.id} discarded: {code}",
                kind="replay",
                level="warn",
            )
    return result


def _run_twins(
    session: ReplaySession,
    recorder: object,
    candidates: list[Candidate],
    records: dict[str, list[RunRecord]],
    budget: Callable[[], int | None],
) -> dict[str, twin_mod.TwinRecord]:
    """The twin of each eligible candidate (door 3): one restart and one PoC run each, after all
    rounds. `collect_recording` is asked once, and only when a candidate is eligible."""
    picks: list[tuple[Candidate, str, RunRecord]] = []
    for c in candidates:
        check = twin_mod.eligible(c.cwe, c.oob_claim, c.location)
        passed = next(iter(passing_runs(records[c.id])), None)
        if check is not None and passed is not None and passed.marked:
            picks.append((c, check, passed))
    collect = getattr(session, "collect_recording", None)
    if not picks or collect is None:
        return {}
    try:
        recording = collect()
    except Exception:  # the oracle then reports `not_recorded`
        recording = None
    twins: dict[str, twin_mod.TwinRecord] = {}
    for c, check, first in picks[: twin_mod.TWIN_MAX]:
        label = run_label(c.id, first.round)
        seen = [e for e in recording or [] if e.get("label") == label]
        shown = twin_mod.signature_exchange(check, seen, c.location)
        if shown is None:
            continue  # signature_absent with or without a twin: no restart
        made = twin_mod.plan(c.poc, shown, c.location.get("param"), first.nonce)
        if isinstance(made, str):
            twins[c.id] = twin_mod.TwinRecord(c.id, skip=made)
            continue
        limit = budget()
        if limit is None:
            twins[c.id] = twin_mod.TwinRecord(c.id, skip=twin_mod.TIME_SPENT)
            continue
        if session.restart() != "ready":
            twins[c.id] = twin_mod.TwinRecord(c.id, skip=twin_mod.NOT_READY)
            continue
        marked = recorder.mark(twin_mod.twin_label(c.id)) if recorder is not None else False  # type: ignore[attr-defined]
        rc, _out, timed_out = session.run_poc(made.script, limit, f"{c.id}-twin", nonce=first.nonce)
        twins[c.id] = twin_mod.TwinRecord(c.id, made.benign, made.rewrites, rc, timed_out, marked)
    return twins


def _discard_late(
    result: ReplayResult, replays: Path, c: Candidate, redactor: Redactor, runs: int = 1
) -> None:
    (replays / f"{c.id}.log").write_text(
        redactor.text(
            f"poc {c.id}\nnot replayed: time limit reached\n"
            f"verdict: discarded: {reasons.TIME_LIMIT}\n"
            f"reliability: 0/{runs}\n"
        ),
        encoding="utf-8",
    )
    result.discarded.append((c, reasons.TIME_LIMIT))
    runlog.emit(
        "hunter", f"replay {c.id} discarded: {reasons.TIME_LIMIT}", kind="replay", level="warn"
    )
