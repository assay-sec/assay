"""Door 2: the three session tools, the only things an agent can do. None takes a destination
address; the one reachable target is whatever the internal network holds. Every driver gets the
same names and descriptions (criterion 55), kept here and nowhere else."""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from assay import runlog
from assay.grounding import GroundingContext, locate, snippet_state
from assay.hunt import caps as caps_mod
from assay.hunt import context, framing, ledger, reasons, repeats
from assay.hunt.candidate import (
    MAX_CANDIDATES,
    POC_FAILED_RULE,
    Candidate,
    identity,
    rule_text,
    validate,
)
from assay.redact import Redactor, mask_secrets

STREAM_LIMIT = 20_000
DEFAULT_TIMEOUT_S = 120
MAX_TIMEOUT_S = 600

TOOL_NAMES = ("box_exec", "report_finding", "target_restart")
# The 7-argument text. Only the hunt session's own endpoint takes `snippet` (plan door 3, review
# P2), so `DESCRIPTIONS["report_finding"]` (the hunt's) adds the snippet note and the external
# MCP server and the chat tools advertise this plain text.
REPORT_FINDING_PLAIN = (
    "Report a candidate finding with a proof of concept: a sh script that exits 0 only when "
    "the flaw is reproduced against $TARGET_URL, exit 1 when the target answered and the flaw "
    "is not there, and any other code when the PoC itself failed. kind is one of sca, "
    "secret, sast, iac, image, dast; severity is one of critical, high, medium, low, info; "
    "cwe is like "
    '"CWE-89". location is either {"path": <file in /repo, relative>, "line": <int>} '
    'or {"method": <GET|POST|...>, "url": <full URL starting with $TARGET_URL>, '
    '"param": <parameter name, or "" when none>}.'
)

EVIDENCE_NOTE = (
    " Optionally send evidence, a list of at most 5 of {method, path, quote}: a quote of 8 to 500 "
    "characters copied from a response you saw at that method and path. Assay checks it against "
    "what it recorded and labels the finding; it never drops one."
)


DESCRIPTIONS = {
    "box_exec": (
        "Run a shell command inside the attack box and return stdout, stderr and exit_code. The "
        "box can reach only the target, whose address is in $TARGET_URL; it has no other network "
        "access. The target's source is read-only in /repo, the scan's logs are read-only in "
        "/run, and /work is writable. curl, python3, jq, sqlmap, ffuf, nuclei and semgrep are "
        "installed. Long output is cut and the result says how many characters were not shown; "
        "use head, tail or grep to see the rest."
    ),
    "report_finding": (
        REPORT_FINDING_PLAIN
        + " For a code location also send snippet, the vulnerable lines copied exactly from the "
        "file (at most 30 lines and 2000 characters): Assay finds them in the file and fixes the "
        "line number. The result's location says whether the line was found (exact), only partly "
        "found (approximate) or taken as reported." + EVIDENCE_NOTE
    ),
    "target_restart": (
        "Recreate the target's containers and volumes from scratch and report ready or "
        "not_ready. Use it after the target was damaged or its data changed."
    ),
}


OOB_CLAIM_NOTE = " Set oob_claim true when the flaw is a callback the target makes to $CANARY_URL."


def report_finding_description(canary_on: bool = False) -> str:
    """The hunt's `report_finding` text; one short phrase on `oob_claim` only when the session's
    receiver is up (oob-canary S3)."""
    return DESCRIPTIONS["report_finding"] + (OOB_CLAIM_NOTE if canary_on else "")


def box_exec_description() -> str:
    """`box_exec`'s text, plus one sentence about the wordlists only when they are mounted."""
    from assay.wordlists import box_exec_note

    return DESCRIPTIONS["box_exec"] + box_exec_note()


class Session(Protocol):
    def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]: ...
    def restart(self) -> str: ...


# a pair cut by a 200-character excerpt has no closing quote: it ends at the end of the text
_SNIPPET_PAIR = re.compile(r'"snippet"\s*:\s*"(?:[^"\\]|\\.)*(?:"|$)')
OMITTED = "[snippet omitted]"


def _without_snippet(value: Any, hidden: frozenset[str] = frozenset()) -> Any:
    """A driver's event may echo a `report_finding` call; the quoted code is untrusted data and
    is kept out of the transcript and the live log (grounding S3, criterion 35). By structure: a
    `snippet` key at any depth and a `"snippet": "..."` pair inside any string (a driver that
    logs the arguments as JSON text). By value: any text of `hidden`, the snippets this session
    already received (review P13)."""
    if isinstance(value, dict):
        return {
            k: OMITTED if k == "snippet" else _without_snippet(v, hidden) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_without_snippet(v, hidden) for v in value]
    if isinstance(value, str):
        value = _SNIPPET_PAIR.sub(f'"snippet": "{OMITTED}"', value)
        for text in hidden:
            value = value.replace(text, OMITTED)
    return value


class HuntLog:
    """`hunt/commands.log` and `hunt/transcript.jsonl`, every line masked (criterion 9)."""

    def __init__(
        self, directory: Path, redactor: Redactor, log: runlog.RunLog | None = None
    ) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self.redactor = redactor
        self._lock = threading.Lock()
        self._hidden: set[str] = set()  # snippets already received (review P13)
        self._told: set[str] = set()
        self._commands = directory / "commands.log"
        self._transcript = directory / "transcript.jsonl"
        self._commands.touch()
        self._transcript.touch()
        # live-logs: the same facts go to `logs/hunter.jsonl` of the run folder. The log of the
        # run being written (the hunt's own session) when there is one; else a plain writer.
        self._log: runlog.RunLog | None = log or runlog.current()
        if self._log is None and directory.name == "hunt":
            self._log = runlog.RunLog(directory.parent, "hunt", redactor, live=False).start()

    def _emit(self, stream: str, line: str, kind: str, level: str = "info") -> None:
        if self._log is not None:
            self._log.append("hunter", stream, line, level, kind=kind)

    def command(self, command: str, exit_code: int, duration_s: float) -> None:
        stamp = datetime.now(UTC).isoformat(timespec="seconds")
        line = f"{stamp} exit={exit_code} duration={duration_s:.2f}s command={json.dumps(command)}"
        self._append(self._commands, self.redactor.text(line))
        self._emit("event", line, "box_cmd")

    def context(self, kind: str, line: str, level: str = "info", **fields: Any) -> None:
        """hunt-context: one transcript event and one `hunter.jsonl` line (masked)."""
        self._append(
            self._transcript,
            json.dumps(
                self.redactor.walk({"type": "context", "kind": kind, "text": line, **fields}),
                ensure_ascii=False,
            ),
        )
        self._emit("event", self.redactor.text(line), "note", level)

    def context_once(self, line: str, kind: str = "note") -> None:
        """A context line said once per hunt (criterion 34)."""
        if line not in self._told:
            self._told.add(line)
            self.context(kind, line)

    def header(self, line: str) -> None:
        """hunt-tasks criterion 60: `# task <id> <class> <target>` before each task's commands."""
        self._append(self._commands, self.redactor.text(line))

    def output(self, stdout: str, stderr: str) -> None:
        """What a box command printed, line by line (`box_out`)."""
        for stream, text in (("stdout", stdout), ("stderr", stderr)):
            for raw in runlog.split_lines(text):
                level = runlog.guess_level(raw) if stream == "stderr" else "info"
                self._emit(stream, raw, "box_out", level)

    def tool_call(self, name: str, arguments: dict[str, Any]) -> None:
        self._emit("event", f"{name} {json.dumps(arguments, ensure_ascii=False)}", "tool_call")

    def hide(self, text: Any) -> None:
        """Keep a received snippet out of every later event, wherever it is echoed."""
        if isinstance(text, str) and len(text.strip()) >= 8:
            self._hidden.update({text.strip(), json.dumps(text.strip())[1:-1]})

    def event(self, event: dict[str, Any]) -> None:
        event = _without_snippet(event, frozenset(self._hidden))
        self._append(self._transcript, json.dumps(self.redactor.walk(event), ensure_ascii=False))
        if event.get("event") == "candidate":
            self._emit(
                "event",
                f"candidate #{event.get('number')} {event.get('id')} needs_validation",
                "candidate",
            )
        elif event.get("type") == "structured":
            stages = ",".join(str(n) for n in event.get("stages") or [])
            detail = f" (stages {stages})" if stages else ""
            self._emit(
                "event",
                f"model output {event.get('class')}{detail}: {event.get('action')}",
                "driver",
                "info" if event.get("class") == "repaired" else "warn",
            )
        elif event.get("type") == "stderr":
            self._emit("event", f"driver stderr: {event.get('text', '')}", "driver", "warn")
        elif event.get("type") in ("result", "error"):
            detail = event.get("subtype") or event.get("error") or ""
            cost = event.get("total_cost_usd")
            extra = f" cost={cost}" if cost is not None else ""
            self._emit("event", f"driver {event['type']}: {detail}{extra}", "driver")

    def _append(self, path: Path, line: str) -> None:
        with self._lock, path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def cut(text: str, limit: int = STREAM_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[output cut: {len(text) - limit} more characters not shown]"


@dataclass
class HuntTools:
    """The session-facing logic. A driver reaches it through the loopback MCP endpoint (or, in
    tests, directly). Counts steps and refuses further calls past `max_steps`."""

    session: Session
    log: HuntLog
    max_steps: int
    clock: Callable[[], float] = time.monotonic
    steps: int = 0
    commands: int = 0
    candidates: list[Candidate] = field(default_factory=list)
    base_url: str | None = None  # `run.base_url`: a reported URL must be inside it
    recorder_url: str | None = None  # `TARGET_URL` when a recorder runs: stored as `base_url`
    repo: Path | None = None  # the hunt's read-only checkout: where a snippet is looked up
    dryrun: bool = False  # hunt-poc-dryrun, AD-461: run the PoC once in the box at report time
    caps: caps_mod.Caps | None = None  # the driver-independent ceilings (assay.hunt.caps)
    nonce_gen: Callable[[], str] = framing.new_nonce  # tests pin it
    step_limit_hit: bool = False
    wrapup_started: bool = False  # the first step that met the wrap-up phase (S4)
    wrapup_refused: bool = (
        False  # a command was refused in the wrap-up: the driver ends a turn later
    )
    wrapup_spent: float | None = None
    wrapup_base: int = 0  # candidates held when the phase began
    limit_hit: str | None = None  # the ledger reason of the first refused step
    rejections: list[reasons.Reason] = field(default_factory=list)  # refused at report time
    stream_limit: int = STREAM_LIMIT  # what a result carries per stream (AD-436)
    repeats: repeats.Repeats = field(default_factory=repeats.Repeats)
    repeat_stopped: bool = False  # the 5th refusal: the task is over (AD-435)
    stats: context.Stats = field(default_factory=context.Stats)
    rows: list[ledger.Row] = field(default_factory=list)  # one per box_exec, built by code (AD-438)
    recording_label: str | None = None  # `task:<id>`: the recorder exchanges of this task
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def mask(self, text: str) -> str:
        return mask_secrets(self.log.redactor.text(text))

    def _guard(self, hook: Callable[[], Any], default: Any = None) -> Any:
        """Criterion 44: a broken hook is logged and the call goes on as before."""
        try:
            return hook()
        except Exception as exc:
            self.log.context("warn", f"context hook failed: {type(exc).__name__}", level="warn")
            return default

    def _noted(self, result: dict[str, Any], *extra: str | None) -> dict[str, Any]:
        """Add the optional `notice` (criteria 2, 4, 8): code text, outside any frame."""
        left = self._guard(lambda: context.step_notice(self.steps, self.max_steps))
        text = context.join_notices(*extra, left)
        if left and self.stats.notice_at_step is None:
            self.stats.notice_at_step = self.steps
            self.log.context("notice", "notice: last 2 steps", step=self.steps)
        if text:
            result = {**result, "notice": text}
        return result

    def _step(self, reporting: bool = False) -> str | None:
        with self._lock:
            refusal = (
                self.caps.refusal(self.steps, reporting)
                if self.caps is not None
                else (
                    f"{caps_mod.STEPS} ({self.max_steps}): {caps_mod.ALLOWED}"
                    if self.steps >= self.max_steps
                    else None
                )
            )
            if (
                self.caps is not None
                and self.caps.reserve
                and not self.wrapup_started
                and self.caps.phase() == "wrapup"
            ):
                self.wrapup_started = True
                self.wrapup_spent = self.caps.cost()
                self.wrapup_base = len(self.candidates)
            if refusal is not None and refusal.startswith("wrap-up:"):
                self.wrapup_refused = True
                return refusal
            if refusal is not None:
                reason = refusal.split(" (")[0].split(":")[0]
                self.limit_hit = self.limit_hit or reason
                self.step_limit_hit = self.step_limit_hit or reason == caps_mod.STEPS
                return refusal
            self.steps += 1
        return None

    def box_exec(self, command: str, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
        refused = self._step()
        if refused:
            return {"error": refused}
        again = self._guard(lambda: self._repeat_refusal(command))
        if again:
            return self._noted({"error": again})
        timeout = max(1, min(int(timeout_s), MAX_TIMEOUT_S))
        self.log.tool_call("box_exec", {"command": command, "timeout_s": timeout})
        started = self.clock()
        code, out, err = self.session.box_exec(command, timeout)
        self.commands += 1
        self.log.command(command, code, self.clock() - started)
        self.log.output(cut(out), cut(err))
        notice = self._guard(lambda: self._record_repeat(command, code, out, err))
        self._guard(
            lambda: self.rows.append(
                ledger.row(
                    self.steps, command, code, out, repeats.signature(code, out, err), self.mask
                )
            )
        )
        mask = self.log.redactor.text
        framed = framing.frame_fields(
            {  # masked whole, then cut: a secret never straddles the cut
                "stdout": cut(mask(out), self.stream_limit),
                "stderr": cut(mask(err), self.stream_limit),
            },
            self.nonce_gen,
        )
        if framed is None:
            return self._noted({"error": framing.FRAME_ERROR})
        return self._noted({**framed, "exit_code": code}, notice)

    def _repeat_refusal(self, command: str) -> str | None:
        with self._lock:
            if self.repeat_stopped:
                return repeats.STOPPED
            text = self.repeats.check(command)
            self.stats.refused = self.repeats.refusals
            if text is None:
                return None
            self.repeat_stopped = self.repeats.stopped
            line = f"repeat: refused command {self.repeats.refusals} times"
            if self.repeat_stopped:
                line += ", task stopped"
            self.log.context("repeat", line, level="warn", refused=self.repeats.refusals)
            return text

    def _record_repeat(self, command: str, code: int, out: str, err: str) -> str | None:
        with self._lock:
            notice = self.repeats.record(command, self.steps, code, out, err)
            self.stats.repeats = self.repeats.notices
        if notice:
            self.log.context("repeat", f"repeat: {notice}", step=self.steps)
        return notice

    def report_finding(
        self,
        title: str,
        kind: str,
        severity: str,
        cwe: str,
        location: dict[str, Any],
        description: str,
        poc: str,
        snippet: Any = None,
        oob_claim: bool = False,
        evidence: Any = None,
    ) -> dict[str, Any]:
        refused = self._step(reporting=True)
        if refused:
            return {"error": refused}
        return self._noted(
            self._report(
                title, kind, severity, cwe, location, description, poc, snippet, oob_claim, evidence
            )
        )

    def _report(
        self,
        title: str,
        kind: str,
        severity: str,
        cwe: str,
        location: dict[str, Any],
        description: str,
        poc: str,
        snippet: Any,
        oob_claim: bool,
        evidence: Any,
    ) -> dict[str, Any]:
        self.log.tool_call(  # the snippet is untrusted data and is never logged (criterion 35)
            "report_finding",
            {"title": title, "kind": kind, "severity": severity, "cwe": cwe, "location": location},
        )
        self.log.hide(snippet)
        with self._lock:
            args = {
                "title": title,
                "kind": kind,
                "severity": severity,
                "cwe": cwe,
                "location": location,
                "description": description,
                "poc": poc,
                "evidence": evidence,
            }
            checked = validate(args, self.base_url, self.recorder_url)
            if isinstance(checked, str):
                return self._reject(checked, args)
            if len(self.candidates) >= MAX_CANDIDATES:
                return self._reject("limit", args)
            state = snippet_state(snippet)
            if state == "bad" or (state == "ok" and "path" not in checked.location):
                return self._reject("snippet", args)
            where = "reported"
            if "path" in checked.location:
                where = self._resolve(checked, snippet if state == "ok" else None)
            if any(c.id == checked.id for c in self.candidates):
                return self._reject("duplicate", args)
            checked.oob_claim = oob_claim is True
        if self.dryrun and (failed := self._dry_run(checked.poc)) is not None:
            return failed  # outside the lock: the script may run for the whole timeout
        with self._lock:
            if len(self.candidates) >= MAX_CANDIDATES:
                return self._reject("limit", args)
            if any(c.id == checked.id for c in self.candidates):
                return self._reject("duplicate", args)
            self.candidates.append(checked)
            number = len(self.candidates)
        self.log.event({"event": "candidate", "number": number, "id": checked.id})
        return {"accepted": checked.id, "location": where}

    def _dry_run(self, poc: str) -> dict[str, Any] | None:
        """AD-461: the PoC once in the attack box. None when it exits 0; otherwise the refusal
        the model can act on in the same task. It judges nothing: the replay stays the proof."""
        started = self.clock()
        code, out, err = self.session.box_exec(poc, DEFAULT_TIMEOUT_S)
        self.log.command(poc, code, self.clock() - started)
        self.log.output(cut(out), cut(err))
        if code == 0:
            return None
        self.rejections.append(reasons.Reason(reasons.POC_FAILED_IN_BOX, f"exit {code}"))
        answer: dict[str, Any] = {
            "rejected": reasons.POC_FAILED_IN_BOX,
            "rule": POC_FAILED_RULE,
            "exit_code": code,
        }
        mask = self.log.redactor.text
        framed = framing.frame_fields(
            {
                "stdout": cut(mask(out), self.stream_limit),
                "stderr": cut(mask(err), self.stream_limit),
            },
            self.nonce_gen,
        )
        return {**answer, **framed} if framed is not None else answer

    def _reject(self, key: str, args: dict[str, Any]) -> dict[str, Any]:
        """Record the refusal with its closed code (AD-319); the answer keeps the old key and
        adds the rule that refused it (AD-326)."""
        self.rejections.append(reasons.from_rejected(key))
        return {"rejected": key, "rule": rule_text(key, args, self.base_url)}

    def _resolve(self, c: Candidate, snippet: str | None) -> str:
        """Criteria 28-32: anchor a code candidate to the line where its snippet is, before the
        id is computed. Only an exact match changes the id's line (door 5). Returns the
        `location` word of the tool result."""
        reported = c.location["line"]
        lines = GroundingContext(self.repo).lines(c.location["path"])
        if lines is None:
            c.resolution, c.gaps = "reported", ["source_missing"]
            return "reported"
        if snippet is None:
            c.resolution, c.gaps = "reported", ["no_snippet"]
            return "reported"
        found = locate(lines, snippet, reported)
        c.location = {**c.location, "line": found.line}
        c.resolution, c.reported_line, c.gaps = found.resolution, found.reported_line, found.gaps
        c.id = identity(c.kind, c.cwe, {**c.location, "line": found.id_line})
        return found.resolution

    def target_restart(self) -> dict[str, Any]:
        refused = self._step()
        if refused:
            return {"error": refused}
        if self.repeat_stopped:
            return self._noted({"error": repeats.STOPPED})
        self.log.tool_call("target_restart", {})
        result = self.session.restart()
        self._guard(self.repeats.reset)
        status = result.split(":", 1)[0]
        if result == status:
            return self._noted({"status": status})
        framed = framing.frame_fields({"reason": self.log.redactor.text(result)}, self.nonce_gen)
        if framed is None:
            return self._noted({"error": framing.FRAME_ERROR})
        return self._noted({"status": status, **framed})
