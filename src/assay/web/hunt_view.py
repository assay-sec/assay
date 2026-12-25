"""hunt-view (AD-418 to AD-423): what the AI hunter did in one run, read from the run folder.
Pure functions over `findings.run/` (`hunt/tasks.json`, `hunt/transcript.jsonl`,
`hunt/commands.log`, `logs/hunter.jsonl`, `logs/live.json`) and the `findings.json` of the run.
Everything read is untrusted target or model content: nothing here executes or follows it, every
file is opened without following a symlink, and the routes mask the result again."""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay import runlog
from assay.hunt.tasks import FREE_ID

PAGE_DEFAULT = 200
PAGE_MAX = 500
OUTPUT_CAP = 100_000  # characters of one command output served; the rest is `cut`
TEXT_CAP = 20_000  # characters of a model text, a call argument or a note
LINE_CAP = 4_000_000  # a transcript line longer than this is skipped, not parsed
STALE_OTHER_HOST_S = 600.0  # a `running` marker of another host older than this is interrupted
TASK_ID_RE = re.compile(r"^T-[A-Za-z0-9]{1,32}$")
_TASK_OF_BRIEF = re.compile(r"\btask: (T-[A-Za-z0-9]{1,32})\b")
_STARTED = re.compile(r"^task (T-[A-Za-z0-9]{1,32}) started$")
_PROGRESS = re.compile(r"progress: steps (\d+)/(\d+), minutes ([\d.]+)/([\d.]+)(?:, cost (.*))?")
_HUNT_STARTED = re.compile(
    r"^hunt started: driver (\S+), model (.+?), max_steps (\d+), max_minutes ([\d.]+)"
)
_COMMAND_LINE = re.compile(
    r"^(\S+) exit=(-?\d+) duration=([\d.]+)s command=(\".*\")\s*$", re.DOTALL
)
_REPLAY = re.compile(r"^replay (\S+) (confirmed|discarded)(?:: (.*))?$", re.DOTALL)
_DATA_MARK = re.compile(r"^\[\[(?:END-)?ASSAY-DATA nonce=[0-9a-f]+(?: field=\w+)?\]\]$")
ENDING_REASONS = ("interrupted", "driver_failed", "session_failed")


def hunt_dir_of(folder: Path) -> Path | None:
    """`<run>/findings.run/hunt`, only when it is a real directory inside the run folder."""
    run = folder / "findings.run"
    hunt = run / "hunt"
    try:
        if run.is_symlink() or hunt.is_symlink() or not hunt.is_dir():
            return None
        if hunt.resolve().parent.parent != folder.resolve():
            return None
    except OSError:
        return None
    return hunt


def _lines(path: Path) -> Iterator[str]:
    """The lines of a regular file (no symlink), split on the newline only; none when it is gone."""
    try:
        handle = runlog.open_regular(path)
    except OSError:
        return
    with handle:
        for raw in handle:
            if len(raw) > LINE_CAP:
                yield ""
                continue
            yield raw.decode("utf-8", errors="replace").rstrip("\n")


def _json_lines(path: Path) -> Iterator[Any]:
    for line in _lines(path):
        try:
            yield json.loads(line)
        except ValueError:
            continue


def _read_tasks(hunt: Path) -> list[dict[str, Any]]:
    try:
        with runlog.open_regular(hunt / "tasks.json") as handle:
            doc = json.loads(handle.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return []
    rows = doc.get("tasks") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        return []
    return [r for r in rows if isinstance(r, dict) and TASK_ID_RE.fullmatch(str(r.get("id")))]


class HunterLog:
    """`logs/hunter.jsonl` grouped by task: the header facts, the commands of each task with the
    lines they printed, the replay verdicts and the last progress."""

    def __init__(self) -> None:
        self.driver: str | None = None
        self.model: str | None = None
        self.max_steps: int | None = None
        self.max_minutes: float | None = None
        self.started: list[str] = []  # task ids in the order they started
        self.commands: dict[str, list[dict[str, Any]]] = {}
        self.replays: dict[str, dict[str, Any]] = {}
        self.progress: dict[str, Any] | None = None
        self.ceilings: str | None = None
        self.first_ts: str | None = None
        self.last_ts: str | None = None

    @classmethod
    def read(cls, logs: Path, *, outputs: bool = True) -> HunterLog:
        """`outputs=False` skips the `box_out` lines: the header and the task list do not need
        them, and the poll of a running hunt stays cheap."""
        out = cls()
        current = FREE_ID
        for rec in _json_lines(logs / "hunter.jsonl"):
            if not isinstance(rec, dict):
                continue
            line, kind = str(rec.get("line", "")), rec.get("kind")
            ts = rec.get("ts") if isinstance(rec.get("ts"), str) else None
            out.first_ts = out.first_ts or ts
            out.last_ts = ts or out.last_ts
            if kind == "driver":
                out._driver_line(line)
                m = _STARTED.match(line)
                if m:
                    current = m.group(1)
                    out.started.append(current)
            elif kind == "box_cmd":
                cmd = parse_command(line)
                out.commands.setdefault(current, []).append({**cmd, "ts": ts, "out": []})
            elif kind == "box_out" and outputs:
                rows = out.commands.get(current)
                if rows:
                    rows[-1]["out"].append((str(rec.get("stream")), line))
            elif kind == "replay":
                m = _REPLAY.match(line)
                if m:
                    out.replays[m.group(1)] = {
                        "confirmed": m.group(2) == "confirmed",
                        "reason": m.group(3) or "",
                        "ts": ts,
                    }
        return out

    def _driver_line(self, line: str) -> None:
        m = _HUNT_STARTED.match(line)
        if m:
            self.driver, self.model = m.group(1), m.group(2)
            self.max_steps, self.max_minutes = int(m.group(3)), float(m.group(4))
            return
        p = _PROGRESS.search(line)
        if p:
            self.progress = {
                "steps": int(p.group(1)),
                "max_steps": int(p.group(2)),
                "minutes": float(p.group(3)),
                "max_minutes": float(p.group(4)),
                "cost": p.group(5) if p.group(5) and p.group(5) != "unknown" else None,
            }
            return
        c = re.match(r"^ceilings reached: (.*)$", line)
        if c:
            self.ceilings = c.group(1)


def parse_command(line: str) -> dict[str, Any]:
    """`<ts> exit=0 duration=0.34s command="cat x"` -> parts (the command is a JSON string)."""
    m = _COMMAND_LINE.match(line)
    if not m:
        return {"command": line, "exit": None, "duration": None}
    try:
        command = json.loads(m.group(4))
    except ValueError:
        command = m.group(4).strip('"')
    return {"command": str(command), "exit": int(m.group(2)), "duration": float(m.group(3))}


def _commands_log(hunt: Path) -> dict[str, list[dict[str, Any]]]:
    """`hunt/commands.log` by task: the durations when `logs/hunter.jsonl` is missing."""
    out: dict[str, list[dict[str, Any]]] = {}
    current = FREE_ID
    for line in _lines(hunt / "commands.log"):
        if line.startswith("# task "):
            parts = line.split()
            current = parts[2] if len(parts) > 2 and TASK_ID_RE.fullmatch(parts[2]) else FREE_ID
            continue
        m = _COMMAND_LINE.match(line)
        if m:
            out.setdefault(current, []).append({**parse_command(line), "ts": m.group(1), "out": []})
    return out


def _parse_stamp(text: Any) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo else None


def ledger_entry(document: dict[str, Any] | None) -> dict[str, Any] | None:
    """The hunter's row of `coverage` in `findings.json`: it is there once the hunt wrote its
    outcome."""
    for row in (document or {}).get("coverage", []) or []:
        if isinstance(row, dict) and row.get("tool") == "hunter":
            return row
    return None


def run_status(
    live: dict[str, Any] | None,
    ledger: dict[str, Any] | None,
    now: datetime | None = None,
    host: str | None = None,
) -> str:
    """`finished` (the hunt wrote its outcome), `running`, or `interrupted`: `live.json` says
    running but the pid is gone on this host (`runlog.live_state` already says so), or the host
    differs and `updated` is older than 10 minutes, or the marker says the process ended without
    an outcome in `findings.json`."""
    if ledger is not None:
        return "finished"
    if live is None:
        return "interrupted"
    state = live.get("state")
    if state == "running":
        now = now or datetime.now(UTC)
        other_host = live.get("host") != (host or socket.gethostname())
        updated = _parse_stamp(live.get("updated"))
        if other_host and (updated is None or (now - updated).total_seconds() > STALE_OTHER_HOST_S):
            return "interrupted"
        return "running"
    return "interrupted"  # done or failed, and no outcome written: it never finished its work


def _task_status(
    row: dict[str, Any], started: bool, last: bool, status: str
) -> tuple[str, str | None]:
    state, reason = row.get("state"), row.get("reason")
    if not started:
        if reason or status != "running":
            return "not_reached", reason
        return "planned", None
    if state in ("tested", "clean"):
        return "ended", reason or state
    if status == "running" and last and not reason:
        return "running", None
    if status == "interrupted" and (not reason or reason in ENDING_REASONS):
        return "interrupted", reason
    return "ended", reason or state


def build_run(
    folder: Path,
    document: dict[str, Any] | None,
    pid_alive: Callable[[int], bool] | None = None,
    now: datetime | None = None,
    host: str | None = None,
) -> dict[str, Any] | None:
    """The header and the task list of the hunt of `folder`, or None when it has no hunt."""
    hunt = hunt_dir_of(folder)
    if hunt is None:
        return None
    logs = runlog.logs_dir_of(folder)
    kwargs: dict[str, Any] = {"now": now, "host": host}
    if pid_alive is not None:
        kwargs["pid_alive"] = pid_alive
    live = runlog.live_state(logs, **kwargs) if logs.is_dir() else None
    ledger = ledger_entry(document)
    status = run_status(live, ledger, now, host)
    log = HunterLog.read(logs, outputs=False) if logs.is_dir() else HunterLog()
    rows = _read_tasks(hunt)
    ids = {f.get("id"): f for f in (document or {}).get("findings", []) if isinstance(f, dict)}
    started = set(log.started) | set(_commands_log(hunt)) - {FREE_ID}
    last = log.started[-1] if log.started else None
    tasks: list[dict[str, Any]] = []
    for r in rows:
        tid = str(r["id"])
        st, why = _task_status(r, tid in started, tid == last, status)
        spent = r.get("spent") if isinstance(r.get("spent"), dict) else {}
        target = r.get("target") if isinstance(r.get("target"), dict) else {}
        tasks.append(
            {
                "id": tid,
                "kind": r.get("kind"),
                "class": r.get("class"),
                "title": _title(r, target),
                "status": st,
                "outcome": why,
                "detail": str(r["detail"])[:500] if isinstance(r.get("detail"), str) else None,
                "state": r.get("state"),
                "steps": spent.get("steps"),
                "seconds": spent.get("seconds"),
                "candidates": len(r.get("candidates") or []),
                "findings": [i for i in (r.get("candidates") or []) if i in ids],
            }
        )
    implicit = False
    if not rows:  # a legacy run: one implicit task holds everything the hunt did
        implicit = True
        tasks.append(
            {
                "id": FREE_ID,
                "kind": "free",
                "class": None,
                "title": None,
                "status": {"running": "running", "interrupted": "interrupted"}.get(status, "ended"),
                "outcome": None,
                "detail": None,
                "state": None,
                "steps": None,
                "seconds": None,
                "candidates": 0,
                "findings": [],
            }
        )
    counts = dict.fromkeys(("planned", "running", "ended", "interrupted", "not_reached"), 0)
    for t in tasks:
        counts[t["status"]] += 1
    return {
        "status": status,
        "header": _header(live, ledger, log, rows, status),
        "tasks": tasks,
        "counts": counts,
        "implicit_task": implicit,
    }


def _title(row: dict[str, Any], target: dict[str, Any]) -> str:
    if row.get("kind") == "free":
        return ""
    where = " ".join(str(x) for x in (target.get("method"), target.get("path")) if x)
    return where or str(target.get("finding") or "")


def _header(
    live: dict[str, Any] | None,
    ledger: dict[str, Any] | None,
    log: HunterLog,
    rows: list[dict[str, Any]],
    status: str,
) -> dict[str, Any]:
    spent = [r.get("spent") for r in rows if isinstance(r.get("spent"), dict)]
    steps: int | float | None = sum(int(s.get("steps") or 0) for s in spent) if spent else None
    minutes = round(sum(float(s.get("seconds") or 0) for s in spent) / 60, 1) if spent else None
    if log.progress and (not spent or status == "running"):
        steps = max(steps or 0, log.progress["steps"])
        minutes = max(minutes or 0.0, log.progress["minutes"])
    usd = [s.get("usd") for s in spent if isinstance(s.get("usd"), int | float)]
    cost = (ledger or {}).get("cost_usd")
    if cost is None and usd:
        cost = round(sum(usd), 6)
    reason = None
    if ledger is not None:
        reason = ledger.get("reason") or (
            ledger.get("status") if ledger.get("status") not in (None, "ok") else None
        )
    ended = None
    if status != "running":
        ended = (live or {}).get("updated") or log.last_ts
    return {
        "driver": (ledger or {}).get("driver") or log.driver,
        "model": (ledger or {}).get("model") or log.model,
        "started": (live or {}).get("started") or log.first_ts,
        "ended": ended,
        "steps": steps,
        "max_steps": log.max_steps or (log.progress or {}).get("max_steps"),
        "minutes": minutes,
        "max_minutes": log.max_minutes,
        "cost_usd": cost,
        "exit_reason": reason,
        "outcome_status": (ledger or {}).get("status"),
    }


def _clip(text: Any, limit: int) -> tuple[str, bool]:
    s = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False, default=str)
    return (s[:limit], True) if len(s) > limit else (s, False)


def _clean_output(text: Any) -> str:
    """The text of a box output without the framing lines that wrap untrusted data."""
    if not isinstance(text, str):
        return ""
    kept = [ln for ln in text.split("\n") if not _DATA_MARK.match(ln)]
    while kept and kept[0] == "":
        kept.pop(0)
    while kept and kept[-1] == "":
        kept.pop()
    return "\n".join(kept)


def _segments(hunt: Path, order: list[str]) -> Iterator[tuple[str, int, dict[str, Any]]]:
    """(task id, index of the segment, record) for every transcript record: a `user` record starts
    a task (its id read from the brief, else the k-th started task, else the free task)."""
    k = -1
    current = FREE_ID
    for rec in _json_lines(hunt / "transcript.jsonl"):
        if not isinstance(rec, dict):
            continue
        if rec.get("type") == "user" and (k < 0 or _TASK_OF_BRIEF.search(str(rec.get("text")))):
            k += 1
            m = _TASK_OF_BRIEF.search(str(rec.get("text")))
            current = m.group(1) if m else (order[k] if k < len(order) else FREE_ID)
        yield current, k, rec


def build_timeline(
    folder: Path,
    task_id: str,
    document: dict[str, Any] | None,
    start: int = 0,
    limit: int = PAGE_DEFAULT,
) -> dict[str, Any] | None:
    """One page of the events of a task, in order, or None when the run has no hunt."""
    hunt = hunt_dir_of(folder)
    if hunt is None:
        return None
    logs = runlog.logs_dir_of(folder)
    log = HunterLog.read(logs) if logs.is_dir() else HunterLog()
    cmds = log.commands.get(task_id) or _commands_log(hunt).get(task_id) or []
    ids = {f.get("id"): f for f in (document or {}).get("findings", []) if isinstance(f, dict)}
    events: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []  # box_exec events whose result has not come yet
    used = 0  # box commands matched with a transcript call
    seen_exec = False
    for tid, _k, rec in _segments(hunt, log.started):
        if tid != task_id:
            continue
        kind = rec.get("type")
        if kind == "assistant":
            text, cut = _clip(rec.get("text") or "", TEXT_CAP)
            if text.strip():
                events.append({"kind": "say", "text": text, "cut": cut})
            for call in rec.get("tool_calls") or []:
                if not isinstance(call, dict):
                    continue
                name = str(call.get("name"))
                args = call.get("arguments")
                if name == "box_exec" and isinstance(args, dict):
                    ev: dict[str, Any] = {
                        "kind": "exec",
                        "command": str(args.get("command", "")),
                        "exit": None,
                        "duration": None,
                        "stdout": "",
                        "stderr": "",
                        "cut": False,
                        "done": False,
                    }
                    events.append(ev)
                    pending.append(ev)
                    seen_exec = True
                else:
                    arg_text, cut = _clip(args, TEXT_CAP)
                    events.append({"kind": "call", "name": name, "args": arg_text, "cut": cut})
        elif kind == "tool_result":
            result = rec.get("result")
            if rec.get("name") == "box_exec" and isinstance(result, dict) and pending:
                ev = pending.pop(0)
                out, c1 = _clip(_clean_output(result.get("stdout")), OUTPUT_CAP)
                err, c2 = _clip(_clean_output(result.get("stderr")), OUTPUT_CAP)
                code = result.get("exit_code")
                ev.update(
                    stdout=out,
                    stderr=err,
                    cut=c1 or c2,
                    done=True,
                    exit=code if isinstance(code, int) and not isinstance(code, bool) else None,
                )
                if used < len(cmds):
                    if cmds[used].get("duration") is not None:
                        ev["duration"] = cmds[used]["duration"]
                    used += 1
            else:
                text, cut = _clip(result, TEXT_CAP)
                events.append(
                    {"kind": "result", "name": str(rec.get("name")), "text": text, "cut": cut}
                )
        elif kind == "user":  # the first one is the brief of the task: not an event
            if events:
                text, cut = _clip(rec.get("text") or "", TEXT_CAP)
                events.append({"kind": "user", "text": text, "cut": cut})
        elif rec.get("event") == "candidate":
            cid = str(rec.get("id"))
            events.append(_candidate(cid, rec.get("number"), log.replays.get(cid), ids.get(cid)))
        elif kind == "context":  # hunt-context events are not part of the timeline (criterion 37)
            continue
        elif kind is not None:
            text, cut = _clip(rec.get("text") or rec.get("error") or rec.get("subtype") or "", 500)
            events.append({"kind": "note", "type": str(kind), "text": text, "cut": cut})
    if not seen_exec:  # the transcript has no box calls: the commands come from the logs
        for c in cmds:
            out = "\n".join(line for stream, line in c["out"] if stream != "stderr")
            err = "\n".join(line for stream, line in c["out"] if stream == "stderr")
            events.append(
                {
                    "kind": "exec",
                    "command": c["command"],
                    "exit": c["exit"],
                    "duration": c["duration"],
                    "stdout": out[:OUTPUT_CAP],
                    "stderr": err[:OUTPUT_CAP],
                    "cut": len(out) > OUTPUT_CAP or len(err) > OUTPUT_CAP,
                    "done": True,
                }
            )
    limit = max(1, min(limit, PAGE_MAX))
    start = max(0, start)
    page = events[start : start + limit]
    nxt = start + limit if start + limit < len(events) else None
    return {"task": task_id, "total": len(events), "from": start, "next": nxt, "events": page}


def _candidate(
    cid: str, number: Any, replay: dict[str, Any] | None, finding: dict[str, Any] | None
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "kind": "candidate",
        "id": cid,
        "number": number if isinstance(number, int) else None,
        "verdict": None,
        "reason": "",
        "finding": None,
    }
    if replay is not None:
        ev["verdict"] = "confirmed" if replay["confirmed"] else "discarded"
        ev["reason"] = replay.get("reason", "")
    if finding is not None:
        ev["finding"] = {
            "id": cid,
            "title": str(finding.get("title", "")),
            "severity": finding.get("severity"),
        }
    return ev
