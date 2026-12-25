"""`assay chat <run>` (web-mode criterion 34, web-ux S5, AD-089): the chat of the dashboard in the
terminal. The same engine, the same tools and the same confirmations: the agent's request for a test
session and its proposals to remember something are shown here and wait for a `y`; its suggested
actions are numbered choices (`/do n` runs one through `Chat.run_action`, the function behind the
page's button; `/skip n` dismisses it); its patches are printed as diffs and never applied.
Every text line printed passes `clean`, so a control character in an answer, a label or a diff
cannot drive the terminal. With `--json` the events leave as JSON lines and the commands come in as
JSON lines. Exit 0 after a clean end, 2 for an unknown run or no usable driver, 130 after Ctrl-C."""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from assay.chat.engine import (
    ActionBusy,
    ActionUsed,
    Blocked,
    Busy,
    Chat,
    ChatDeps,
    ChatHub,
    NotPending,
    SessionBusy,
    UnknownAction,
)
from assay.cli_clean import BIDI, REPLACEMENT, clean  # noqa: F401  (re-exported)
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.runs import resolve_run_arg

SHORT = 300
HELP = (
    "type a message; /do <n> runs a suggested action, /skip <n> dismisses it, /close closes the "
    "test session, /quit ends the chat"
)
COMMANDS = ("message", "action", "session", "preference", "continue", "quit")


class SafeOut:
    """A text stream that cleans everything written to it."""

    def __init__(self, out: TextIO) -> None:
        self.out = out

    def write(self, text: str) -> int:
        return self.out.write(clean(text))

    def flush(self) -> None:
        self.out.flush()


def format_event(name: str, d: dict[str, Any]) -> str | None:
    """One line (or a few) of the transcript for an event, or None when it is not shown."""
    if name == "text":
        return f"assistant: {d['text']}"
    if name == "tool_call":
        return f"  [tool] {d['name']} {d['arguments']}"
    if name == "tool_result":
        return f"  [result] {str(d['result'])[:SHORT]}"
    if name == "command":
        return (
            f"  $ {d['command']}\n{d.get('stdout', '')}{d.get('stderr', '')}[exit {d['exit_code']}]"
        )
    if name == "candidate":
        return f"  candidate {d['severity']} {d['title']} ({d['id']})"
    if name == "error":
        return f"error: {d['message']}"
    if name == "blocked":
        return f"stopped: {d['reason']}"
    if name in ("note", "system"):
        return f"[assay] {d['text']}"
    if name == "action_suggested":
        status = f" [{d['status']}]" if d.get("status") else ""
        return (
            f"[{d['n']}] {d['label']} ({d['kind']} {d['finding_id']})"
            f" - {d.get('title', '')}{status}"
        )
    if name == "action_run":
        return f"[action {d['n']}] {d['kind']}: {d['state']}"
    if name == "action_dismissed":
        return f"[action {d['n']}] skipped"
    if name == "action_expired":
        return f"[action {d['n']}] expired"
    if name == "patch_proposed":
        # the diff as it came: the + and - are the margin; there is no command to apply it
        return (
            f"[patch {d['n']}] {d['path']} (finding {d['finding_id']}); shown only, "
            f"Assay does not apply patches:\n{d['diff'].rstrip()}"
        )
    if name == "session_unavailable":
        return f"[session] unavailable: {d['reason']}"
    if name == "session_opened":
        return "[session] open"
    if name == "session_failed":
        return f"[session] could not open: {d['reason']}"
    if name == "session_closing":
        return f"[session] closing ({d['reason']}): replaying what was reported"
    if name == "session_closed":
        lines = [
            f"[session] closed: {len(d['reproduced'])} reproduced, {len(d['discarded'])} discarded"
        ]
        lines += [
            f"  reproduced {c['severity']} {c['title']} - poc {c['poc']}" for c in d["reproduced"]
        ]
        lines += [f"  discarded {c['title']}: {c['reason']}" for c in d["discarded"]]
        return "\n".join(lines)
    if name in ("preference_saved", "preference_not_saved", "preference_denied"):
        return f"[memory] {name.removeprefix('preference_')} #{d['n']}"
    return None


class CliBackend:
    """What `/do` of `fix_guide` and `rescan` runs in the terminal: the same functions the CLI
    commands call, run to the end, with the outcome as a `note` event."""

    def __init__(self, repo: Path, scan_deps: Any = None, guide_deps: Any = None) -> None:
        self.repo, self.scan_deps, self.guide_deps = repo, scan_deps, guide_deps

    def fix_guide(self, chat: Chat) -> str | None:
        import io

        from assay.hunt.run import HuntFlags
        from assay.report.guide import GuideDeps
        from assay.report.run import run_report
        from assay.runs import resolve_run
        from assay.supply_chain.triage import check_settings

        findings = resolve_run(self.repo, chat.run_id)
        if findings is None:
            raise UsageError(f"unknown run {chat.run_id!r}")
        deps = self.guide_deps or GuideDeps()
        check_settings(str(self.repo), None, HuntFlags(), deps, task="fix-guide")
        out, err = io.StringIO(), io.StringIO()
        code = run_report(findings, None, "en", out, err, HuntFlags(), False, deps)
        text = (out.getvalue() + err.getvalue()).strip()
        chat.emit(
            "note", text=f"fix guide finished with exit {code}" + (f": {text}" if text else "")
        )
        return None

    def rescan(self, chat: Chat) -> str | None:
        import io

        from assay.cli import run_scan
        from assay.config import ScanOptions

        opts = ScanOptions(target=str(self.repo))
        out, err = io.StringIO(), io.StringIO()
        code = run_scan(opts, set(), deps=self.scan_deps, stdout=out, stderr=err)
        run = opts.out.parent.name if opts.out is not None and opts.keep_latest else None
        chat.emit(
            "note",
            text=f"scan finished with exit {code}" + (f"; new run {run}" if run else ""),
        )
        return None


def _ask(question: str, ask: Callable[[str], str]) -> bool:
    return ask(clean(f"{question} [y/N] ")).strip().lower() in ("y", "yes")


Show = Callable[[str, dict[str, Any]], None]


def _text_show(out: TextIO) -> Show:
    def show(name: str, data: dict[str, Any]) -> None:
        line = format_event(name, data)
        if line:
            print(line, file=out)

    return show


def _pump(chat: Chat, show: Show, out: TextIO, seen: int) -> int:
    """Show the events of a reply as they arrive; returns when the chat is no longer working."""
    settled = False
    while True:
        for event in chat.snapshot(seen):
            seen += 1
            show(event["event"], event["data"])
        out.flush()
        if chat.state in ("idle", "blocked"):
            if settled:
                return seen
            settled = True  # one more look: the last events land just after the state flips
        else:
            settled = False
        time.sleep(0.05)


def _resolve(chat: Chat, ask: Callable[[str], str], show: Show, out: TextIO, seen: int) -> int:
    """What waits for the user after a reply: a ceiling, a session request, proposals. Returns
    how many events have been shown."""
    while True:
        if chat.state == "blocked":
            if _ask(f"Stopped ({chat.blocked_reason}). Continue with a new ceiling?", ask):
                chat.continue_()
            return seen
        pending = chat.pending_session
        if pending is not None:
            ceilings = (
                f"${pending['max_usd']}" if pending["max_usd"] is not None else "no budget"
            ) + f", {pending['max_minutes']:g} min, {pending['max_steps']} steps"
            print(
                "The agent asks for a live test session: the target and an attack box on an "
                f"isolated network. Ceilings: {ceilings} ({pending['driver']}, "
                f"{pending['model']}).",
                file=out,
            )
            try:
                if _ask("Open the test session?", ask):
                    chat.confirm_session()
                    seen = _pump(chat, show, out, seen)
                    continue
                chat.deny_session()
                print("[session] denied by the user", file=out)
            except (Busy, NotPending, SessionBusy) as exc:
                print(f"[session] cannot open now: {exc}", file=out)
                return seen
            continue
        proposals = [p for p in chat.preferences if p["status"] == "pending"]
        if proposals:
            for p in proposals:
                if _ask(f"The agent proposes to remember: {p['text']!r}. Save it?", ask):
                    chat.confirm_preference(p["n"])
                else:
                    chat.deny_preference(p["n"])
            seen = _pump(chat, show, out, seen)
            continue
        return seen


def _action_hint(chat: Chat, out: TextIO) -> None:
    waiting = [a["n"] for a in chat.actions if a["state"] == "pending"]
    if waiting:
        numbers = ", ".join(str(n) for n in waiting)
        print(
            f"[assay] actions waiting: {numbers} (/do <n> runs one, /skip <n> dismisses it)",
            file=out,
        )


def _do_action(chat: Chat, n: int, out: TextIO) -> None:
    """`/do n`: the same function as the page's button; every refusal is a message."""
    try:
        chat.run_action(n)
    except UnknownAction:
        print(f"[action {n}] there is no such action", file=out)
    except ActionUsed:
        print(f"[action {n}] already used, skipped or expired", file=out)
    except (ActionBusy, SessionBusy) as exc:
        print(f"[action {n}] cannot run now: {exc}", file=out)
    except UsageError as exc:
        print(f"[action {n}] cannot run: {exc}", file=out)


def _skip_action(chat: Chat, n: int, out: TextIO) -> None:
    try:
        chat.dismiss_action(n)
    except UnknownAction:
        print(f"[action {n}] there is no such action", file=out)
    except ActionUsed:
        print(f"[action {n}] already used, skipped or expired", file=out)


def _number(rest: str) -> int | None:
    rest = rest.strip()
    return int(rest) if rest.isdigit() else None


def _run_text(chat: Chat, ask: Callable[[str], str], out: TextIO, err: TextIO) -> None:
    show = _text_show(out)
    seen = len(chat.snapshot(0))
    print(
        f"assay chat: run {chat.run_id}, {chat.settings.driver} {chat.settings.model}; {HELP}",
        file=out,
    )
    while True:
        try:
            line = ask("you> ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line == "/quit":
            break
        if line == "/close":
            if chat.session is None:
                print("[session] no test session is open", file=out)
            else:
                chat.close_session()
                seen = _pump(chat, show, out, seen)
            continue
        command, _, rest = line.partition(" ")
        if command in ("/do", "/skip"):
            n = _number(rest)
            if n is None:
                print(f"usage: {command} <n>", file=out)
                continue
            if command == "/do":
                _do_action(chat, n, out)
            else:
                _skip_action(chat, n, out)
            seen = _pump(chat, show, out, seen)
            seen = _resolve(chat, ask, show, out, seen)
            continue
        try:
            chat.send(line)
        except Blocked as blocked:
            print(f"stopped: {blocked.reason}", file=out)
            seen = _resolve(chat, ask, show, out, seen)
            continue
        except (Busy, UsageError) as exc:
            print(f"assay: {exc}", file=err)
            continue
        seen = _pump(chat, show, out, seen)
        seen = _resolve(chat, ask, show, out, seen)
        _action_hint(chat, out)
    if chat.session is not None:  # leaving: replay and merge what the session found
        chat.close_session()
        _pump(chat, show, out, seen)


def _run_json(chat: Chat, stdin: TextIO, out: TextIO) -> None:
    """The JSON-lines mode: one object `{"seq", "event", "data"}` per event on stdout (and nothing
    else); one JSON command per line on stdin (door 4 of the plan, criteria 43 and 44)."""
    seq = 0

    def put(event: str, data: dict[str, Any]) -> None:
        nonlocal seq
        seq += 1
        print(json.dumps({"seq": seq, "event": event, "data": data}, ensure_ascii=False), file=out)
        out.flush()

    def fail(message: str) -> None:
        put("error", {"message": message})

    seen = 0
    seen = _pump(chat, put, out, seen)  # the `opened` event
    lines = iter(stdin)
    while True:
        try:
            raw = next(lines).strip()
        except StopIteration:
            break
        except UnicodeDecodeError:  # bytes that are not text: an error event, then the next line
            fail("the input line is not valid UTF-8")
            continue
        if not raw:
            continue
        try:
            cmd = json.loads(raw)
        except Exception:  # not JSON, or too deep to read (RecursionError): say so, go on
            fail("the input line is not JSON")
            continue
        kind = cmd.get("type") if isinstance(cmd, dict) else None
        if kind not in COMMANDS:
            fail(f"unknown command type {kind!r}; the types are: {', '.join(COMMANDS)}")
            continue
        if kind == "quit":
            break
        try:
            _command(chat, kind, cmd)
        except (Blocked, Busy, NotPending, UnknownAction, SessionBusy, ActionBusy) as exc:
            fail(f"{type(exc).__name__}: {getattr(exc, 'reason', None) or exc}")
        except (UsageError, KeyError, TypeError, ValueError) as exc:
            fail(f"bad command: {exc}")
        seen = _pump(chat, put, out, seen)
    if chat.session is not None:
        chat.close_session()
        _pump(chat, put, out, seen)


def _command(chat: Chat, kind: str, cmd: dict[str, Any]) -> None:
    do = cmd.get("do")
    if kind == "message":
        if not isinstance(cmd.get("text"), str):
            raise UsageError("a message needs `text`")
        chat.send(cmd["text"], cmd.get("context"))
    elif kind == "action":
        n = cmd.get("n")
        if not isinstance(n, int) or isinstance(n, bool) or do not in ("run", "dismiss"):
            raise UsageError('an action needs an integer `n` and do: "run" or "dismiss"')
        if do == "run":
            chat.run_action(n)
        else:
            chat.dismiss_action(n)
    elif kind == "session":
        if do == "confirm":
            chat.confirm_session()
        elif do == "deny":
            chat.deny_session()
        elif do == "close":
            if chat.session is None:
                raise NotPending
            chat.close_session()
        else:
            raise UsageError('a session command needs do: "confirm", "deny" or "close"')
    elif kind == "preference":
        n = cmd.get("n")
        if not isinstance(n, int) or isinstance(n, bool) or do not in ("confirm", "deny"):
            raise UsageError('a preference needs an integer `n` and do: "confirm" or "deny"')
        if do == "confirm":
            chat.confirm_preference(n)
        else:
            chat.deny_preference(n)
    elif kind == "continue":
        chat.continue_()


def run_chat(
    run: str,
    repo: Path,
    deps: ChatDeps | None = None,
    ask: Callable[[str], str] = input,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    json_mode: bool = False,
    stdin: TextIO | None = None,
    backend: Any = None,
) -> int:
    from assay.chat.tempdirs import reap_stale

    out, err = stdout or sys.stdout, stderr or sys.stderr
    if not json_mode:
        out, err = SafeOut(out), SafeOut(err)  # type: ignore[assignment]
    reap_stale()  # what a killed run left in the system temp folder
    repo = repo.expanduser().resolve()
    hub: ChatHub | None = None
    try:
        findings = resolve_run_arg(run, repo)
        hub = ChatHub(repo, deps)
        hub.backend = backend or CliBackend(repo)
        chat = hub.create(findings.parent.name)
    except UsageError as exc:
        print(f"assay: error: {clean(exc)}", file=err)
        if hub is not None:
            hub.shutdown()
        return EXIT_USAGE
    try:
        if json_mode:
            _run_json(chat, stdin or sys.stdin, out)
        else:
            _run_text(chat, ask, out, err)
        return 0
    except KeyboardInterrupt:
        print("assay chat: stopping", file=err)
        return 130
    finally:
        hub.shutdown()
