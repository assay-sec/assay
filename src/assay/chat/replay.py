"""Reopening a stored conversation (web-ux review P3, AD-095). `.assay/chats/<id>.jsonl` is
untrusted input: a scanned repository can ship one. Every event is replayed through the validators
the live path uses, a stored title or finding id is never believed, and what fails is dropped or
shown as invalid, never pending."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from assay.chat.actions import KINDS, MAX_LABEL, check_action, check_patch

if TYPE_CHECKING:
    from assay.chat.engine import Chat

MAX_INVALID_SHOWN = 20  # buttons of a stored conversation that fail the live rules, shown invalid
MAX_PREFERENCE = 500
# what a stored conversation may contain: anything else in `.assay/chats/` is dropped on reopening
STORED_EVENTS = frozenset(
    {
        "opened", "user", "status", "cost", "error", "blocked", "continued", "note", "system",
        "text", "tool_call", "tool_result", "command", "candidate", "action_suggested",
        "action_run", "action_dismissed", "action_expired", "patch_proposed",
        "preference_proposed", "preference_saved", "preference_denied", "preference_not_saved",
        "session_request", "session_unavailable", "session_confirmed", "session_denied",
        "session_opened", "session_failed", "session_closing", "session_closed",
    }
)  # fmt: skip


def replay_event(chat: Chat, e: dict[str, Any]) -> None:
    """Rebuild what a stored conversation remembers. The file is untrusted input (a scanned
    repository can ship one): every event passes the validators the live path uses, a stored
    title or finding is never believed (the run's own is shown), and anything that fails is
    dropped or shown as invalid, never pending."""
    try:
        _replay_one(chat, e)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return  # a malformed event is dropped; the rest of the conversation still opens


def _replay_one(chat: Chat, e: dict[str, Any]) -> None:
    name = e["event"]
    raw = e.get("data")
    if name not in STORED_EVENTS:
        return
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        return
    data = chat._scrub(raw)
    if name == "cost":
        usd = data.get("usd")
        if usd is None or isinstance(usd, bool):
            chat.events.append({"event": name, "data": {"usd": None}})
            return
        chat.cost_done, chat.cost_known = float(usd), True
        chat._cost_baseline = chat.cost_done
        chat.events.append({"event": name, "data": {"usd": chat.cost_done}})
    elif name == "action_suggested":
        _replay_action(chat, data)
    elif name in ("action_run", "action_dismissed", "action_expired"):
        for a in chat.actions:
            if a["n"] == data.get("n") and a["state"] in ("pending", "running"):
                a["state"] = {"action_run": "done", "action_dismissed": "dismissed"}.get(
                    name, "expired"
                )
                task_id = data.get("task_id")
                if isinstance(task_id, str) and task_id:
                    a["task_id"] = task_id
                chat.events.append({"event": name, "data": {"n": a["n"]}})
    elif name == "patch_proposed":
        _replay_patch(chat, data)
    elif name == "preference_proposed":
        text = data.get("text")
        if (
            chat.trusted
            and data.get("n") == len(chat.preferences) + 1
            and isinstance(text, str)
            and len(text) <= MAX_PREFERENCE
        ):
            chat.preferences.append({"n": data["n"], "text": text, "status": "pending"})
            chat.events.append({"event": name, "data": {"n": data["n"], "text": text}})
    elif name in ("preference_saved", "preference_denied", "preference_not_saved"):
        for p in chat.preferences:
            if p["n"] == data.get("n"):
                p["status"] = name.removeprefix("preference_")
        chat.events.append({"event": name, "data": data})
    else:
        chat.events.append({"event": name, "data": data})


def _replay_action(chat: Chat, data: dict[str, Any]) -> None:
    n = len(chat.actions) + 1
    if data.get("n") != n:
        return  # a repeated or skipped number: nothing can refer to it
    pending = sum(1 for a in chat.actions if a["state"] in ("pending", "running"))
    clean: dict[str, str] | None = None
    if chat.trusted:
        clean, _why = check_action(
            chat._document(),
            pending,
            data.get("kind"),
            data.get("finding_id"),
            data.get("label"),
            data.get("status", ""),
            chat.redactor,
        )
    if clean is not None:
        chat.actions.append({"n": n, **clean, "state": "pending"})
        chat.events.append({"event": "action_suggested", "data": {"n": n, **clean}})
        return
    if sum(1 for a in chat.actions if a["state"] == "invalid") >= MAX_INVALID_SHOWN:
        return
    kind = str(data.get("kind", ""))
    shown = {
        "n": n,
        "kind": kind if kind in KINDS else "",
        "finding_id": str(data.get("finding_id", ""))[:40],
        "label": " ".join(str(data.get("label", "")).split())[:MAX_LABEL],
        "status": "",
        "title": "",
    }
    chat.actions.append({**shown, "state": "invalid"})
    chat.events.append({"event": "action_suggested", "data": {**shown, "invalid": True}})


def _replay_patch(chat: Chat, data: dict[str, Any]) -> None:
    if data.get("n") != chat.patches + 1:
        return
    clean, _why = check_patch(
        chat._document(),
        chat.hub.repo,
        chat.patches,
        data.get("finding_id"),
        data.get("path"),
        data.get("diff"),
        chat.redactor,
    )
    if clean is None:
        return
    chat.patches += 1
    chat.events.append({"event": "patch_proposed", "data": {"n": chat.patches, **clean}})
