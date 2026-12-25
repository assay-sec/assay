"""Door 4: `<repo>/.assay/chats/<id>.jsonl`, one line per event of a conversation, masked by the
Redactor before it is written (and swept with Gitleaks after each reply). The first line is
`opened` and names the run, so the conversations of a run can be listed and reopened."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assay.home import DIR_MODE, FILE_MODE, assay_home, ensure_home, refuse_links, write_private
from assay.redact import Redactor, mask_secrets, mask_secrets_walk

CHAT_ID_RE = re.compile(r"^[0-9a-f]{12}$")
TITLE_CHARS = 60
KEY_FILE = "chat.key"


def chat_key(create: bool = False) -> bytes | None:
    """The per-user secret (`<assay home>/chat.key`, 0600) that signs the chat files this Assay
    writes. Created on first use when `create` is set; None when there is none and none may be
    made, or it cannot be read (AD-095)."""
    path = assay_home() / KEY_FILE
    try:
        raw = path.read_text(encoding="ascii").strip()
        if len(raw) >= 64:
            return bytes.fromhex(raw)
    except (OSError, ValueError):
        pass  # missing, unreadable or not a key
    if not create:
        return None
    try:
        ensure_home()
        value = secrets.token_hex(32)
        # a damaged key is replaced: the files it signed cannot be checked anyway, and keeping it
        # would leave every new conversation unsaved
        write_private(path, value + "\n")
        return bytes.fromhex(value)
    except OSError:
        return None


def _canonical(line: dict[str, Any]) -> str:
    return json.dumps(line, ensure_ascii=False, sort_keys=True)


def _mac(key: bytes, chat_id: str, previous: str, line: dict[str, Any]) -> str:
    """HMAC-SHA256 over the conversation id, the MAC of the line before it and the line itself, so
    a line cannot be edited, dropped from the middle, reordered or moved to another file."""
    body = f"{chat_id}\n{previous}\n{_canonical(line)}".encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def title_of(events: list[dict[str, Any]]) -> str:
    """The title of a conversation: its first user message on one line, cut at 60 characters and
    masked (criterion 19). Empty until the first message."""
    for e in events:
        if e.get("event") == "user":
            text = " ".join(str((e.get("data") or {}).get("text", "")).split())
            return mask_secrets(text)[:TITLE_CHARS]
    return ""


def cost_of(events: list[dict[str, Any]]) -> float | None:
    """The last known cost of a stored conversation."""
    cost = None
    for e in events:
        if e.get("event") == "cost" and (e.get("data") or {}).get("usd") is not None:
            cost = float((e["data"])["usd"])
    return cost


def chats_dir(repo: Path) -> Path:
    return repo / ".assay" / "chats"


class ChatStore:
    def __init__(self, repo: Path) -> None:
        self.dir = chats_dir(repo)
        self._lock = threading.Lock()

    def _path(self, chat_id: str) -> Path | None:
        return self.dir / f"{chat_id}.jsonl" if CHAT_ID_RE.fullmatch(chat_id) else None

    def append(self, chat_id: str, event: dict[str, Any], redactor: Redactor) -> None:
        path = self._path(chat_id)
        if path is None:
            return
        line = {"at": datetime.now(UTC).isoformat(timespec="seconds"), **event}
        line = mask_secrets_walk(redactor.walk(line))
        refuse_links(self.dir.parent, self.dir, path)
        with self._lock:
            key = chat_key(create=True)
            if key is None:
                raise OSError("the chat key is not available")
            if path.exists():
                _events, trusted, previous = self._read(chat_id, path, key)
                if not trusted:
                    raise OSError("the conversation file is not one this Assay wrote")
            else:
                previous = ""
            text = json.dumps(
                {**line, "mac": _mac(key, chat_id, previous, line)}, ensure_ascii=False
            )
            self.dir.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, FILE_MODE)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(text + "\n")

    def _read(
        self, chat_id: str, path: Path, key: bytes | None
    ) -> tuple[list[dict[str, Any]], bool, str]:
        """`(events, trusted, last mac)`: trusted only when there is a key and every line is a
        JSON object whose MAC chains from the line before it."""
        events: list[dict[str, Any]] = []
        trusted, previous = key is not None, ""
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                item = json.loads(raw)
            except (ValueError, RecursionError):
                trusted = False
                continue
            if not isinstance(item, dict):
                trusted = False
                continue
            seen = item.pop("mac", None)
            if trusted and key is not None:
                want = _mac(key, chat_id, previous, item)
                if not isinstance(seen, str) or not hmac.compare_digest(seen, want):
                    trusted = False
                previous = want
            if isinstance(item.get("event"), str):
                events.append(item)
        return events, trusted, previous

    def load_checked(self, chat_id: str) -> tuple[list[dict[str, Any]], bool] | None:
        """`(events, trusted)` of a stored conversation, or None when there is none. Untrusted
        files (no key, a missing or wrong MAC) are a hostile target's until proven otherwise: the
        caller shows them read-only and never runs what they suggest."""
        path = self._path(chat_id)
        if path is None or path.is_symlink() or not path.is_file():
            return None
        events, trusted, _last = self._read(chat_id, path, chat_key(create=False))
        return (events, trusted) if events else None

    def load(self, chat_id: str) -> list[dict[str, Any]] | None:
        """The events of a stored conversation, or None when there is none."""
        found = self.load_checked(chat_id)
        return found[0] if found else None

    def list_for_run(self, run_id: str) -> list[dict[str, Any]]:
        """The conversations of a run, newest first: id, start time, number of user messages."""
        found: list[dict[str, Any]] = []
        if not self.dir.is_dir():
            return found
        for path in self.dir.glob("*.jsonl"):
            found_events = self.load_checked(path.stem)
            if found_events is None or found_events[0][0]["event"] != "opened":
                continue
            events, trusted = found_events
            if (events[0].get("data") or {}).get("run") != run_id:
                continue
            found.append(
                {
                    "id": path.stem,
                    "started": events[0].get("at"),
                    "messages": sum(1 for e in events if e["event"] == "user"),
                    "title": title_of(events),
                    "cost_usd": cost_of(events),
                    "trusted": trusted,
                }
            )
        return sorted(found, key=lambda c: str(c["started"]), reverse=True)
