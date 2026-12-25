"""hunt-context (AD-434..443): what keeps a small model's context useful. Pure functions; the
drivers and `HuntTools` only call them. S1: the numbers of a task and the last-steps notice."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from assay.hunt import framing

WRAPUP_STEPS = 2  # AD-441: a notice, not a reserve; steps are never refused for it
NOTICE_MAX = 300


@dataclass
class Stats:
    """The optional `context` object of a task in `tasks.json` (door 3)."""

    pruned: int = 0
    chars_freed: int = 0
    ledger: int = 0
    repeats: int = 0
    refused: int = 0
    notice_at_step: int | None = None
    peak_tokens: int = 0

    def active(self) -> bool:
        return bool(
            self.pruned or self.ledger or self.repeats or self.refused or self.notice_at_step
        )

    def as_dict(self) -> dict[str, int | None]:
        return {
            "pruned": self.pruned,
            "chars_freed": self.chars_freed,
            "ledger": self.ledger,
            "repeats": self.repeats,
            "refused": self.refused,
            "notice_at_step": self.notice_at_step,
            "peak_tokens": self.peak_tokens,
        }


def step_notice(steps_done: int, max_steps: int) -> str | None:
    """The text for a result when `WRAPUP_STEPS` or fewer steps are left (criteria 8, 9)."""
    if max_steps <= WRAPUP_STEPS:
        return None
    left = max_steps - steps_done
    if left > WRAPUP_STEPS:
        return None
    return (
        f"last steps ({max(left, 0)} left): report each finding you can prove with "
        "report_finding, or stop"
    )


def join_notices(*parts: str | None) -> str | None:
    text = " ".join(p for p in parts if p)
    return text[:NOTICE_MAX] or None


# -- S2, S3: the budget and the prune (AD-435, AD-436, AD-437) -----------------------------------

KEEP_TURNS = 6  # the last assistant turns stay whole
FLOOR = 300  # a tool message of this many characters or fewer is not worth a line
TARGET = 0.7  # prune down to this share of the budget (hysteresis)
FRAME_BEGIN = re.compile(r"\A\[\[ASSAY-DATA nonce=(\w+) field=\w+\]\]\n")
FRAME_END = re.compile(r"\n\[\[END-ASSAY-DATA nonce=(\w+)\]\]\Z")
PRUNED = re.compile(r"\A\[\[ASSAY-DATA nonce=\w+ field=pruned\]\]")
CMD_CHARS = 120
OUT_CHARS = 200


def stream_limit(context_tokens: int) -> int:
    """Door 1: the characters of one stream a result carries, `clamp(tokens*4//8, 2000, 20000)`."""
    return max(2000, min(20_000, context_tokens * 4 // 8))


@dataclass
class Item:
    """A tool output in a history, in a shape every backend can give."""

    where: tuple[int, int]  # message index, block index (-1: the whole content)
    step: int  # the ordinal of the tool call in the history
    name: str
    command: str
    content: str
    turn: int  # the ordinal of the assistant turn that asked for it


class History(Protocol):
    def turns(self, messages: list[dict[str, Any]]) -> int: ...
    def items(self, messages: list[dict[str, Any]]) -> list[Item]: ...
    def set_content(self, messages: list[dict[str, Any]], item: Item, text: str) -> None: ...


def chars(messages: list[dict[str, Any]]) -> int:
    """Criterion 12: content, tool call names and arguments, in characters."""
    total = 0
    for m in messages:
        content = m.get("content")
        if isinstance(content, str):
            total += len(content)
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, dict):
                total += len(str(block))
                continue
            for key in ("text", "content", "name"):
                if isinstance(block.get(key), str):
                    total += len(block[key])
            if "input" in block:
                total += len(json.dumps(block["input"]))
        for call in m.get("tool_calls") or []:
            fn = call.get("function") or {}
            total += len(str(fn.get("name", ""))) + len(str(fn.get("arguments", "")))
    return total


def estimate(messages: list[dict[str, Any]]) -> int:
    return -(-chars(messages) // 4)


@dataclass
class Pruned:
    count: int = 0
    chars_freed: int = 0
    tokens_before: int = 0
    tokens_after: int = 0


def unframed(value: Any) -> str:
    """A stdout field without its own outer frame lines; a marker inside stays as it is."""
    text = value if isinstance(value, str) else ""
    begin, end = FRAME_BEGIN.match(text), FRAME_END.search(text)
    if begin and end and begin.group(1) == end.group(1):
        return text[begin.end() : end.start()]
    return text


def pruned_text(item: Item, mask: Callable[[str], str], gen: Callable[[], str]) -> str:
    """Door 2 (criteria 16, 17): the one framed line that replaces an output."""
    try:
        result = json.loads(item.content)
    except ValueError:
        result = None
    result = result if isinstance(result, dict) else {}
    code = result.get("exit_code", "?")
    out = " ".join(unframed(result.get("stdout")).split())[:OUT_CHARS]
    cmd = " ".join(item.command.split())[:CMD_CHARS]
    line = mask(f"step {item.step} {item.name} exit={code} cmd={cmd} out={out}")
    framed = framing.frame_fields({"pruned": line}, gen)
    return framed["pruned"] if framed else f"step {item.step} pruned"


def maybe_prune(
    messages: list[dict[str, Any]],
    history: History,
    budget: int,
    mask: Callable[[str], str],
    gen: Callable[[], str] = framing.new_nonce,
) -> Pruned:
    """Criteria 13-16: above the budget, replace the oldest prunable outputs with one line each
    until the estimate is at or under `TARGET` of it. Only `content` changes."""
    total = chars(messages)
    done = Pruned(tokens_before=-(-total // 4))
    if done.tokens_before <= budget:
        done.tokens_after = done.tokens_before
        return done
    keep_from = history.turns(messages) - KEEP_TURNS
    for item in history.items(messages):
        if -(-total // 4) <= budget * TARGET:
            break
        if (
            item.name != "box_exec"
            or item.turn >= keep_from
            or len(item.content) <= FLOOR
            or PRUNED.match(item.content)
        ):
            continue
        text = pruned_text(item, mask, gen)
        if len(text) >= len(item.content):
            continue
        history.set_content(messages, item, text)
        total -= len(item.content) - len(text)
        done.count += 1
        done.chars_freed += len(item.content) - len(text)
    done.tokens_after = -(-total // 4)
    return done
