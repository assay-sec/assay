"""hunt-context: how each backend's own message list is read and edited by the pure prune
(`context.maybe_prune`). One adapter per message shape; only `content` ever changes (AD-436)."""

from __future__ import annotations

import json
from typing import Any

from assay.hunt import ledger
from assay.hunt.context import Item


def _command(arguments: Any) -> str:
    try:
        data = json.loads(arguments) if isinstance(arguments, str) else arguments
    except ValueError:
        return ""
    return str(data.get("command", "")) if isinstance(data, dict) else ""


class OpenAIHistory:
    """Chat Completions: `role: tool` messages paired by `tool_call_id` with assistant calls."""

    def turns(self, messages: list[dict[str, Any]]) -> int:
        return sum(1 for m in messages if m.get("role") == "assistant")

    def items(self, messages: list[dict[str, Any]]) -> list[Item]:
        calls: dict[str, tuple[int, str, str, int]] = {}
        turn = -1
        for m in messages:
            if m.get("role") != "assistant":
                continue
            turn += 1
            for call in m.get("tool_calls") or []:
                fn = call.get("function") or {}
                calls[call.get("id")] = (
                    len(calls) + 1,
                    str(fn.get("name", "")),
                    _command(fn.get("arguments")),
                    turn,
                )
        found = []
        for i, m in enumerate(messages):
            known = calls.get(m.get("tool_call_id")) if m.get("role") == "tool" else None
            if known is not None and isinstance(m.get("content"), str):
                step, name, command, at = known
                found.append(Item((i, -1), step, name, command, m["content"], at))
        return found

    def set_content(self, messages: list[dict[str, Any]], item: Item, text: str) -> None:
        messages[item.where[0]]["content"] = text

    def set_ledger(self, messages: list[dict[str, Any]], text: str) -> None:
        """Criterion 28: one ledger message at a time, the newest at the end."""
        messages[:] = [m for m in messages if not self._is_ledger(m)]
        messages.append({"role": "user", "content": text})

    @staticmethod
    def _is_ledger(message: dict[str, Any]) -> bool:
        content = message.get("content")
        return (
            message.get("role") == "user"
            and isinstance(content, str)
            and content.startswith(ledger.HEADER)
        )


OPENAI = OpenAIHistory()


class AnthropicHistory:
    """Messages API: `tool_result` blocks of user messages paired by `tool_use_id` with the
    `tool_use` blocks of assistant messages. `is_error` and the ids are never touched."""

    def turns(self, messages: list[dict[str, Any]]) -> int:
        return sum(1 for m in messages if m.get("role") == "assistant")

    def items(self, messages: list[dict[str, Any]]) -> list[Item]:
        uses: dict[str, tuple[int, str, str, int]] = {}
        turn = -1
        for m in messages:
            if m.get("role") != "assistant":
                continue
            turn += 1
            for block in m.get("content") if isinstance(m.get("content"), list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    uses[block.get("id")] = (
                        len(uses) + 1,
                        str(block.get("name", "")),
                        _command(block.get("input")),
                        turn,
                    )
        found = []
        for i, m in enumerate(messages):
            blocks = m.get("content") if m.get("role") == "user" else None
            for j, block in enumerate(blocks if isinstance(blocks, list) else []):
                if not isinstance(block, dict) or block.get("type") != "tool_result":
                    continue
                known = uses.get(block.get("tool_use_id"))
                if known is not None and isinstance(block.get("content"), str):
                    step, name, command, at = known
                    found.append(Item((i, j), step, name, command, block["content"], at))
        return found

    def set_content(self, messages: list[dict[str, Any]], item: Item, text: str) -> None:
        messages[item.where[0]]["content"][item.where[1]]["content"] = text

    def set_ledger(self, messages: list[dict[str, Any]], text: str) -> None:
        """Criterion 33: one ledger at a time, as a text block inside the last user message
        (two user messages in a row are never sent)."""
        for m in messages:
            if m.get("role") == "user" and isinstance(m.get("content"), list):
                m["content"] = [b for b in m["content"] if not self._is_ledger(b)]
        block = {"type": "text", "text": text}
        last = messages[-1] if messages else None
        if last is not None and last.get("role") == "user" and isinstance(last["content"], list):
            last["content"].append(block)
        else:
            messages.append({"role": "user", "content": [block]})

    @staticmethod
    def _is_ledger(block: Any) -> bool:
        return (
            isinstance(block, dict)
            and block.get("type") == "text"
            and str(block.get("text", "")).startswith(ledger.HEADER)
        )


ANTHROPIC = AnthropicHistory()
