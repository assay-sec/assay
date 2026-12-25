"""Door 6: the `anthropic` driver, the `assay` agent loop over the Messages API with tools. The key
comes only from the variable named in `hunt.api_key_env` (default ANTHROPIC_API_KEY). Checked
against anthropic 2.10.0 (`client.messages.create`)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from assay.hunt import histories
from assay.hunt.agent import (
    REQUEST_TIMEOUT_S,
    RETRIES,
    AgentLoopDriver,
    Backend,
    ToolUse,
    Turn,
    tool_specs,
)
from assay.hunt.driver import HUNT_TOOLSET, Toolset
from assay.hunt.settings import DEFAULT_BASE_URL, HuntSettings

MAX_TOKENS = 4096


def clean(text: str) -> str:
    return " ".join(text.split())[:300]


class AnthropicBackend(Backend):
    owns_history = True
    history = histories.ANTHROPIC

    def __init__(
        self, settings: HuntSettings, key: str, brief: str, toolset: Toolset = HUNT_TOOLSET
    ) -> None:
        self.model = settings.model
        self.system_prompt = toolset.system_prompt
        import anthropic  # lazy: the SDK costs 0.2 to 0.6 s of start time (scan-speed S5)

        self.client = anthropic.Anthropic(
            api_key=key,
            base_url=settings.base_url or DEFAULT_BASE_URL["anthropic"],
            timeout=REQUEST_TIMEOUT_S,
            max_retries=RETRIES,
        )
        self.tools = [
            {"name": s["name"], "description": s["description"], "input_schema": s["schema"]}
            for s in tool_specs(toolset)
        ]
        self.messages: list[dict[str, Any]] = [{"role": "user", "content": brief}]

    def turn(self) -> Turn:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=MAX_TOKENS,
            system=self.system_prompt,
            messages=self.messages,  # type: ignore[arg-type]
            tools=self.tools,  # type: ignore[arg-type]
        )
        text: list[str] = []
        uses: list[ToolUse] = []
        content: list[dict[str, Any]] = []
        for block in response.content:
            if block.type == "text":
                text.append(block.text)
                content.append({"type": "text", "text": block.text})
            elif block.type == "tool_use":
                uses.append(ToolUse(block.id, block.name, block.input))
                content.append(
                    {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
                )
        self.messages.append({"role": "assistant", "content": content})
        usage = response.usage
        return Turn("\n".join(text), uses, usage.input_tokens, usage.output_tokens)

    def add_results(self, uses: list[ToolUse], results: list[tuple[dict[str, Any], bool]]) -> None:
        self.messages.append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": use.id,
                        "content": json.dumps(result),
                        "is_error": is_error,
                    }
                    for use, (result, is_error) in zip(uses, results, strict=True)
                ],
            }
        )

    def classify(self, exc: Exception) -> str:
        import anthropic

        if isinstance(exc, anthropic.APIStatusError):
            if exc.status_code in (401, 403):
                return f"provider refused the key (HTTP {exc.status_code})"
            return f"provider error after 3 attempts (HTTP {exc.status_code}): {clean(exc.message)}"
        if isinstance(exc, anthropic.APIConnectionError):
            return f"cannot reach the provider after 3 attempts: {clean(str(exc))}"
        return f"driver error: {type(exc).__name__}: {clean(str(exc))}"

    def close(self) -> None:
        self.client.close()


def make_anthropic_driver(
    settings: HuntSettings,
    sink: Callable[[dict[str, Any]], None],
    env: Mapping[str, str],
    toolset: Toolset = HUNT_TOOLSET,
) -> AgentLoopDriver:
    driver: AgentLoopDriver

    def factory(brief: str) -> Backend:
        return AnthropicBackend(settings, driver.api_key(), brief, toolset)

    driver = AgentLoopDriver(settings, sink, env, factory, toolset)
    return driver
