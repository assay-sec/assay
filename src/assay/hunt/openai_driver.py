"""Door 6: the `openai` driver, the `assay` agent loop over Chat Completions with tool calling
against `hunt.base_url` (OpenAI, OpenRouter, Ollama, LM Studio, vLLM, LiteLLM). The key comes only
from the variable named in `hunt.api_key_env`; with none, the SDK's placeholder key is the only
credential and it is never read from OPENAI_API_KEY. Checked against openai 3.55.1
(`client.chat.completions.create`)."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from assay.hunt import histories, structured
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


def clean(text: str) -> str:
    return " ".join(text.split())[:300]


class OpenAIBackend(Backend):
    def __init__(
        self, settings: HuntSettings, key: str, brief: str, toolset: Toolset = HUNT_TOOLSET
    ) -> None:
        self.model = settings.model
        self.system_prompt = toolset.system_prompt
        import openai  # lazy: the SDK costs 0.2 to 0.6 s of start time (scan-speed S5)

        self.client = openai.OpenAI(
            api_key=key or "no-key",  # local servers ignore it; OPENAI_API_KEY is never read
            base_url=settings.base_url or DEFAULT_BASE_URL["openai"],
            timeout=REQUEST_TIMEOUT_S,
            max_retries=RETRIES,
        )
        self.tools = [
            {
                "type": "function",
                "function": {
                    "name": s["name"],
                    "description": s["description"],
                    "parameters": s["schema"],
                },
            }
            for s in tool_specs(toolset)
        ]
        self.messages: list[dict[str, Any]] = [
            {"role": "system", "content": toolset.system_prompt},
            {"role": "user", "content": brief},
        ]

    def turn(self) -> Turn:
        response = self.client.chat.completions.create(
            model=self.model,
            messages=self.messages,  # type: ignore[arg-type]
            tools=self.tools,  # type: ignore[arg-type]
        )
        choice = response.choices[0]
        message = choice.message
        finish = getattr(choice, "finish_reason", None)
        text = message.content or ""
        usage = response.usage
        extra = (getattr(usage, "model_extra", None) or {}) if usage else {}
        cost = extra.get("cost")  # OpenRouter reports the cost of the call
        tokens = (usage.prompt_tokens if usage else 0, usage.completion_tokens if usage else 0)
        reported = float(cost) if isinstance(cost, int | float) else None
        uses = []
        looped = structured.excerpt(text) if structured.degenerate_text(text) else None
        for call in message.tool_calls or []:
            fn = getattr(call, "function", None)
            if fn is None:
                continue
            raw = fn.arguments or ""
            parsed = structured.read_arguments(raw, finish)
            if looped is None and structured.degenerate_arguments(raw, parsed):
                looped = structured.excerpt(raw)
            uses.append(ToolUse(call.id, fn.name, parsed.arguments, parsed.failure, parsed.stages))
        if looped is not None:
            # criterion 6: the history keeps only a marker; no tool call of the reply runs
            self.messages.append({"role": "assistant", "content": structured.MARKER})
            return Turn("", [], *tokens, reported, degenerate=True, excerpt=looped)
        assistant: dict[str, Any] = {"role": "assistant", "content": text}
        if uses:
            assistant["tool_calls"] = [
                {
                    "id": u.id,
                    "type": "function",
                    "function": {
                        "name": u.name,
                        # criterion 12: a failed call is `{}` in the history, never the broken text
                        "arguments": json.dumps(u.arguments if u.failure is None else {}),
                    },
                }
                for u in uses
            ]
        self.messages.append(assistant)
        return Turn(text, uses, *tokens, reported)

    reports_structured = True
    owns_history = True
    history = histories.OPENAI

    def nudge(self, failure_class: str) -> None:
        self.messages.append({"role": "user", "content": structured.nudge_text(failure_class)})

    def add_results(self, uses: list[ToolUse], results: list[tuple[dict[str, Any], bool]]) -> None:
        for use, (result, _) in zip(uses, results, strict=True):
            self.messages.append(
                {"role": "tool", "tool_call_id": use.id, "content": json.dumps(result)}
            )

    def classify(self, exc: Exception) -> str:
        import openai

        if isinstance(exc, openai.APIStatusError):
            detail = clean(exc.message)
            if exc.status_code in (401, 403):
                return f"provider refused the key (HTTP {exc.status_code})"
            if exc.status_code in (400, 404, 422) and "tool" in detail.lower():
                return f"model does not support tool calls: {detail}"
            return f"provider error after 3 attempts (HTTP {exc.status_code}): {detail}"
        if isinstance(exc, openai.APIConnectionError):
            return f"cannot reach the provider after 3 attempts: {clean(str(exc))}"
        return f"driver error: {type(exc).__name__}: {clean(str(exc))}"

    def close(self) -> None:
        self.client.close()


def make_openai_driver(
    settings: HuntSettings,
    sink: Callable[[dict[str, Any]], None],
    env: Mapping[str, str],
    toolset: Toolset = HUNT_TOOLSET,
) -> AgentLoopDriver:
    driver: AgentLoopDriver

    def factory(brief: str) -> Backend:
        return OpenAIBackend(settings, driver.api_key(), brief, toolset)

    driver = AgentLoopDriver(settings, sink, env, factory, toolset)
    return driver
