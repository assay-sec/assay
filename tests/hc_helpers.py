"""Shared builders for the hunt-context tests: OpenAI-shaped histories, a fake box and tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from assay.hunt import framing
from assay.hunt.tools import HuntLog, HuntTools
from assay.redact import Redactor


def result(out: str, code: int = 0, nonce: str = "a" * 32) -> str:
    """What `HuntTools.box_exec` hands a model, as the history stores it."""
    return json.dumps(
        {
            "stdout": f"{framing.begin(nonce, 'stdout')}\n{out}\n{framing.end(nonce)}",
            "stderr": f"{framing.begin(nonce, 'stderr')}\n\n{framing.end(nonce)}",
            "exit_code": code,
        }
    )


def turn(i: int, size: int, name: str = "box_exec", body: str | None = None) -> list[dict]:
    args = {"command": f"cmd {i}"} if name == "box_exec" else {"title": f"t{i}"}
    return [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": f"c{i}",
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": f"c{i}",
            "content": body if body is not None else result("x" * size),
        },
    ]


def history(turns: int, size: int) -> list[dict]:
    messages: list[dict] = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "brief"},
    ]
    for i in range(1, turns + 1):
        messages += turn(i, size)
    return messages


class Box:
    def __init__(self, script: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.script = script or {}

    def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]:
        return self.script.get(command, (0, f"out of {command}", ""))

    def restart(self) -> str:
        return "ready"


def make_tools(
    tmp_path: Path, steps: int = 30, box: Any = None, redactor: Redactor | None = None
) -> HuntTools:
    log = HuntLog(tmp_path / "hunt", redactor or Redactor())
    return HuntTools(box or Box(), log, steps, base_url="http://web:80")
