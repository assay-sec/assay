"""hunt-context S3 (criteria 21-24): the shorter per-output cut while pruning is on."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.hunt import compactor, context
from assay.hunt.agent import tool_specs
from assay.hunt.driver import HUNT_TOOLSET
from assay.hunt.settings import HuntSettings
from assay.hunt.tools import DESCRIPTIONS, box_exec_description
from assay.redact import Redactor
from tests.hc_helpers import Box, history, make_tools


class Owner:
    owns_history = True


@pytest.mark.parametrize(("tokens", "chars"), [(16384, 8192), (4000, 2000), (1_000_000, 20_000)])
def test_c21_each_stream_is_cut_at_a_budget_dependent_length(
    tmp_path: Path, tokens: int, chars: int
) -> None:
    assert context.stream_limit(tokens) == chars
    box = Box({"big": (0, "o" * 30000, "e" * 30000)})
    tools = make_tools(tmp_path, box=box)
    compactor.make(tools, Owner(), HuntSettings("openai", "m", 5, 5, None, context_tokens=tokens))
    res = tools.box_exec("big")
    for field in ("stdout", "stderr"):
        body = res[field].split("\n", 1)[1].rsplit("\n", 1)[0]
        assert body.startswith("o" if field == "stdout" else "e" * 1)
        assert f"[output cut: {30000 - chars} more characters not shown]" in body
        assert body.index("\n[output cut") == chars


def test_c22_the_logs_keep_twenty_thousand_characters(tmp_path: Path) -> None:
    box = Box({"big": (0, "o" * 30000, "")})
    tools = make_tools(tmp_path, box=box)
    tools.stream_limit = 2000
    res = tools.box_exec("big")
    assert "[output cut: 28000 more" in res["stdout"]
    import json

    rows = [json.loads(x) for x in (tmp_path / "logs" / "hunter.jsonl").read_text().splitlines()]
    shown = "".join(r["line"] for r in rows if r.get("kind") == "box_out")
    assert "[output cut: 10000 more characters not shown]" in shown  # 20000 kept, not 2000


@pytest.mark.parametrize("lead", [1980, 1990, 1996])
def test_c22_a_secret_at_the_cut_is_masked_before_the_cut(tmp_path: Path, lead: int) -> None:
    secret = "ZQXJWKVPMHGFDLN9876"  # no four characters of it appear in the filler or the mask
    out = "a" * lead + secret + "b" * 100
    tools = make_tools(tmp_path, box=Box({"s": (0, out, "")}), redactor=Redactor([secret]))
    tools.stream_limit = 2000
    text = tools.box_exec("s")["stdout"]
    leaked = [secret[i : i + 4] for i in range(len(secret) - 3) if secret[i : i + 4] in text]
    assert not leaked, f"unmasked fragment(s) of the secret at the cut: {leaked}"


def test_c23_one_description_for_every_driver_and_no_number() -> None:
    text = DESCRIPTIONS["box_exec"]
    assert "Long output is cut and the result says how many characters were not shown" in text
    assert "20000" not in text and "20,000" not in text
    specs = {s["name"]: s["description"] for s in tool_specs(HUNT_TOOLSET)}
    assert specs["box_exec"] == box_exec_description()


def test_c24_a_prune_line_reads_only_the_stored_cut_text(tmp_path: Path) -> None:
    tools = make_tools(tmp_path, box=Box({"cmd 1": (0, "q" * 30000, "")}))
    tools.stream_limit = 2000
    stored = tools.box_exec("cmd 1")
    import json

    from assay.hunt.histories import OPENAI

    messages = history(12, 2000)
    messages[3]["content"] = json.dumps(stored)
    context.maybe_prune(messages, OPENAI, 4000, lambda s: s)
    line = messages[3]["content"]
    assert "q" * 200 in line and "output cut" not in line  # the first 200 characters only
