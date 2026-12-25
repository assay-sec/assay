"""grounding S3 (criteria 28-38): a hunter candidate is anchored to the line where its quoted
code is. Fake session, temp checkout, no network, no Docker, no model."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from assay.grounding import GroundingContext, ground_finding, locate
from assay.hunt.candidate import (
    Candidate,
    finding_json,
    identity,
    merge_reproduced,
    replay_verdict,
)
from assay.hunt.tools import HuntLog, HuntTools
from assay.redact import Redactor

BODY = [
    "import sqlite3",
    "",
    "def handler(request):",
    "    q = request.args['q']",
    "    cursor = db.cursor()",
    "    cursor.execute(q)",
    "    return 'ok'",
]


class Sess:
    def box_exec(self, c: str, t: int) -> tuple[int, str, str]:
        return 0, "", ""

    def restart(self) -> str:
        return "ready"


def make(tmp_path: Path, files: dict[str, str | bytes]) -> HuntTools:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        data = content if isinstance(content, bytes) else content.encode()
        (repo / name).write_bytes(data)
    log = HuntLog(tmp_path / "hunt", Redactor())
    return HuntTools(Sess(), log, 50, repo=repo)


def report(tools: HuntTools, line: int, snippet: Any = None, path: str = "app.py", **kw: Any):
    args: dict[str, Any] = {
        "title": "sqli",
        "kind": "sast",
        "severity": "high",
        "cwe": "CWE-89",
        "location": kw.pop("location", {"path": path, "line": line}),
        "description": "d",
        "poc": "exit 0",
    }
    if snippet is not None:
        args["snippet"] = snippet
    return tools.report_finding(**args)


def text(lines: list[str], eol: str = "\n") -> str:
    return eol.join(lines) + eol


def line_id(line: int) -> str:
    return identity("sast", "CWE-89", {"path": "app.py", "line": line})


def test_snippet_ignores_indentation_blank_lines_and_crlf(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": text(BODY, "\r\n")})
    got = report(tools, 40, "        cursor.execute(q)  \n")
    assert got == {"accepted": line_id(6), "location": "exact"}
    tools2 = make(tmp_path / "b", {"app.py": text(BODY)})
    # a two-line quote with a blank line between: the match is where its first line sits
    assert (
        report(tools2, 1, "cursor = db.cursor()\n\n        cursor.execute(q)")["location"]
        == "exact"
    )
    assert tools2.candidates[0].location["line"] == 5


def test_single_match_moves_the_line_and_the_id(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    got = report(tools, 4, "cursor.execute(q)")
    assert got == {"accepted": line_id(6), "location": "exact"}
    c = tools.candidates[0]
    assert (c.location["line"], c.reported_line, c.resolution) == (6, 4, "exact")
    tools = make(tmp_path / "x", {"app.py": text(BODY)})
    assert report(tools, 6, "cursor.execute(q)")["accepted"] == line_id(6)
    assert tools.candidates[0].reported_line == 6


def twice() -> str:
    rows = ["x = 1"] * 100
    rows[9] = rows[79] = "danger(user_input)"
    return text(rows)


def test_two_matches_keep_the_reported_line_when_it_is_one_of_them(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": twice()})
    assert report(tools, 80, "danger(user_input)")["location"] == "exact"
    assert tools.candidates[0].location["line"] == 80
    assert tools.candidates[0].gaps == []


def test_two_matches_and_another_reported_line_is_approximate_and_ambiguous(
    tmp_path: Path,
) -> None:
    tools = make(tmp_path, {"app.py": twice()})
    assert report(tools, 50, "danger(user_input)") == {
        "accepted": line_id(50),
        "location": "approximate",
    }
    c = tools.candidates[0]
    assert (c.location["line"], c.gaps) == (50, ["snippet_ambiguous"])


def test_an_edited_quote_falls_back_to_its_unique_long_line_without_moving_the_id(
    tmp_path: Path,
) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    edited = "cursor.execute(INVENTED)\ncursor = db.cursor()"
    got = report(tools, 40, edited)
    assert got == {"accepted": line_id(40), "location": "approximate"}  # identity stays reported
    c = tools.candidates[0]
    assert (c.location["line"], c.resolution, c.gaps) == (5, "approximate", ["snippet_partial"])
    assert c.reported_line == 40


def test_partial_needs_a_line_of_twelve_characters_that_occurs_once(tmp_path: Path) -> None:
    rows = ["return x", "return x", "short()", "print('a very long repeated line')"] * 2
    tools = make(tmp_path, {"app.py": text(rows)})
    report(tools, 9, "return x\nshort()\nprint('a very long repeated line')\nother(1)")
    assert tools.candidates[0].gaps == ["snippet_unmatched"]


def test_invented_code_keeps_the_reported_line_and_says_unmatched(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    got = report(tools, 3, "totally_invented_function_call(argument_one)")
    assert got == {"accepted": line_id(3), "location": "approximate"}
    c = tools.candidates[0]
    assert (c.location["line"], c.gaps) == (3, ["snippet_unmatched"])


def test_no_snippet_or_an_unreadable_file_keeps_the_reported_line(tmp_path: Path) -> None:
    tools = make(
        tmp_path, {"app.py": text(BODY), "bin.py": b"\xff\xfe\x00bad", "big.py": "a" * 2_000_000}
    )
    outside = tmp_path / "secret.txt"
    outside.write_text("cursor.execute(q)\n")
    os.symlink(outside, tmp_path / "repo" / "link.py")
    assert report(tools, 4) == {"accepted": line_id(4), "location": "reported"}
    assert tools.candidates[0].gaps == ["no_snippet"]
    assert tools.candidates[0].resolution == "reported"
    for n, name in enumerate(["missing.py", "bin.py", "big.py", "link.py", "../secret.txt"], 1):
        got = report(tools, n, "cursor.execute(q)", path=name)
        assert got["location"] == "reported", name
        assert tools.candidates[-1].gaps == ["source_missing"], name
    # a directory and no repository at all behave the same
    (tmp_path / "repo" / "d").mkdir()
    assert report(tools, 1, "cursor.execute(q)", path="d")["location"] == "reported"
    bare = HuntTools(Sess(), HuntLog(tmp_path / "h2", Redactor()), 5)
    assert report(bare, 1, "x = 1")["location"] == "reported"


def test_a_blank_snippet_counts_as_absent(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    report(tools, 4, "  \n ")
    assert tools.candidates[0].gaps == ["no_snippet"]


@pytest.mark.parametrize(
    "snippet",
    ["x" * 2001, "\n".join(["a"] * 31), 42, ["a"], {"a": 1}, True],
)
def test_a_bad_snippet_is_rejected(tmp_path: Path, snippet: Any) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    args = dict(
        title="t",
        kind="sast",
        severity="low",
        cwe="CWE-1",
        location={"path": "app.py", "line": 1},
        description="d",
        poc="p",
        snippet=snippet,
    )
    assert tools.report_finding(**args)["rejected"] == "snippet"
    assert tools.candidates == []


def test_limits_are_inclusive_and_a_request_location_with_a_snippet_is_rejected(
    tmp_path: Path,
) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    assert report(tools, 1, "y" * 2000)["location"] == "approximate"
    assert report(tools, 2, "\n".join(["z"] * 30))["location"] == "approximate"
    tools.base_url = "http://t"
    request = {"method": "GET", "url": "http://t/x", "param": "q"}
    assert report(tools, 1, "cursor.execute(q)", location=request)["rejected"] == "snippet"
    assert report(tools, 1, location=request)["location"] == "reported"


def test_tool_description_tells_the_model_to_quote_exactly() -> None:
    from assay.hunt.tools import DESCRIPTIONS

    d = DESCRIPTIONS["report_finding"]
    assert "snippet" in d and "copied exactly" in d


def test_mcp_tool_takes_an_optional_snippet(tmp_path: Path) -> None:
    from assay.hunt.endpoint import build_mcp

    tools = make(tmp_path, {"app.py": text(BODY)})
    server = build_mcp(tools)
    listed = {t.name: t for t in server._tool_manager.list_tools()}
    schema = listed["report_finding"].parameters
    assert "snippet" in schema["properties"] and "snippet" not in schema["required"]


def test_the_snippet_is_written_nowhere(tmp_path: Path) -> None:
    marker = "SNIPPET_MARKER_cursor_execute_q"
    tools = make(tmp_path, {"app.py": text(BODY)})
    report(tools, 4, marker)
    tools.log.event(
        {
            "type": "assistant",
            "tool_calls": [{"name": "report_finding", "arguments": {"snippet": marker}}],
        }
    )
    # the live log and every file under the run directory
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.parent.name != "repo":
            assert marker not in path.read_text(errors="ignore"), path
    assert "[snippet omitted]" in (tmp_path / "hunt" / "transcript.jsonl").read_text()
    block = ground_finding(
        finding_json(tools.candidates[0], "p.sh"),
        GroundingContext(None),
        "approximate",
        4,
        ["snippet_unmatched"],
    )
    assert marker not in json.dumps(block)


def test_two_candidates_with_the_same_resolved_id_are_a_duplicate(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    assert "accepted" in report(tools, 4, "cursor.execute(q)")
    assert report(tools, 5, "cursor.execute(q)")["rejected"] == "duplicate"
    assert len(tools.candidates) == 1


def cand(line: int, path: str = "app.py") -> Candidate:
    return Candidate(
        "c" * 16, "hole", "sast", "high", "CWE-89", {"path": path, "line": line}, "d", "p"
    )


def scan_finding(line: int) -> dict[str, Any]:
    return {
        "id": "a" * 16,
        "kind": "sast",
        "severity": "high",
        "state": "needs_validation",
        "title": "t",
        "rule_id": "r",
        "sources": [{"tool": "semgrep", "rule_id": "r"}],
        "location": {"path": "app.py", "line": line},
        "references": {"cve": None, "cwe": ["CWE-89"]},
        "evidence": "e",
    }


def test_resolved_line_merges_into_the_scanner_finding_and_the_reported_one_does_not(
    tmp_path: Path,
) -> None:
    # reports 40, quote is at 42: resolved 42 merges with the semgrep finding at 42
    rows = ["x = 1"] * 80
    rows[41] = "cursor.execute(q)"
    rows[69] = "other_call(thing)"
    tools = make(tmp_path, {"app.py": text(rows)})
    report(tools, 40, "cursor.execute(q)")
    merged = merge_reproduced([scan_finding(42)], [(tools.candidates[0], "p.sh")])
    assert len(merged) == 1 and {s["tool"] for s in merged[0]["sources"]} == {"semgrep", "hunter"}
    # reports 42 (where semgrep is) quoting code that is at 70: resolved 70, separate finding
    tools2 = make(tmp_path / "b", {"app.py": text(rows)})
    report(tools2, 42, "other_call(thing)")
    assert tools2.candidates[0].location["line"] == 70
    assert len(merge_reproduced([scan_finding(42)], [(tools2.candidates[0], "p.sh")])) == 2


def test_resolution_reaches_the_grounding_of_a_new_finding(tmp_path: Path) -> None:
    tools = make(tmp_path, {"app.py": text(BODY)})
    report(tools, 3, "invented_call_to_nothing(1, 2)")
    ctx = GroundingContext(tools.repo)
    merged = merge_reproduced(
        [],
        [(tools.candidates[0], "p.sh")],
        None,
        lambda f, c: ground_finding(f, ctx, c.resolution, c.reported_line, c.gaps),
    )
    block = merged[0]["grounding"]
    assert block["location"] == {"resolution": "approximate", "reported_line": 3}
    assert "snippet_unmatched" in block["advisory"]["gaps"]
    assert "location_approximate" in block["advisory"]["gaps"]


def test_replay_verdict_does_not_depend_on_the_resolution(tmp_path: Path) -> None:
    assert replay_verdict(1, False, 0, False).reproduced is True
    assert replay_verdict(0, False, 0, False).reproduced is False
    import inspect

    assert "resolution" not in inspect.getsource(replay_verdict)
    tools = make(tmp_path, {"app.py": text(BODY)})
    report(tools, 3, "nothing like the file at all, really")
    assert tools.candidates[0].resolution == "approximate"  # accepted before any replay
    merged = merge_reproduced([], [(tools.candidates[0], "p.sh")])
    assert merged[0]["poc"]["replayed"] is True


def test_locate_is_pure_over_lines() -> None:
    got = locate(BODY, "cursor.execute(q)", 1)
    assert (got.line, got.id_line, got.resolution) == (6, 6, "exact")
