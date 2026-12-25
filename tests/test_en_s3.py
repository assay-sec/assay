"""exploit-narrative S3 (criteria 25-31): every reader takes the closed view, labels it and never
computes it; the outputs that other tools consume do not change. No model, no network."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import pr_check, pr_comment, runs, sarif
from assay.attack import rules
from assay.attack import view as attack_view
from assay.cli import app
from assay.insight import build_finding_detail, render_finding
from assay.mcp_server import ScanManager
from assay.report.data import build_report_data
from assay.report.i18n import UI
from tests.attack_support import GOOD
from tests.js_support import run_node
from tests.test_web_s3 import tools_for
from tests.web_support import RUN_B, document, fid, finding, make_repo, write_run

ROOT = Path(__file__).parent.parent
HOSTILE = "<img src=x onerror=alert(1)>"
AT = "2026-11-21T10:00:00Z"


def narrated(**over: Any) -> dict[str, Any]:
    return {
        "v": 1,
        "status": "unverified",
        "scenario": {
            "preconditions": list(GOOD["preconditions"]),
            "attacker_input": GOOD["attacker_input"],
            "example_payload": GOOD["example_payload"],
            "effect": GOOD["effect"],
            "fix": GOOD["fix"],
        },
        "based_on": {"path": "src/f1.py", "start": 1, "end": 16},
        "model": "qwen3:8b",
        "driver": "openai",
        "at": AT,
        **over,
    }


def with_attack(block: Any, n: int = 1) -> dict[str, Any]:
    return finding(n, "high", attack=block)


# -- criterion 25: the closed view --


def test_c25_a_valid_block_round_trips():
    assert attack_view.safe(narrated()) == narrated()
    nn = {"v": 1, "status": "not_narrated", "reason": "budget"}
    assert attack_view.safe(nn) == nn
    full = {**nn, "model": "m", "driver": "openai", "at": AT}
    assert attack_view.safe(full) == full


@pytest.mark.parametrize(
    "block",
    [
        None,
        "x",
        [],
        {"v": 2, "status": "unverified"},
        narrated(status="confirmed"),
        {"v": 1, "status": "not_narrated", "reason": "because"},
        {"v": 1, "status": "not_narrated"},
        narrated(scenario={**narrated()["scenario"], "effect": "x" * 401}),
        narrated(scenario={**narrated()["scenario"], "example_payload": "x" * 121}),
        narrated(scenario={**narrated()["scenario"], "preconditions": ["a"] * 5}),
        narrated(scenario={**narrated()["scenario"], "fix": "a\x1b[31mb"}),
        narrated(scenario={**narrated()["scenario"], "fix": "a‮b"}),
        narrated(scenario={**narrated()["scenario"], "fix": "two\nlines"}),
        narrated(scenario={**narrated()["scenario"], "attacker_input": ""}),
        narrated(based_on={"path": "a", "start": 9, "end": 2}),
        narrated(based_on={"path": "a", "start": 0, "end": 2}),
        narrated(based_on={"path": "a\x00b", "start": 1, "end": 2}),
        narrated(model="m" * 201),
        narrated(at="yesterday"),
        {k: v for k, v in narrated().items() if k != "model"},
    ],
)
def test_c25_anything_else_is_refused(block):
    assert attack_view.safe(block) is None


def test_c25_the_view_is_a_rebuilt_copy_without_extra_keys():
    block = narrated()
    block["extra"] = "x"
    block["scenario"]["extra"] = "x"
    closed = attack_view.safe(block)
    assert "extra" not in closed and "extra" not in closed["scenario"]
    assert closed is not block


# -- criterion 26: assay finding --


def repo_with(tmp_path: Path, findings: list[dict[str, Any]]) -> tuple[Path, Path]:
    repo = make_repo(tmp_path)
    path = write_run(repo, RUN_B, document(findings, exit_code=0))
    return repo, path


def test_c26_the_text_shows_the_label_the_fields_and_the_lines(tmp_path):
    repo, path = repo_with(tmp_path, [with_attack(narrated())])
    text = render_finding(build_finding_detail(repo, path, fid(1)))
    assert "attack: UNVERIFIED (narrated, not reproduced), qwen3:8b" in text
    for needle in (
        "precondition: the request reaches /run",
        "attacker input: the `name` query parameter",
        "example payload: ; id",
        "effect: the server runs",
        "fix: pass an argument list",
        "based on src/f1.py:1-16",
    ):
        assert needle in text


def test_c26_not_narrated_and_absent(tmp_path):
    repo, path = repo_with(
        tmp_path,
        [
            with_attack({"v": 1, "status": "not_narrated", "reason": "no_code"}),
            finding(2, "low"),
        ],
    )
    one = render_finding(build_finding_detail(repo, path, fid(1)))
    assert "attack: not narrated (the flagged code could not be read)" in one
    two = render_finding(build_finding_detail(repo, path, fid(2)))
    assert "attack" not in two


def test_c26_json_carries_the_closed_view_and_drops_a_bad_block(tmp_path):
    bad = narrated(status="confirmed")
    repo, path = repo_with(tmp_path, [with_attack({**narrated(), "extra": 1}), with_attack(bad, 2)])
    good = build_finding_detail(repo, path, fid(1))["finding"]["attack"]
    assert good == narrated()
    assert "attack" not in build_finding_detail(repo, path, fid(2))["finding"]


def test_c26_the_cli_prints_it(tmp_path):
    repo, path = repo_with(tmp_path, [with_attack(narrated())])
    result = CliRunner().invoke(app, ["finding", fid(1), "--run", str(path), "--repo", str(repo)])
    assert result.exit_code == 0 and "UNVERIFIED (narrated, not reproduced)" in result.output
    as_json = CliRunner().invoke(
        app, ["finding", fid(1), "--run", str(path), "--repo", str(repo), "--json"]
    )
    assert json.loads(as_json.output)["finding"]["attack"]["status"] == "unverified"


# -- criterion 27: the report --


def report_data(findings: list[dict[str, Any]], tmp_path: Path) -> dict[str, Any]:
    path = write_run(tmp_path, "r1", document(findings, exit_code=0))
    from assay.report.data import load_findings

    return build_report_data(load_findings(path), path, "en")


def occurrences(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [o for g in data["groups"] for o in g["occurrences"]]


def test_c27_the_report_carries_the_closed_view_and_the_words(tmp_path):
    data = report_data([with_attack({**narrated(), "extra": 1})], tmp_path)
    assert occurrences(data)[0]["attack"] == narrated()
    assert data["ui"]["attack_label"] == "Unverified: narrated, not reproduced"
    pt = write_run(tmp_path / "pt", "r1", document([with_attack(narrated())], exit_code=0))
    from assay.report.data import load_findings

    pt_ui = build_report_data(load_findings(pt), pt, "pt-BR")["ui"]
    assert pt_ui["attack_label"].startswith("Não verificado")


def test_c27_a_run_without_attack_renders_as_before(tmp_path):
    data = report_data([finding(1, "high")], tmp_path)
    assert "attack_label" not in data["ui"] and "attack" not in occurrences(data)[0]
    assert set(data["ui"]) == set(UI["en"]) | {k for k in data["ui"] if k.startswith("gap_")}


def test_c27_a_bad_stored_block_is_dropped_from_the_report(tmp_path):
    dirty = narrated(scenario={**narrated()["scenario"], "fix": "a\x1b[31mb"})
    data = report_data([with_attack(dirty)], tmp_path)
    assert "attack" not in occurrences(data)[0]


def test_c27_c28_the_scripts_show_hostile_text_as_text():
    run_node("attack.test.mjs", "report attack")
    run_node("attack.test.mjs", "finding page attack card")


def test_c28_the_page_source_writes_no_html_and_has_no_run_button():
    source = (ROOT / "src/assay/web/static/finding-page.js").read_text()
    card = source[source.index("export function attackCard") : source.index("function codeCard")]
    assert "innerHTML" not in source and "explain" not in card.lower().replace("explain-", "")
    assert "button(" not in card and "api." not in card


def test_c28_the_web_detail_response_carries_the_closed_view(tmp_path):
    repo, path = repo_with(tmp_path, [with_attack({**narrated(), "extra": HOSTILE})])
    block = build_finding_detail(repo, path, fid(1))["finding"]["attack"]
    assert "extra" not in block


# -- criteria 29, 30: chat and MCP --


def test_c29_the_chat_gets_the_closed_view_and_the_prompt_says_unverified(tmp_path):
    from assay.chat import tools as chat_tools

    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, document([with_attack({**narrated(), "extra": 1}), finding(3)]))
    shown = tools_for(repo).get_finding(fid(1))["finding"]
    expected = narrated()
    expected["scenario"] = {"text": expected["scenario"], "untrusted": True}  # review P9
    assert shown["attack"] == expected
    prompt = chat_tools.SYSTEM_PROMPT
    assert "narrated attack scenario" in prompt and "never a confirmed exploit" in prompt
    names = set(chat_tools.READ_TOOLS) | set(chat_tools.BOX_TOOLS)
    assert not [n for n in names if "attack" in n]


def test_c29_a_bad_block_never_reaches_the_chat(tmp_path):
    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, document([with_attack(narrated(status="confirmed")), finding(3)]))
    assert "attack" not in tools_for(repo).get_finding(fid(1))["finding"]


def test_c30_mcp_returns_the_closed_view_and_has_no_tool_that_starts_it():
    doc = document([with_attack({**narrated(), "extra": 1}), with_attack(narrated(status="x"), 2)])
    manager = ScanManager(lambda: None)  # type: ignore[arg-type]
    manager._document = lambda _run_id: doc  # type: ignore[method-assign]
    expected = narrated()
    expected["scenario"] = {"text": expected["scenario"], "untrusted": True}  # review P9
    assert manager.finding("r1", fid(1))["attack"] == expected
    listed = {f["id"]: f for f in manager.findings("r1")["findings"]}
    assert listed[fid(1)]["attack"] == expected and "attack" not in listed[fid(2)]
    from assay import mcp_server

    assert not [n for n in mcp_server.TOOL_NAMES if "attack" in n]
    assert "explain" not in (ROOT / "src/assay/mcp_server.py").read_text()


# -- criterion 31: nothing else reads it --


def test_c31_sarif_the_pr_outputs_and_the_diff_do_not_change():
    plain = document([finding(1, "high"), finding(2, "low")], exit_code=1)
    marked = copy.deepcopy(plain)
    marked["findings"][0]["attack"] = narrated()
    marked["findings"][1]["attack"] = {"v": 1, "status": "not_narrated", "reason": "budget"}
    marked["run"]["attack"] = {"selected": 2, "narrated": 1, "not_narrated": 1, "by_reason": {}}
    assert json.dumps(sarif.to_sarif(plain), sort_keys=True) == json.dumps(
        sarif.to_sarif(marked), sort_keys=True
    )
    assert json.dumps(pr_comment.build("r1", plain), sort_keys=True) == json.dumps(
        pr_comment.build("r1", marked), sort_keys=True
    )
    assert json.dumps(pr_check.build(plain), sort_keys=True) == json.dumps(
        pr_check.build(marked), sort_keys=True
    )
    assert runs.diff_documents(plain, marked) == runs.diff_documents(plain, plain)
    assert "attack" not in json.dumps(sarif.to_sarif(marked))


def test_c31_the_sources_of_those_outputs_never_mention_the_block():
    for name in ("sarif.py", "pr_comment.py", "pr_check.py", "gate.py", "runs.py", "suppress.py"):
        text = (ROOT / "src/assay" / name).read_text()
        assert '"attack"' not in text and "attack_view" not in text, name


def test_c31_the_vocabulary_is_closed():
    assert rules.STATUSES == ("unverified", "not_narrated")
    assert set(rules.REASONS) == {
        "no_code",
        "not_exploitable_from_code",
        "out_of_scope_kind",
        "budget",
        "invalid_output",
    }
