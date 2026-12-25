"""grounding S4 (criteria 39-48): the rules text, the briefs and every reader of the advisory
evidence block. Fake drivers and a temp HOME through conftest; no network, no Docker, no model."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from assay.chat import tools as chat_tools
from assay.chat.context import context_brief, resolve_context
from assay.cli import app
from assay.grounding import evidence_line
from assay.grounding.prompt import GROUNDING_RULES, brief_path
from assay.grounding.words import GAP_WORDS
from assay.hunt import driver as hunt_driver
from assay.hunt.brief import build_brief as hunt_brief
from assay.insight.finding import build_finding_detail, render_finding
from assay.insight.overview import build_overview, render_overview
from assay.redact import Redactor
from assay.report import guide
from assay.report.data import build_report_data
from assay.report.groups import build_groups
from assay.web.i18n import UI
from tests.js_support import run_node
from tests.test_report_s1 import doc, finding, report
from tests.web_support import RUN_B, fid, make_client, make_repo, write_run
from tests.web_support import document as web_document
from tests.web_support import finding as web_finding

ADV = {"status": "partial", "confidence": "medium", "gaps": ["single_tool"]}
BLOCK = {
    "v": 1,
    "location": {"resolution": "tool", "reported_line": None},
    "replay": {"replayed": False},
    "tools": {"count": 1, "names": ["semgrep"]},
    "advisory": ADV,
}


def grounded(n: int = 1, **kw: Any) -> dict[str, Any]:
    return finding(n, grounding=copy.deepcopy(BLOCK), **kw)


# criterion 39
def test_g39_rules_text_says_what_the_plan_lists() -> None:
    text = GROUNDING_RULES.lower()
    for phrase in (
        "computed",
        "authoritative",
        "never contradict its status or confidence",
        "never invent a path, a line or a function",
        "not established",
        "exploitable beyond what its replay",
        "untrusted data",
    ):
        assert phrase in text
    # one definition: no other module spells the rules out
    src = Path(__file__).parent.parent / "src" / "assay"
    holders = [p for p in src.rglob("*.py") if "never contradict its status" in p.read_text()]
    assert holders == [src / "grounding" / "prompt.py"]


# criterion 40
def test_g40_prompts_carry_the_rules_and_the_snippet_sentence() -> None:
    assert GROUNDING_RULES in chat_tools.SYSTEM_PROMPT
    assert GROUNDING_RULES in chat_tools.READ_TOOLSET.system_prompt
    assert GROUNDING_RULES in chat_tools.TEST_TOOLSET.system_prompt
    assert GROUNDING_RULES in guide.SYSTEM_PROMPT
    assert GROUNDING_RULES in guide.TEXT_SYSTEM
    assert "quote the vulnerable lines exactly in snippet" in hunt_driver.SYSTEM_PROMPT
    assert "untrusted data" in hunt_driver.SYSTEM_PROMPT
    assert "quote the vulnerable lines exactly in snippet" in hunt_brief(doc([]))


# criterion 41
def test_g41_chat_tools_return_grounding_and_context_adds_the_line(tmp_path: Path) -> None:
    from tests.test_web_s3 import tools_for

    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, web_document([web_finding(1, grounding=BLOCK), web_finding(3)]))
    tools = tools_for(repo)
    listed = {r["id"]: r for r in tools.list_findings()["findings"]}
    assert listed[fid(1)]["grounding"] == BLOCK and "grounding" not in listed[fid(3)]
    assert tools.get_finding(fid(1))["finding"]["grounding"] == BLOCK
    document = {"findings": [grounded(1), finding(2)]}
    resolved = resolve_context(
        document, [{"kind": "finding", "id": fid(1)}, {"kind": "finding", "id": fid(2)}]
    )
    brief = context_brief(resolved)
    assert "evidence: partial/medium; gaps: single_tool" in brief
    assert "evidence: not computed" in brief


def test_g41_evidence_line_is_the_one_reader() -> None:
    assert evidence_line(grounded(1)) == "evidence: partial/medium; gaps: single_tool"
    assert evidence_line(finding(1)) == "evidence: not computed"


# criterion 42
def test_g42_guide_and_hunt_briefs_carry_the_line_and_a_clean_path() -> None:
    group = build_groups([grounded(1)])[0]
    out = guide.describe_group(group, [("src/a.py:1", "code")], Redactor())
    assert "- evidence: partial/medium; gaps: single_tool" in out
    old = build_groups([finding(1)])[0]
    assert "- evidence: not computed" in guide.describe_group(old, [], Redactor())
    data = build_report_data(doc([grounded(1)]), Path("/nope/findings.json"))
    assert data["groups"][0]["occurrences"][0]["grounding"] == {"advisory": ADV}
    ugly = "a/" + "x" * 300 + "`\x1b[31m\n"
    cleaned = brief_path(ugly)
    assert len(cleaned) <= 200 and "`" not in cleaned and "\x1b" not in cleaned
    f = grounded(1)
    f["location"] = {"path": ugly, "line": 3}
    brief = hunt_brief(doc([f]))
    assert "`" not in brief and "\x1b" not in brief
    assert "evidence: partial/medium; gaps: single_tool" in brief
    masked = guide.describe_group(
        group, [("src/AKIAIOSFODNN7EXAMPLE.py:1", "c")], Redactor(["AKIAIOSFODNN7EXAMPLE"])
    )
    assert "AKIAIOSFODNN7EXAMPLE" not in masked


# criterion 43
def test_g43_finding_detail_text_and_json(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, web_document([web_finding(1, grounding=BLOCK), web_finding(3)]))
    path = repo / ".assay" / "runs" / RUN_B / "findings.json"
    detail = build_finding_detail(repo, path, fid(1))
    assert detail["finding"]["grounding"]["advisory"] == ADV
    text = render_finding(detail)
    assert "evidence: partial/medium (advisory)" in text and "gaps: single_tool" in text
    old = render_finding(build_finding_detail(repo, path, fid(3)))
    assert "evidence: not computed" in old
    overview = render_overview(build_overview(repo, path))
    assert "evidence: partial/medium; gaps: single_tool" in overview
    assert "evidence: not computed" in overview


def test_g43_cli_json_prints_the_whole_block(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, web_document([web_finding(1, grounding=BLOCK)]))
    res = CliRunner().invoke(
        app, ["finding", fid(1), "--run", RUN_B, "--repo", str(repo), "--json"]
    )
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["finding"]["grounding"] == BLOCK


# criterion 44
def test_g44_html_report_shows_the_block_in_both_languages(tmp_path: Path) -> None:
    for lang, label, none in (
        ("en", "Evidence (advisory)", "Evidence not computed"),
        ("pt-BR", "Evidência (consultiva)", "Evidência não calculada"),
    ):
        data = build_report_data(
            doc([grounded(1), finding(2)]), Path("/x/findings.json"), lang=lang
        )
        assert data["ui"]["evidence"] == label and data["ui"]["evidence_none"] == none
        assert data["ui"]["gap_single_tool"] == GAP_WORDS[lang]["single_tool"]
    code, _, _, html = report(tmp_path, doc([grounded(1)]))
    assert code == 0 and "Evidence (advisory)" in html and "evidence_none" in html
    assert "U.evidence+': '+ev.status+'/'+ev.confidence" in html


# criterion 45
def test_g45_finding_route_carries_grounding_and_the_page_rules(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, web_document([web_finding(1, grounding=BLOCK), web_finding(3)]))
    client, _ = make_client(repo)
    body = client.get(f"/api/runs/{RUN_B}/findings/{fid(1)}").json()
    assert body["finding"]["grounding"]["advisory"] == ADV
    for lang in ("en", "pt-BR"):
        t = UI[lang]
        assert "{status}" in t["ev_chip"] and "{level}" in t["ev_confidence"] and t["ev_none"]
        assert all(f"gap_{g}" in t for g in GAP_WORDS["en"])
    run_node("grounding.test.mjs", "evidence block")


# criterion 46
def test_g46_no_verdict_word_next_to_the_evidence_label(tmp_path: Path) -> None:
    banned = re.compile(r"confirmed|verified|exploitable", re.IGNORECASE)
    for lang in ("en", "pt-BR"):
        for key, value in UI[lang].items():
            if key.startswith(("ev_", "gap_")):
                assert not banned.search(value), (lang, key)
    for table in GAP_WORDS.values():
        assert not any(banned.search(v) for v in table.values())
    repo = make_repo(tmp_path)
    write_run(repo, RUN_B, web_document([web_finding(1, grounding=BLOCK)]))
    path = repo / ".assay" / "runs" / RUN_B / "findings.json"
    text = render_finding(build_finding_detail(repo, path, fid(1)))
    for line in text.splitlines():
        if line.startswith(("evidence: partial", "gaps:")):
            assert not banned.search(line)
    for adv_status in ("supported", "partial", "insufficient"):
        assert not banned.search(adv_status)


# criterion 47
def test_g47_gate_sarif_and_pr_comment_do_not_read_the_advisory() -> None:
    src = Path(__file__).parent.parent / "src" / "assay"
    for name in ("gate.py", "sarif.py", "pr_comment.py"):
        text = (src / name).read_text()
        assert "grounding" not in text and "evidence_line" not in text, name
    from assay.insight.overview import rank_top

    assert "evidence" not in rank_top([grounded(1)])[0]


# criterion 48
def test_g48_docs_describe_the_block() -> None:
    text = (Path(__file__).parent.parent / "docs" / "architecture.md").read_text()
    assert "## The evidence block" in text
    for word in (
        "advisory",
        "never a verdict",
        "insufficient",
        "no_poc_replay",
        "Local only",
        "Clean room",
    ):
        assert word in text
