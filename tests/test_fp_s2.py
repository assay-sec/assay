"""false-positive-reduction S2 (criteria 17-25): path classes, history repeats, repeated
informational rules, sca/image twins, secret facts, no-fix. Recorded data (trimmed) and
recorded gitleaks output; no network, Docker or model."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from assay import merge
from assay.hunt.run import gate_verdict
from assay.model import Finding, Source
from assay.noise import classify_added, classify_document, classify_findings
from assay.noise.facts import facts_of
from assay.redact import Redactor
from assay.sarif import to_sarif
from assay.tools import gitleaks, trufflehog
from assay.tools.base import Outcome, ToolContext
from tests.conftest import FIXTURES

RECORDED = json.loads((FIXTURES / "noise" / "recorded_trimmed.json").read_text())


def codes(block: dict[str, Any]) -> list[str]:
    return [s["code"] for s in block["signals"]]


def recorded_blocks() -> list[tuple[dict[str, Any], dict[str, Any]]]:
    return list(zip(RECORDED["findings"], classify_findings(RECORDED["findings"]), strict=True))


def item(
    n: int,
    kind: str,
    *,
    path: str | None = None,
    line: int | None = 1,
    rule: str = "r",
    severity: str = "medium",
    state: str = "needs_validation",
    **loc: Any,
) -> dict[str, Any]:
    location = dict(loc)
    if path is not None:
        location.update(path=path, line=line)
    return {
        "id": f"{n:016x}",
        "kind": kind,
        "severity": severity,
        "state": state,
        "title": "t",
        "rule_id": rule,
        "sources": [{"tool": "t", "rule_id": rule}],
        "location": location,
        "references": {"cve": loc.get("cve"), "cwe": []},
    }


def tool_ctx(tmp_path: Path, verification: bool = False) -> ToolContext:
    return ToolContext(
        target=tmp_path,
        is_git=False,
        history=False,
        verification=verification,
        active=False,
        runner=lambda *a, **k: Outcome(0, ""),
        redactor=Redactor(),
        workdir=tmp_path,
    )


# ---- criterion 17: tooling_copy


def test_c17_recorded_35_worktree_findings_are_tooling_copy_and_floors_stay_real():
    rows = recorded_blocks()
    copies = [(f, b) for f, b in rows if f["kind"] != "supply-chain" and "tooling_copy" in codes(b)]
    assert len(copies) == 35
    assert {f["kind"] for f, _ in copies} == {"sast", "iac"}
    assert sum(f["kind"] == "sast" for f, _ in copies) == 19
    assert all(b["hint"] == "likely_noise" for _, b in copies)
    floors = [
        (f, b)
        for f, b in rows
        if f["kind"] == "sca" and ".claude/worktrees/" in f["location"]["path"]
    ]
    # measured on the recorded run: 4 sca findings in a worktree (the plan said 3 critical);
    # 2 are critical and every one is confirmed, so every one is a floor
    assert len(floors) == 4
    assert sum(f["severity"] == "critical" for f, _ in floors) == 2
    assert all(b["hint"] == "likely_real" and b["floor"] for _, b in floors)
    assert all("tooling_copy" not in codes(b) for _, b in floors)


def test_c17_git_worktrees_and_dast_url_paths_count():
    a = item(1, "sast", path=".git/worktrees/x/src/a.py")
    b = item(2, "dast", url="http://h/.claude/worktrees/a/x?q=1", method="GET")
    c = item(3, "sast", path="src/claude/worktrees.py")
    ba, bb, bc = classify_findings([a, b, c])
    assert "tooling_copy" in codes(ba) and "tooling_copy" in codes(bb)
    assert "tooling_copy" not in codes(bc)


# ---- criterion 18: history_repeat


def test_c18_a_recorded_run_has_no_commit_time_so_no_history_repeat_collapses():
    """AD-133: the recorded run holds 44 repeats of 88 secret lines but no commit time, so
    the newest twin cannot be told: nothing is marked (the old rule marked the 44 later ones)."""
    secrets = [(f, b) for f, b in recorded_blocks() if f["kind"] == "secret"]
    assert len(secrets) == 132
    keys = {(f["rule_id"], f["location"]["path"], f["location"]["line"]) for f, _ in secrets}
    assert len(keys) == 88  # 44 repeated lines
    assert not [f for f, b in secrets if "history_repeat" in codes(b)]


def rotated(order: tuple[int, int]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """The reviewer's case: one generic key on line 1 of src/c.py, rotated in the second commit.
    `order` places the old (index 0) and the new (index 1) finding in the document."""
    old = item(0xB7DD48, "secret", path="src/c.py", rule="generic-api-key", commit="c-old")
    new = item(0x55A2B0, "secret", path="src/c.py", rule="generic-api-key", commit="c-new")
    facts = {old["id"]: {"commit_time": 1000}, new["id"]: {"commit_time": 2000}}
    return [(old, new)[i] for i in order], facts


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_c18_the_newest_commit_stays_visible_whatever_the_document_order(order: tuple[int, int]):
    findings, facts = rotated(order)
    blocks = dict(
        zip(
            (f["location"]["commit"] for f in findings),
            classify_findings(findings, facts),
            strict=True,
        )
    )
    assert blocks["c-new"]["hint"] == "needs_review" and "history_repeat" not in codes(
        blocks["c-new"]
    )
    assert blocks["c-old"]["hint"] == "likely_noise" and "history_repeat" in codes(blocks["c-old"])


def test_c18_an_unknown_commit_time_collapses_nothing_in_the_group():
    findings, facts = rotated((0, 1))
    del facts[findings[0]["id"]]  # the older one has no time: the order is unknown
    assert all("history_repeat" not in codes(b) for b in classify_findings(findings, facts))
    assert all("history_repeat" not in codes(b) for b in classify_findings(findings, {}))


def test_c18_two_commits_with_the_same_time_are_both_kept_and_the_working_tree_is_newest():
    a = item(1, "secret", path="a.py", commit="c1")
    b = item(2, "secret", path="a.py", commit="c2")
    same = {a["id"]: {"commit_time": 5}, b["id"]: {"commit_time": 5}}
    assert all("history_repeat" not in codes(x) for x in classify_findings([a, b], same))
    tree = item(3, "secret", path="a.py", commit=None)
    ba, bb, bt = classify_findings([a, b, tree], {**same})
    assert "history_repeat" in codes(ba) and "history_repeat" in codes(bb)
    assert "history_repeat" not in codes(bt)


def test_c18_the_parsers_record_the_commit_time_and_never_the_value(tmp_path: Path):
    from assay.noise.facts import commit_epoch

    assert commit_epoch("2026-03-04T05:06:07Z") == 1772600767
    assert commit_epoch("2026-03-04 05:06:07 +0000") == 1772600767
    assert commit_epoch("") is None and commit_epoch("not a date") is None
    secret = "Zx9Qm4Lp2Rt7Vn8Wc3Yd5Hf6"
    ctx = tool_ctx(tmp_path)
    ctx.history = ctx.is_git = True
    row = {**leak(4.1, secret, "src/c.py"), "Commit": "abc123", "Date": "2026-03-04T05:06:07Z"}
    (g,) = gitleaks.parse(json.dumps([row]), ctx, ctx.redactor)
    assert g.noise_facts["commit_time"] == 1772600767
    line = json.dumps(
        {
            "SourceMetadata": {
                "Data": {
                    "Git": {
                        "file": "src/c.py",
                        "line": 3,
                        "commit": "abc123",
                        "timestamp": "2026-03-04 05:06:07 +0000",
                    }
                }
            },
            "DetectorName": "Generic",
            "Raw": secret,
        }
    )
    (t,) = trufflehog.parse(line, ctx, ctx.redactor)
    assert t.noise_facts["commit_time"] == 1772600767
    assert secret not in json.dumps([g.noise_facts, t.noise_facts])
    no_history = tool_ctx(tmp_path)  # no commit: no time
    (n,) = gitleaks.parse(json.dumps([row]), no_history, no_history.redactor)
    assert "commit_time" not in n.noise_facts


def test_c18_a_verified_first_marks_none():
    first = item(1, "secret", path="a.py", state="confirmed", commit="c1")
    later = item(2, "secret", path="a.py", commit="c2")
    times = {first["id"]: {"commit_time": 2}, later["id"]: {"commit_time": 1}}
    assert all("history_repeat" not in codes(b) for b in classify_findings([first, later], times))
    a, b = item(1, "secret", path="a.py", commit="c1"), item(2, "secret", path="a.py", commit="c2")
    plain = classify_findings([a, b], {a["id"]: {"commit_time": 1}, b["id"]: {"commit_time": 2}})
    assert [("history_repeat" in codes(x)) for x in plain] == [True, False]


# ---- criterion 19: repeat_info_rule


def zap(n: int, rule: str, url: str, severity: str = "info") -> dict[str, Any]:
    return item(n, "dast", rule=rule, severity=severity, url=url, method="GET")


def test_c19_recorded_215_and_the_small_rules_are_not_marked():
    rows = recorded_blocks()
    marked = [(f, b) for f, b in rows if "repeat_info_rule" in codes(b)]
    assert len(marked) == 215
    assert {f["rule_id"] for f, _ in marked} == {"10027"}
    assert all(b["hint"] == "likely_noise" for _, b in marked)


def test_c19_ten_urls_mark_nine_do_not_and_only_info():
    nine = [zap(i, "9", f"http://h/{i}") for i in range(9)]
    assert all("repeat_info_rule" not in codes(b) for b in classify_findings(nine))
    ten = [zap(i, "9", f"http://h/{i}") for i in range(10)]
    assert all("repeat_info_rule" in codes(b) for b in classify_findings(ten))
    medium = [zap(i, "9", f"http://h/{i}", "medium") for i in range(10)]
    assert all("repeat_info_rule" not in codes(b) for b in classify_findings(medium))


# ---- criterion 20: sca and image twins


def test_c20_twins_link_by_duplicate_of_and_both_stay():
    sca = item(1, "sca", rule="GHSA-1", package="openssl", cve="GHSA-1")
    img = item(2, "image", rule="GHSA-1", package="openssl", cve="GHSA-1")
    other = item(3, "image", rule="GHSA-2", package="openssl", cve="GHSA-2")
    bs, bi, bo = classify_findings([sca, img, other])
    assert bi["duplicate_of"] == sca["id"] and bs["duplicate_of"] is None
    assert "corroborated" in codes(bs) and "corroborated" in codes(bi)
    assert bo["duplicate_of"] is None and "corroborated" not in codes(bo)


def test_c20_recorded_findings_stay_in_counts_and_sarif():
    doc = copy.deepcopy(RECORDED)
    before = to_sarif(doc)
    classify_document(doc)
    assert len(doc["findings"]) == 672
    assert sum(1 for f in doc["findings"] if f["noise"]["duplicate_of"]) == 2
    assert len(to_sarif(doc)["runs"][0]["results"]) == len(before["runs"][0]["results"])


@pytest.mark.parametrize(("app", "sca"), [("webgoat", 55), ("railsgoat", 159)])
def test_c20_recorded_benchmark_runs_have_every_twin(app: str, sca: int):
    path = Path(__file__).parents[1] / ".tools" / "bench-out" / app / "findings.json"
    if not path.is_file():
        pytest.skip("benchmark scan not recorded on this machine")
    findings = json.loads(path.read_text())["findings"]
    blocks = classify_findings(findings)
    assert sum(f["kind"] == "sca" for f in findings) == sca
    assert sum(1 for b in blocks if b["duplicate_of"]) == sca


# ---- criterion 21: entropy from the parser


def parse_leaks(leaks: list[dict[str, Any]], tmp_path: Path) -> list[Finding]:
    ctx = tool_ctx(tmp_path)
    return gitleaks.parse(json.dumps(leaks), ctx, ctx.redactor)


def leak(entropy: float, secret: str = "abcDEF123456xyz", file: str = "tests/a.py") -> dict:
    return {
        "RuleID": "generic-api-key",
        "File": file,
        "StartLine": 3,
        "Secret": secret,
        "Entropy": entropy,
    }


def classify_parsed(found: list[Finding]) -> list[dict[str, Any]]:
    facts = {f.id: f.noise_facts for f in found if f.noise_facts}
    return classify_findings([f.to_json() for f in found], facts)


@pytest.mark.parametrize(("entropy", "low"), [(2.4, True), (3.7841837, False), (5.22, False)])
def test_c21_low_entropy(entropy: float, low: bool, tmp_path: Path):
    found = parse_leaks([leak(entropy)], tmp_path)
    assert found[0].noise_facts["entropy"] == round(entropy, 2)
    (block,) = classify_parsed(found)
    assert ("low_entropy" in codes(block)) is low


def test_c21_the_recorded_gitleaks_hits_keep_their_entropy(tmp_path: Path):
    ctx = tool_ctx(tmp_path)
    found = gitleaks.parse((FIXTURES / "gitleaks" / "dir.json").read_text(), ctx, ctx.redactor)
    assert {f.noise_facts["entropy"] for f in found} == {3.78, 5.22}
    assert all("low_entropy" not in codes(b) for b in classify_parsed(found))


def test_c21_a_verified_trufflehog_hit_is_confirmed_with_the_verified_signal(tmp_path: Path):
    line = json.dumps(
        {
            "SourceMetadata": {"Data": {"Filesystem": {"file": "cfg.ini", "line": 1}}},
            "DetectorName": "Github",
            "Verified": True,
            "Raw": "ghp_Qm9x2LkP7vTn4WcRb8YdZs3HfJa6EuGo1XiK",
        }
    )
    ctx = tool_ctx(tmp_path, verification=True)
    (f,) = trufflehog.parse(line, ctx, ctx.redactor)
    assert f.state == "confirmed"
    (block,) = classify_parsed([f])
    assert "verified" in codes(block) and block["floor"] == "verified_credential"


# ---- criterion 22: placeholder_value, the value is never kept


@pytest.mark.parametrize(
    ("value", "placeholder"),
    [
        ("AKIAIOSFODNN7EXAMPLE", True),
        ("ghp_Qm9x2LkP7vTn4WcRb8YdZs3HfJa6EuGo1XiK", False),
        ("changeme", True),
        ("<your-token>", True),
        ("aaaaaaaaaaaaaaaa", True),
        ("sk_test_4eC39HqLyjWDarjtT1zdp7dc", True),
        ("postgres://user:changeme@localhost/db", True),
        ("postgres://user:password@localhost/db", False),  # a weak password is not a placeholder
        ("ghp_Qm9test2LkP7vTn4WcRb8YdZs3HfJa6EuGo1", False),  # `test` by chance, real shape
    ],
)
def test_c22_placeholder_values(value: str, placeholder: bool):
    assert facts_of(value)["placeholder"] is placeholder


def test_c22_the_value_is_in_no_fact_block_or_output(tmp_path: Path):
    secret = "ghp_Qm9x2LkP7vTn4WcRb8YdZs3HfJa6EuGo1XiK"
    found = parse_leaks([leak(4.9, secret)], tmp_path)
    blocks = classify_parsed(found)
    dumped = json.dumps([f.to_json() for f in found]) + json.dumps(blocks)
    dumped += json.dumps(found[0].noise_facts)
    assert secret not in dumped and secret[4:20] not in dumped
    assert set(found[0].noise_facts) == {"entropy", "placeholder", "real_format"}


# ---- criterion 23: a test path alone never collapses a secret


def test_c23_test_path_is_weak_alone_and_collapses_with_low_entropy():
    f = item(1, "secret", path="tests/unit/test_x.py", rule="generic-api-key", commit="c")
    (alone,) = classify_findings([f])
    assert codes(alone) == ["test_file"] and alone["hint"] == "needs_review"
    assert alone["signals"][0]["weight"] == 10
    assert alone["signals"][0]["reason"] == "in a test path"
    (low,) = classify_findings([f], {f["id"]: {"entropy": 2.4, "placeholder": False}})
    assert low["hint"] == "likely_noise"


def test_c23_a_placeholder_in_a_test_path_collapses():
    f = item(1, "secret", path="tests/a.py")
    (b,) = classify_findings([f], {f["id"]: facts_of("AKIAIOSFODNN7EXAMPLE")})
    assert "placeholder_value" in codes(b) and b["hint"] == "likely_noise"


# ---- owner decision b: a real-format secret is never collapsed


def test_real_format_secret_is_floor_verified_credential_even_in_tests_and_history():
    value = "ghp_Qm9x2LkP7vTn4WcRb8YdZs3HfJa6EuGo1XiK"
    a = item(1, "secret", path="tests/a.py", commit="c1")
    b = item(2, "secret", path="tests/a.py", commit="c2")
    facts = {a["id"]: facts_of(value), b["id"]: facts_of(value)}
    ba, bb = classify_findings([a, b], facts)
    for block in (ba, bb):
        assert (block["hint"], block["floor"]) == ("likely_real", "real_format_credential")
        assert "real_format" in codes(block)
    # a floor on any of the repeats means no repeat is marked
    assert "history_repeat" not in codes(bb)


def test_real_format_needs_entropy_and_no_placeholder():
    assert facts_of("AKIAIOSFODNN7EXAMPLE")["real_format"] is False
    assert facts_of("AKIAAAAAAAAAAAAAAAAA")["real_format"] is False  # one repeated character
    assert facts_of("AKIAZ3MSJV4WWMEXEUFW")["real_format"] is True


def test_secrets_in_a_log_folder_collapse_but_real_format_ones_do_not():
    plain = item(1, "secret", path="log/development.log", commit=None)
    real = item(2, "secret", path="log/production.log", commit=None)
    b1, b2 = classify_findings([plain, real], {real["id"]: facts_of("AKIAZ3MSJV4WWMEXEUFW")})
    assert b1["hint"] == "likely_noise" and "bundled_file" in codes(b1)
    assert b2["hint"] == "likely_real"


def test_recorded_secrets_collapsed_are_only_history_repeats_and_nothing_real_format():
    secrets = [(f, b) for f, b in recorded_blocks() if f["kind"] == "secret"]
    collapsed = [b for _, b in secrets if b["hint"] == "likely_noise"]
    assert collapsed == []  # no commit time in a recorded run: no repeat is collapsed (AD-133)
    assert not any(b["floor"] for _, b in secrets)


def test_merged_facts_keep_a_real_format_seen_by_either_tool():
    base: dict[str, Any] = {
        "kind": "secret",
        "severity": "medium",
        "state": "needs_validation",
        "title": "t",
        "rule_id": "r",
        "location": {"path": "a", "line": 1, "commit": None},
    }
    a_facts = {"entropy": 3.8, "placeholder": False, "real_format": False}
    b_facts = {"entropy": 4.0, "placeholder": False, "real_format": True}
    a = Finding(id="x", sources=[Source("gitleaks", "r")], noise_facts=a_facts, **base)
    b = Finding(id="x", sources=[Source("trufflehog", "r")], noise_facts=b_facts, **base)
    (m,) = merge.merge_by_id([a, b])
    assert m.noise_facts == {"entropy": 3.8, "placeholder": False, "real_format": True}


# ---- criterion 24: no_fix_available


def test_c24_recorded_47_have_no_fix_and_never_collapse_alone():
    rows = [(f, b) for f, b in recorded_blocks() if f["kind"] in ("sca", "image")]
    nofix = [(f, b) for f, b in rows if "no_fix_available" in codes(b)]
    assert len(nofix) == 47 and len(rows) == 96
    assert all(b["hint"] != "likely_noise" for _, b in nofix)
    weak_alone = classify_findings([item(1, "sca", package="p", fixed_version=None, cve="X")])
    assert weak_alone[0]["hint"] == "needs_review"
    fixed = classify_findings([item(1, "sca", package="p", fixed_version="1.2", cve="X")])
    assert "no_fix_available" not in codes(fixed[0])


# ---- criterion 25: sast and iac path classes are weak


def test_c25_sast_in_tests_is_needs_review():
    sast = [(f, b) for f, b in recorded_blocks() if f["kind"] == "sast"]
    in_tests = [
        (f, b)
        for f, b in sast
        if "tests/" in f["location"]["path"] and ".claude/worktrees/" not in f["location"]["path"]
    ]
    assert in_tests
    assert all(b["hint"] == "needs_review" for _, b in in_tests)
    (b,) = classify_findings([item(1, "sast", path="docs/a.py")])
    assert codes(b) == ["test_file"] and b["signals"][0]["weight"] == 10


# ---- advisory only, for every new signal (owner decision d)


def test_new_signals_never_change_the_gate_sarif_or_state():
    stripped = copy.deepcopy(RECORDED)
    with_noise = copy.deepcopy(RECORDED)
    classify_document(with_noise)
    for fail_on in ("critical", "high", "medium", "low", "never"):
        a, b = gate_verdict(with_noise, fail_on), gate_verdict(stripped, fail_on)
        assert (a.code, a.reason) == (b.code, b.reason)
    sarif = to_sarif(with_noise)
    for result in sarif["runs"][0]["results"]:
        result["properties"].pop("assay/noise")  # the S3 property bag; the rest is equal
    assert json.dumps(sarif, sort_keys=True) == json.dumps(to_sarif(stripped), sort_keys=True)
    assert [(f["state"], f["severity"], f["id"]) for f in with_noise["findings"]] == [
        (f["state"], f["severity"], f["id"]) for f in stripped["findings"]
    ]


def test_recorded_measured_numbers_after_s2():
    doc = copy.deepcopy(RECORDED)
    classify_document(doc)
    assert doc["run"]["noise"]["likely_noise"] == 314
    assert not any(
        f["noise"]["hint"] == "likely_noise"
        and (f["severity"] == "critical" or f["state"] == "confirmed")
        for f in doc["findings"]
    )


# ---- an agent run that adds findings


def test_classify_added_gives_new_findings_a_block_and_leaves_old_runs_alone():
    doc: dict[str, Any] = {"run": {}, "findings": [item(1, "sast", path="a.py")]}
    classify_added(doc)  # not classified before: untouched
    assert "noise" not in doc["findings"][0] and "noise" not in doc["run"]
    classify_document(doc)
    before = copy.deepcopy(doc["findings"][0]["noise"])
    added = item(2, "sast", path="b.py", severity="high", state="confirmed")
    added["poc"] = {"path": "p.sh", "replayed": True}
    doc["findings"].append(added)
    classify_added(doc)
    assert doc["findings"][0]["noise"] == before
    assert doc["findings"][1]["noise"]["floor"] == "poc_replayed"
    assert doc["run"]["noise"]["likely_real"] == 1 and doc["run"]["noise"]["needs_review"] == 1
