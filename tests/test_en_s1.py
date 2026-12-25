"""exploit-narrative S1 (criteria 1-13): `assay explain-attack` end to end with a fake driver. No
paid model, no network."""

from __future__ import annotations

import json
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import cli_attack
from assay.attack import rules
from assay.attack.run import AttackDeps
from assay.cli import app
from assay.cli_attack import execute
from assay.hunt.driver import DriverFailed
from assay.hunt.run import HuntFlags
from assay.output import validate
from tests.attack_support import (
    GOOD,
    Env,
    attack_deps,
    fid,
    finding,
    narrate_all,
    strip_attack,
)


def run(env: Env, deps: AttackDeps, capsys: Any, **kw: Any) -> tuple[int, str, str]:
    code = execute(str(env.out), env.target, deps, **kw)
    cap = capsys.readouterr()
    return code, cap.out, cap.err


# -- criterion 1: settings first ------------------------------------------------------------------


def test_c1_no_hunt_block_exits_2_and_calls_no_model(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    (env.target / "assay.yaml").write_text("")
    deps = attack_deps(narrate_all())
    code, _, err = run(env, deps, capsys)
    assert code == 2 and "assay: error:" in err and "hunt.driver" in err
    assert deps.made == []


def test_c1_a_refused_driver_exits_2(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    deps = attack_deps(narrate_all())
    code, _, err = run(env, deps, capsys, flags=HuntFlags(driver="codex"))
    assert code == 2 and "attack" in err and deps.made == []


def test_c1_unknown_run_exits_2(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    code = execute("nope", env.target, attack_deps(narrate_all()))
    assert code == 2 and "unknown run" in capsys.readouterr().err


def test_c1_unknown_finding_exits_2(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    code, _, err = run(env, attack_deps(narrate_all()), capsys, ids=("ffff",))
    assert code == 2 and "unknown finding" in err


# -- criterion 2: selection -----------------------------------------------------------------------


def test_c2_twelve_findings_ten_sent_two_lowest_get_budget(tmp_path, capsys):
    sev = ["critical", "high", "medium", "low"]
    env = Env(tmp_path, [finding(n, severity=sev[n % 4]) for n in range(1, 13)])
    code, _, _ = run(env, attack_deps(narrate_all()), capsys)
    assert code == 0
    after = {f["id"]: f for f in env.doc()["findings"]}
    budget = [i for i, f in after.items() if f["attack"].get("reason") == "budget"]
    assert len(budget) == 2
    assert all(after[i]["severity"] == "low" for i in budget)
    assert sum(1 for f in after.values() if f["attack"]["status"] == "unverified") == 10


def test_c2_max_out_of_range_exits_2(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    assert run(env, attack_deps(narrate_all()), capsys, max_n=51)[0] == 2
    assert run(env, attack_deps(narrate_all()), capsys, max_n=0)[0] == 2


def test_c2_rejected_and_suppressed_are_not_selected():
    doc = [
        {"id": "a", "kind": "sast", "severity": "high", "state": "rejected"},
        {"id": "b", "kind": "sast", "severity": "high", "state": "x", "suppression": {"id": "s"}},
        {"id": "c", "kind": "sast", "severity": "low", "state": "x"},
    ]
    chosen = rules.select(doc)
    assert [f["id"] for f in chosen.send] == ["c"] and chosen.skipped_inactive == 2


def test_c2_ties_break_by_id_and_filters_apply():
    doc = [
        {"id": "b", "kind": "sast", "severity": "high", "state": "x"},
        {"id": "a", "kind": "iac", "severity": "high", "state": "x"},
    ]
    assert [f["id"] for f in rules.select(doc).send] == ["a", "b"]
    assert [f["id"] for f in rules.select(doc, kind="iac").send] == ["a"]
    assert [f["id"] for f in rules.select(doc, ids=("b",)).send] == ["b"]


# -- criteria 3, 4: scope -------------------------------------------------------------------------


def test_c3_other_kinds_get_out_of_scope_and_the_secret_is_never_sent(tmp_path, capsys):
    kinds = ["secret", "sca", "supply-chain", "image", "dast"]
    env = Env(
        tmp_path,
        [finding(1)]
        + [finding(n + 2, kind=k, evidence="SECRET-VALUE-XYZ") for n, k in enumerate(kinds)],
    )
    briefs: list[str] = []

    def script(tools: Any, drv: Any) -> None:
        briefs.append(drv.brief)
        narrate_all()(tools, drv)

    code, out, err = run(env, attack_deps(script), capsys)
    assert code == 0
    after = {f["kind"]: f for f in env.doc()["findings"]}
    for k in kinds:
        assert after[k]["attack"] == {
            "v": 1,
            "status": "not_narrated",
            "reason": "out_of_scope_kind",
        }
    assert after["sast"]["attack"]["status"] == "unverified"
    assert "SECRET-VALUE-XYZ" not in briefs[0] + out + err
    assert fid(2) not in briefs[0]  # the secret finding is not in the brief at all


def test_c4_an_sca_finding_shows_its_advisory_and_invents_nothing(tmp_path, capsys):
    env = Env(tmp_path, [finding(1, kind="sca", path="package-lock.json", line=None)])
    doc = env.doc()
    doc["findings"][0]["intel"] = {
        "v": 1,
        "canonical": "CVE-2024-12345",
        "status": "found",
        "as_of": "2026-11-20",
        "links": [],
        "cvss": [],
        "kev": None,
        "epss": None,
        "fixed_in": [],
        "affected_check": "unknown",
    }
    env.out.write_text(json.dumps(doc))
    code, out, _ = run(env, attack_deps(narrate_all()), capsys, kind="sca")
    assert code == 0 and "advisory: CVE-2024-12345" in out
    assert "not narrated" in out and "scenario" not in out
    assert env.doc()["findings"][0]["attack"]["reason"] == "out_of_scope_kind"


# -- criterion 5: no code -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "files,line",
    [({}, 20), ({"app.py": "x\n"}, 20), ({"app.py": "x\n" * 10}, None)],
)
def test_c5_no_readable_code_records_no_code_and_sends_nothing(tmp_path, capsys, files, line):
    env = Env(tmp_path, [finding(1, line=line)], files=files)
    deps = attack_deps(narrate_all())
    code, _, _ = run(env, deps, capsys)
    assert code == 0 and deps.made == []
    assert env.doc()["findings"][0]["attack"] == {
        "v": 1,
        "status": "not_narrated",
        "reason": "no_code",
    }


def test_c5_a_gone_checkout_is_no_code(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    deps = attack_deps(narrate_all())
    code = execute(str(env.out), env.target, deps, source=tmp_path / "missing")
    assert code == 0 and deps.made == []
    assert env.doc()["findings"][0]["attack"]["reason"] == "no_code"


# -- criteria 6, 7, 8: what is stored -------------------------------------------------------------


def test_c6_a_valid_scenario_is_stored_with_the_lines_read(tmp_path, capsys):
    env = Env(tmp_path, [finding(1, line=20)])
    run(env, attack_deps(narrate_all()), capsys)
    block = env.doc()["findings"][0]["attack"]
    assert block["status"] == "unverified" and block["v"] == 1
    assert block["scenario"] == {**GOOD}
    assert block["based_on"] == {"path": "app.py", "start": 5, "end": 35}
    assert block["model"] == "qwen3:8b" and block["driver"] == "openai"
    assert block["at"].endswith("Z")
    validate(env.doc())


def test_c6_the_window_is_clamped_at_the_start(tmp_path, capsys):
    env = Env(tmp_path, [finding(1, line=3)])
    run(env, attack_deps(narrate_all()), capsys)
    assert env.doc()["findings"][0]["attack"]["based_on"] == {
        "path": "app.py",
        "start": 1,
        "end": 18,
    }


def test_c7_not_exploitable_only_annotates(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    before = env.doc()["findings"][0]

    def script(tools: Any, _d: Any) -> None:
        tools.record_no_attack(fid(1), "not_exploitable_from_code")

    code, out, _ = run(env, attack_deps(script), capsys)
    after = env.doc()["findings"][0]
    assert code == 0 and after["attack"]["reason"] == "not_exploitable_from_code"
    assert "not lowered" in out
    for key in ("severity", "state", "noise", "id"):
        assert after[key] == before[key]


def test_c7_a_reason_outside_the_two_is_rejected(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])

    def script(tools: Any, _d: Any) -> None:
        assert "error" in tools.record_no_attack(fid(1), "budget")

    run(env, attack_deps(script), capsys)
    assert env.doc()["findings"][0]["attack"]["reason"] == "invalid_output"


def test_c8_every_reply_rejected_is_invalid_output(tmp_path, capsys):
    env = Env(tmp_path, [finding(1), finding(2)])
    code, _, _ = run(env, attack_deps(narrate_all(example_payload="a\nb")), capsys)
    assert code == 0
    assert {f["attack"]["reason"] for f in env.doc()["findings"]} == {"invalid_output"}


def test_c8_a_failed_driver_exits_1(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])

    def script(_t: Any, _d: Any) -> None:
        raise DriverFailed("boom")

    code, out, _ = run(env, attack_deps(script), capsys)
    assert code == 1 and "stopped: boom" in out
    assert env.doc()["findings"][0]["attack"]["reason"] == "invalid_output"


# -- criterion 9: advisory -------------------------------------------------------------------------


def test_c9_nothing_else_in_the_document_changes(tmp_path, capsys):
    env = Env(tmp_path, [finding(1), finding(2, kind="secret"), finding(3, severity="low")])
    before = env.doc()
    run(env, attack_deps(narrate_all()), capsys)
    after = env.doc()
    assert strip_attack(after) == strip_attack(before)
    assert after["run"]["exit_code"] == before["run"]["exit_code"]
    assert after["coverage"] == before["coverage"]
    assert all("attack" not in f for f in before["findings"])
    assert after["run"]["attack"]["narrated"] == 2


# -- criterion 10: existing narrative ------------------------------------------------------------


def test_c10_an_existing_narrative_is_kept_unless_refreshed(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    run(env, attack_deps(narrate_all()), capsys)
    first = env.doc()["findings"][0]["attack"]
    deps = attack_deps(narrate_all(effect="a different effect"))
    run(env, deps, capsys)
    assert env.doc()["findings"][0]["attack"] == first and deps.made == []
    assert env.doc()["run"]["attack"]["skipped_existing"] == 1
    run(env, attack_deps(narrate_all(effect="a different effect")), capsys, refresh=True)
    assert env.doc()["findings"][0]["attack"]["scenario"]["effect"] == "a different effect"


# -- criteria 11, 12, 13: contract and output ----------------------------------------------------


def test_c11_the_schema_accepts_the_block_and_a_document_without_it(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    validate(env.doc())
    run(env, attack_deps(narrate_all()), capsys)
    validate(env.doc())


def test_c12_json_output_and_the_text_label(tmp_path, capsys):
    env = Env(tmp_path, [finding(1), finding(2, kind="secret")])
    code, out, _ = run(env, attack_deps(narrate_all()), capsys, as_json=True)
    data = json.loads(out)
    assert code == 0 and data["narrated"] == 1 and data["not_narrated"] == 1
    assert data["by_reason"] == {"out_of_scope_kind": 1}
    assert {f["id"] for f in data["findings"]} == {fid(1), fid(2)}


def test_c12_text_output_labels_the_narrative_unverified(tmp_path, capsys):
    env = Env(tmp_path, [finding(1)])
    code, text, _ = run(env, attack_deps(narrate_all()), capsys)
    assert code == 0
    assert "UNVERIFIED (narrated, not reproduced)" in text and "example payload: ; id" in text


def test_c13_the_command_registers_and_exits_with_the_code(tmp_path, monkeypatch):
    env = Env(tmp_path, [finding(1)])
    monkeypatch.setattr(cli_attack, "deps_factory", lambda: attack_deps(narrate_all()))
    result = CliRunner().invoke(app, ["explain-attack", str(env.out), "--repo", str(env.target)])
    assert result.exit_code == 0, result.output
    assert "1 narrated" in result.output
    bad = CliRunner().invoke(app, ["explain-attack", str(env.out), "--max", "99"])
    assert bad.exit_code == 2
