"""false-positive-reduction S7 (criteria 56-60): the opt-in gate policy, off by default, bounded by
severity, set only in `~/.assay/config.yaml` or on the command line. Fake tools, a temp
`ASSAY_HOME`; no network, Docker or model."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app, run_scan
from assay.config import ScanOptions, UsageError, load_config
from assay.gate import Baseline
from assay.globalconfig import parse_global
from assay.home import assay_home
from assay.model import Finding, Source
from assay.noise import policy
from assay.scan import Deps
from assay.tools.base import ToolRun
from tests.conftest import FakeRunner

WORKTREE = ".claude/worktrees/w1/src/"  # a strong `tooling_copy`: `likely_noise`
CLI = CliRunner()


def noisy(n: int, severity: str = "low", where: str = WORKTREE) -> Finding:
    return Finding(
        f"{n:016x}",
        "sast",
        severity,
        "needs_validation",
        f"finding {n}",
        "rule.x",
        [Source("semgrep", "rule.x")],
        {"path": f"{where}f{n}.py", "line": n},
    )


def real(n: int, severity: str = "low") -> Finding:
    return noisy(n, severity, where="src/")


class Env:
    def __init__(self, tmp_path: Path, findings: list[Finding], repo_yaml: str | None = None):
        self.target = tmp_path / "target"
        self.target.mkdir(exist_ok=True)
        (self.target / "app.js").write_text("1\n")
        if repo_yaml is not None:
            (self.target / "assay.yaml").write_text(repo_yaml)
        self.out = tmp_path / "out" / "findings.json"
        self.findings = findings

    def scan(self, **opt: Any) -> tuple[int, dict[str, Any], str]:
        findings = self.findings

        def fake(_ctx: Any) -> ToolRun:
            return ToolRun("semgrep", ["sast"], findings=list(findings))

        given = {"tools"} | ({"fail_on"} if "fail_on" in opt else set())
        opts = ScanOptions(
            target=str(self.target), out=self.out, tools=["semgrep"], scan=["worktrees"], **opt
        )
        out, err = io.StringIO(), io.StringIO()
        code = run_scan(
            opts,
            given,
            Deps(runner=FakeRunner(), static_tools=[("semgrep", ["sast"], fake)]),
            stdout=out,
            stderr=err,
        )
        return code, json.loads(self.out.read_text()), err.getvalue()


def home_config(text: str) -> None:
    assay_home().mkdir(parents=True, exist_ok=True)
    (assay_home() / "config.yaml").write_text(text)


# -- criterion 56: what the policy leaves out ------------------------------------------------------


def test_c56_three_low_likely_noise_do_not_count_a_medium_does(tmp_path: Path):
    env = Env(tmp_path, [noisy(1), noisy(2), noisy(3)])
    code, doc, _ = env.scan(fail_on="low")
    assert code == 1 and "3 finding(s) at or above low" in doc["run"]["exit_reason"]
    code, doc, _ = env.scan(fail_on="low", noise_gate_ignore_below="medium")
    assert code == 0
    assert doc["run"]["exit_reason"].endswith(" (3 likely_noise ignored below medium)")
    assert [f["noise"]["hint"] for f in doc["findings"]] == ["likely_noise"] * 3  # still listed
    env.findings = [noisy(1), noisy(2), noisy(3), noisy(4, "medium")]
    code, doc, _ = env.scan(fail_on="low", noise_gate_ignore_below="medium")
    assert code == 1  # the medium counts
    assert "1 finding(s) at or above low" in doc["run"]["exit_reason"]
    assert "(3 likely_noise ignored below medium)" in doc["run"]["exit_reason"]


def test_c56_the_home_config_sets_it_and_a_flag_wins(tmp_path: Path):
    home_config("noise:\n  gate_ignore_below: medium\n")
    env = Env(tmp_path, [noisy(1), real(2, "low")])
    code, doc, _ = env.scan(fail_on="low")
    assert code == 1  # the real low finding still counts
    assert "1 finding(s) at or above low" in doc["run"]["exit_reason"]
    assert "(1 likely_noise ignored below medium)" in doc["run"]["exit_reason"]
    assert doc["run"]["noise"]["policy"]["gate_ignore_below"] == "medium"
    code, doc, _ = env.scan(fail_on="low", noise_gate_ignore_below="info")  # nothing below info
    assert "ignored below" not in doc["run"]["exit_reason"]
    assert doc["run"]["noise"]["policy"] == {
        "gate_ignore_below": "info",
        "ignored": 0,
        "ignored_ids": [],
    }


def test_c56_never_high_never_a_floor_never_a_real_format_or_malicious_match():
    def f(severity: str, hint: str = "likely_noise", floor: Any = None, signals: Any = ()):
        return {
            "id": "x",
            "severity": severity,
            "state": "needs_validation",
            "noise": {"hint": hint, "floor": floor, "signals": list(signals)},
        }

    assert policy.ignorable(f("low"), "medium") and policy.ignorable(f("info"), "low")
    assert not policy.ignorable(f("medium"), "medium")  # at the line, not below it
    assert not policy.ignorable(f("high"), "medium") and not policy.ignorable(f("critical"), "info")
    assert not policy.ignorable(f("low", floor="malicious_match"), "medium")
    assert not policy.ignorable(f("low", floor="verified_credential"), "medium")
    assert not policy.ignorable(f("low", hint="needs_review"), "medium")
    assert not policy.ignorable(
        f("low", signals=[{"effect": "real", "code": "corroborated"}]), "low"
    )
    confirmed = {**f("low"), "state": "confirmed"}
    assert not policy.ignorable(confirmed, "medium")
    assert not policy.ignorable(
        {"id": "y", "severity": "low", "state": "needs_validation"}, "medium"
    )


def test_c56_a_likely_noise_high_and_a_critical_still_fail_the_gate(tmp_path: Path):
    env = Env(tmp_path, [noisy(1, "high"), noisy(2, "critical"), noisy(3, "low")])
    code, doc, _ = env.scan(noise_gate_ignore_below="medium")
    assert code == 1
    assert "2 finding(s) at or above high" in doc["run"]["exit_reason"]
    assert doc["run"]["noise"]["policy"]["ignored"] == 0  # the low one never counted at high


# -- criterion 57: off is byte-identical -----------------------------------------------------------


def test_c57_off_the_verdict_is_the_same_with_and_without_noise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import assay.scan as scan_mod

    findings = [noisy(1), noisy(2, "high"), real(3, "medium"), noisy(4, "info")]
    results = []
    for with_noise in (True, False):
        if not with_noise:
            monkeypatch.setattr(scan_mod, "classify_document", lambda *a, **k: None)
        sub = tmp_path / str(with_noise)
        sub.mkdir()
        code, doc, err = Env(sub, findings).scan(fail_on="low")
        results.append((code, doc["run"]["exit_code"], doc["run"]["exit_reason"], err))
    assert results[0] == results[1]
    assert "ignored below" not in results[0][2]


def test_c57_off_run_noise_policy_is_null_and_no_flag_means_off(tmp_path: Path):
    _code, doc, _ = Env(tmp_path, [noisy(1)]).scan(fail_on="low")
    assert doc["run"]["noise"]["policy"] is None
    assert doc["run"]["exit_reason"] == "gate failed: 1 finding(s) at or above low"


def test_c57_the_policy_code_is_reached_only_when_set():
    scan_src = (Path(__file__).parent.parent / "src/assay/scan.py").read_text()
    assert "if policy_below is not None" in scan_src


# -- criterion 58: a repository can never set it ---------------------------------------------------


HOSTILE = "noise:\n  gate_ignore_below: medium\nfail_on: low\n"


def test_c58_a_hostile_repo_config_is_ignored_with_a_warning(tmp_path: Path, capsys):
    env = Env(tmp_path, [noisy(1), noisy(2)], repo_yaml=HOSTILE)
    code, doc, _ = env.scan()
    err = capsys.readouterr().err
    assert (
        "assay.yaml noise.gate_ignore_below ignored: the gate policy is set in "
        "~/.assay/config.yaml or on the command line" in err
    )
    assert code == 1 and doc["run"]["noise"]["policy"] is None
    assert "ignored below" not in doc["run"]["exit_reason"]


def test_c58_load_config_drops_the_key_even_with_other_content(tmp_path: Path, capsys):
    path = tmp_path / "assay.yaml"
    path.write_text("noise:\n  gate_ignore_below: high\n  anything: 1\nfail_on: medium\n")
    cfg = load_config(path)
    assert cfg.fail_on == "medium" and not hasattr(cfg, "noise")
    assert "ignored: the gate policy" in capsys.readouterr().err


def test_c58_a_repo_config_cannot_override_the_home_off_state(tmp_path: Path):
    home_config("fail_on: low\n")  # home has no policy
    env = Env(tmp_path, [noisy(1)], repo_yaml="noise:\n  gate_ignore_below: info\n")
    code, doc, _ = env.scan()
    assert code == 1 and doc["run"]["noise"]["policy"] is None


# -- criterion 59: only medium, low or info --------------------------------------------------------


@pytest.mark.parametrize("value", ["high", "critical", "never", "banana", ""])
def test_c59_a_flag_other_than_medium_low_info_is_exit_2(tmp_path: Path, value: str):
    target = tmp_path / "t"
    target.mkdir()
    res = CLI.invoke(app, ["scan", str(target), "--noise-gate-ignore-below", value])
    assert res.exit_code == 2
    assert "noise.gate_ignore_below accepts medium, low or info" in res.output
    assert not (target / ".assay").exists()  # nothing ran


@pytest.mark.parametrize("value", ["high", "critical", "oops"])
def test_c59_a_home_config_with_another_value_is_refused(value: str):
    with pytest.raises(UsageError) as exc:
        parse_global({"noise": {"gate_ignore_below": value}}, Path("config.yaml"))
    assert "noise.gate_ignore_below accepts medium, low or info" in str(exc.value)


def test_c59_info_is_accepted_and_ignores_nothing(tmp_path: Path):
    home_config("noise:\n  gate_ignore_below: info\n")
    code, doc, _ = Env(tmp_path, [noisy(1, "info")]).scan(fail_on="info")
    assert code == 1 and doc["run"]["noise"]["policy"]["ignored"] == 0


# -- criterion 60: never silent, baseline, re-gate -------------------------------------------------


def test_c60_the_ignored_findings_are_listed_in_the_run_and_the_summary(tmp_path: Path):
    env = Env(tmp_path, [noisy(1), noisy(2), real(3, "high")])
    code, doc, _ = env.scan(noise_gate_ignore_below="medium", fail_on="low")
    policy_block = doc["run"]["noise"]["policy"]
    assert policy_block == {
        "gate_ignore_below": "medium",
        "ignored": 2,
        "ignored_ids": [f"{1:016x}", f"{2:016x}"],
    }
    assert len(doc["findings"]) == 3
    assert code == 1 and "(2 likely_noise ignored below medium)" in doc["run"]["exit_reason"]


def test_c60_baseline_applies_the_same_rule_to_the_introduced_set(tmp_path: Path):
    base_env = (
        Env(tmp_path / "base", [real(9, "low")]) if (tmp_path / "base").mkdir() is None else None
    )
    _c, base_doc, _ = base_env.scan()
    baseline = Baseline("base-run", base_doc)
    env = Env(tmp_path, [real(9, "low"), noisy(1), noisy(2)])
    code, doc, _ = env.scan(fail_on="low", baseline=baseline)
    assert code == 1 and "new-only" in doc["run"]["exit_reason"]  # two new lows count
    code, doc, _ = env.scan(fail_on="low", baseline=baseline, noise_gate_ignore_below="medium")
    assert code == 0
    assert "(2 likely_noise ignored below medium)" in doc["run"]["exit_reason"]
    assert doc["run"]["noise"]["policy"]["ignored"] == 2


def test_c60_a_later_regate_keeps_the_policy_and_the_count(tmp_path: Path):
    from assay.hunt.run import gate_verdict

    env = Env(tmp_path, [noisy(1), noisy(2), real(3, "medium")])
    _code, doc, _ = env.scan(noise_gate_ignore_below="medium", fail_on="low")
    verdict = gate_verdict(doc, "low")
    assert verdict.code == 1
    assert verdict.reason.endswith("(2 likely_noise ignored below medium)")
    assert doc["run"]["noise"]["policy"]["ignored"] == 2
    off = json.loads(json.dumps(doc))
    off["run"]["noise"]["policy"] = None
    assert "ignored below" not in gate_verdict(off, "low").reason
    forged = json.loads(json.dumps(doc))
    forged["run"]["noise"]["policy"]["gate_ignore_below"] = "high"  # a hand-edited file
    assert "ignored below" not in gate_verdict(forged, "low").reason


def test_c60_the_findings_json_validates_with_the_policy(tmp_path: Path):
    from assay.output import validate

    _c, doc, _ = Env(tmp_path, [noisy(1)]).scan(noise_gate_ignore_below="medium", fail_on="low")
    validate(doc)


def test_c60_a_hunt_that_reclassifies_keeps_the_recorded_policy():
    from assay.noise import classify_added, classify_document

    doc = {"findings": [{**f.to_json()} for f in [noisy(1)]], "run": {}}
    classify_document(doc)
    policy.record(doc, "medium", {f"{1:016x}"})
    classify_added(doc)
    assert doc["run"]["noise"]["policy"]["ignored"] == 1
