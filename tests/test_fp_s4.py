"""false-positive-reduction S4 (criteria 35-42): the user's marks feed weak per-rule priors and
proposals, never an automatic action. Temp ASSAY_HOME through conftest; no network, Docker or
model."""

from __future__ import annotations

import copy
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import noise_labels, noise_learn
from assay import suppress as sup
from assay.cli import app
from assay.home import assay_home
from assay.hunt.run import gate_verdict
from assay.noise import classify_document, priors
from assay.noise.propose import proposals, render
from tests.test_sup_s1 import names_a_writer
from tests.web_support import RUN_A, document, finding, write_run

CLI = CliRunner()
SRC = Path(__file__).parent.parent / "src" / "assay"
WORKTREE = ".claude/worktrees/w1/src/"


def noisy(n: int, rule: str = "rule.x", **kw: Any) -> dict[str, Any]:
    """A sast finding in a coding agent's worktree: a strong `tooling_copy`, so `likely_noise`."""
    return finding(
        n,
        "medium",
        rule_id=rule,
        sources=[{"tool": "semgrep", "rule_id": rule}],
        location={"path": f"{WORKTREE}f{n}.py", "line": n},
        **kw,
    )


def repo_with(findings: list[dict[str, Any]], tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    doc = document(findings)
    classify_document(doc)
    write_run(repo, RUN_A, doc)
    return repo, doc


def label_cli(repo: Path, *args: str):
    return CLI.invoke(app, ["fp", "label", *args, "--repo", str(repo), "--yes"])


def write_priors(rules: list[dict[str, Any]]) -> Path:
    path = noise_learn.priors_path()
    noise_learn.write_priors({"version": 1, "built": "x", "from": {}, "rules": rules}, path)
    return path


def row(noise: int, real: int, rule: str = "rule.x", tool: str = "semgrep") -> dict[str, Any]:
    return {"tool": tool, "rule_id": rule, "noise": noise, "real": real, "marked": noise + real}


def suppression_entry(rule: str, status: str = "false_positive") -> dict[str, Any]:
    scope = {"rule": rule}
    return {
        "id": sup.scope_id(scope),
        "scope": scope,
        "status": status,
        "reason": "a long enough reason",
        "owner": "me",
        "created": "2026-11-01",
        "until": None,
        "via": "cli",
    }


def write_suppressions(name: str, entries: list[dict[str, Any]]) -> None:
    path = assay_home() / "suppressions" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "repo": "/x", "entries": entries}))


# ---- criteria 35 and 36: assay fp label


def test_c35_label_writes_the_home_file_prints_and_exits_0(tmp_path: Path):
    repo, doc = repo_with([noisy(1)], tmp_path)
    fid = doc["findings"][0]["id"]
    res = label_cli(repo, fid, "noise", "--reason", "agent copy")
    assert res.exit_code == 0 and res.stdout.strip() == f"{fid} noise"
    path = assay_home() / "noise" / "labels.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    (stored,) = json.loads(path.read_text())["labels"]
    assert (stored["id"], stored["label"], stored["reason"]) == (fid, "noise", "agent copy")
    assert (stored["tool"], stored["rule_id"]) == ("semgrep", "rule.x")
    assert not [p for p in repo.rglob("labels*")]  # nothing in the scanned repository


def test_c35_reason_is_optional_bounded_and_clean(tmp_path: Path):
    repo, doc = repo_with([noisy(1)], tmp_path)
    fid = doc["findings"][0]["id"]
    assert label_cli(repo, fid, "real").exit_code == 0
    too_long = label_cli(repo, fid, "real", "--reason", "x" * 501)
    assert too_long.exit_code == 2 and "longer than 500" in too_long.output
    ctl = label_cli(repo, fid, "real", "--reason", "a\x07b")
    assert ctl.exit_code == 2
    assert label_cli(repo, fid, "maybe").exit_code == 2
    assert label_cli(repo, "ffffffffffffffff", "real").exit_code == 2
    assert label_cli(repo, "--remove", fid).exit_code == 0
    assert noise_labels.labels_of(repo) == {}


def test_c36_a_floor_finding_is_never_labelled_noise(tmp_path: Path):
    crit = noisy(2)
    crit["severity"] = "critical"
    repo, doc = repo_with([crit], tmp_path)
    fid = doc["findings"][0]["id"]
    assert doc["findings"][0]["noise"]["floor"] == "critical"
    res = label_cli(repo, fid, "noise")
    assert res.exit_code == 2
    assert "critical findings are never labelled noise: use assay suppress add" in res.output
    assert not (assay_home() / "noise" / "labels.json").exists()
    assert label_cli(repo, fid, "real").exit_code == 0  # real is always allowed


# ---- criterion 37: priors rebuild


def test_c37_a_rule_needs_five_marks(tmp_path: Path):
    repo = tmp_path / "r"
    for n in range(4):
        noise_labels.put(repo, f"{n:016x}", "noise", None, ("semgrep", "rule.x"))
    doc, _ = noise_learn.rebuild()
    assert doc["rules"] == [] and doc["from"] == {"suppressions": 0, "labels": 4}
    noise_labels.put(repo, f"{4:016x}", "real", None, ("semgrep", "rule.x"))
    doc, _ = noise_learn.rebuild()
    assert doc["rules"] == [row(4, 1)]


def test_c37_counts_suppressions_with_false_positive_only_and_labels(tmp_path: Path):
    write_suppressions(
        "a.json", [suppression_entry("r.fp"), suppression_entry("r.acc", "accepted")]
    )
    write_suppressions("b.json", [suppression_entry("r.other")])
    res = CLI.invoke(app, ["fp", "priors", "rebuild", "--json"])
    assert res.exit_code == 0
    out = json.loads(res.stdout)
    assert out["rules"] == [] and out["from"]["suppressions"] == 2  # accepted is not noise
    assert stat.S_IMODE(noise_learn.priors_path().stat().st_mode) == 0o600
    # five false-positive suppressions of one rule over several files
    for i in range(5):
        write_suppressions(f"s{i}.json", [suppression_entry("r.many")])
    doc, _ = noise_learn.rebuild()
    assert {"tool": "*", "rule_id": "r.many", "noise": 5, "real": 0, "marked": 5} in doc["rules"]


def test_c37_a_broken_suppression_file_adds_nothing_and_warns():
    path = assay_home() / "suppressions" / "bad.json"
    path.parent.mkdir(parents=True)
    path.write_text("{nope")
    doc, warnings = noise_learn.rebuild()
    assert doc["rules"] == [] and warnings and "bad.json" in warnings[0]


# ---- criterion 38: nothing from the scanned repository


def test_c38_the_priors_code_names_neither_notes_nor_the_target():
    for name in ("noise/priors.py", "noise_learn.py"):
        text = (SRC / name).read_text().lower()
        assert "notes" not in text and "target" not in text and "repo /" not in text, name


def test_c38_a_hostile_repository_cannot_teach_the_priors(tmp_path: Path):
    repo = tmp_path / "evil"
    (repo / ".assay" / "noise").mkdir(parents=True)
    (repo / ".assay" / "notes.json").write_text(
        json.dumps({"version": 1, "notes": [{"id": "x", "status": "false_positive"}] * 50})
    )
    (repo / ".assay" / "noise" / "priors.json").write_text(
        json.dumps({"version": 1, "rules": [row(50, 0)]})
    )
    (repo / ".assay-ignore").write_text("rule.x\n")
    before = noise_learn.rebuild()[0]["rules"]
    assert before == []
    assert noise_learn.load_priors()[0] == []  # the loader reads the home file only


# ---- criterion 39: the signal, weak, capped, never alone


def classified(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    doc = document(copy.deepcopy(findings))
    classify_document(doc, None, noise_learn.load_priors()[0])
    return doc["findings"]


def test_c39_a_noise_prior_adds_one_weak_signal_with_its_counts():
    write_priors([row(9, 1)])
    plain = finding(1, "medium")
    (out,) = classified([plain])
    (sig,) = out["noise"]["signals"]
    assert (sig["code"], sig["effect"], sig["weight"]) == ("rule_marked_noise", "noise", 10)
    assert sig["reason"] == "you marked 9 of 10 findings of this rule as noise"
    assert out["noise"]["hint"] == "needs_review" and out["noise"]["score"] == 40  # never alone


def test_c39_thresholds_80_percent_noise_and_50_percent_real():
    write_priors([row(7, 3)])  # 70% noise: neither
    assert classified([finding(1, "medium")])[0]["noise"]["signals"] == []
    write_priors([row(5, 5)])  # 50% real
    (out,) = classified([finding(1, "medium")])
    (sig,) = out["noise"]["signals"]
    assert (sig["code"], sig["effect"], sig["weight"]) == ("rule_marked_real", "real", 25)
    assert out["noise"]["hint"] == "needs_review"  # a prior is no evidence of its own
    write_priors([row(8, 2)])  # exactly 80% noise
    assert classified([finding(1, "medium")])[0]["noise"]["signals"]


def test_c39_a_prior_cannot_collapse_alone_and_a_real_prior_blocks_the_collapse():
    write_priors([row(10, 0)])
    weak_only = finding(
        1,
        "medium",
        location={"path": "src/x.py", "line": 1},  # a plain path: no other signal
    )
    assert classified([weak_only])[0]["noise"]["hint"] == "needs_review"
    write_priors([row(2, 8)])
    (out,) = classified([noisy(2)])
    assert out["noise"]["hint"] == "needs_review"  # strong signal + a real prior: not collapsed


def test_c39_a_prior_never_touches_a_floor_finding_or_real_format():
    write_priors([row(10, 0)])
    crit = noisy(1)
    crit["severity"] = "critical"
    confirmed = noisy(2, state="confirmed")
    mal = noisy(3)
    mal["kind"] = "secret"
    for out in classified([crit, confirmed]):
        assert out["noise"]["floor"] and out["noise"]["hint"] == "likely_real"
        assert not [s for s in out["noise"]["signals"] if s["code"] == "rule_marked_noise"]
    doc = document([mal])
    classify_document(
        doc, {mal["id"]: {"real_format": True, "entropy": 4.5}}, noise_learn.load_priors()[0]
    )
    block = doc["findings"][0]["noise"]
    assert block["floor"] == "real_format_credential" and block["hint"] == "likely_real"
    assert "rule_marked_noise" not in {s["code"] for s in block["signals"]}


def test_c39_one_prior_signal_at_most_and_a_star_tool_matches_any_tool():
    write_priors([row(9, 1), row(9, 1, tool="other"), row(9, 1, tool="*")])
    (out,) = classified([finding(1, "medium")])
    assert [s["code"] for s in out["noise"]["signals"]] == ["rule_marked_noise"]
    write_priors([row(9, 1, tool="*", rule="rule.x")])
    assert classified([finding(1, "medium", sources=[{"tool": "zzz", "rule_id": "rule.x"}])])[0][
        "noise"
    ]["signals"]
    write_priors([row(9, 1, tool="trivy")])  # another tool's rule of the same id: no match
    assert classified([finding(1, "medium")])[0]["noise"]["signals"] == []


def test_c39_state_severity_ids_and_the_gate_are_byte_identical_with_priors(tmp_path: Path):
    findings = [noisy(1), noisy(2, "rule.y"), finding(3, "high"), finding(4, "critical")]
    write_priors([row(9, 1), row(9, 1, rule="rule.y")])
    with_priors = document(copy.deepcopy(findings))
    classify_document(with_priors, None, noise_learn.load_priors()[0])
    without = document(copy.deepcopy(findings))
    classify_document(without)
    for fail_on in ("critical", "high", "medium", "low", "never"):
        a, b = gate_verdict(with_priors, fail_on), gate_verdict(without, fail_on)
        assert (a.code, a.reason) == (b.code, b.reason)
    strip = lambda d: [  # noqa: E731
        {k: v for k, v in f.items() if k != "noise"} for f in d["findings"]
    ]
    assert json.dumps(strip(with_priors), sort_keys=True) == json.dumps(
        strip(without), sort_keys=True
    )
    for name in ("gate.py", "runs.py", "moved.py"):
        assert "priors" not in (SRC / name).read_text().lower()


# ---- corrupt, oversized and unknown files fail closed


@pytest.mark.parametrize(
    "blob",
    [
        b"{nope",
        b"[]",
        b'{"version": 2, "rules": []}',
        b'{"version": 1}',
        b"\xff\xfe",
        b"x" * 2_000_000,
    ],
)
def test_a_bad_priors_file_gives_none_and_a_warning(blob: bytes):
    path = noise_learn.priors_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(blob)
    rules, warning = noise_learn.load_priors()
    assert rules == [] and warning and warning.startswith("priors ignored")
    (out,) = classified([finding(1, "medium")])
    assert out["noise"]["signals"] == []


def test_a_bad_row_is_skipped_and_the_size_is_bounded():
    good = row(9, 1)
    bad = [
        {**good, "marked": 3},  # does not add up, and under 5
        {**good, "noise": "9"},
        {**good, "noise": True},
        {"tool": "", "rule_id": "x", "noise": 5, "real": 0, "marked": 5},
        "x",
    ]
    write_priors([good, *bad])
    assert noise_learn.load_priors()[0] == [good]
    many = [row(5, 0, rule=f"r{i}") for i in range(priors.MAX_RULES + 50)]
    write_priors(many)
    assert len(noise_learn.load_priors()[0]) == priors.MAX_RULES


def test_a_scan_warns_once_and_goes_on_with_a_corrupt_priors_file(tmp_path: Path, capsys):
    from assay.scan import load_priors

    path = noise_learn.priors_path()
    path.parent.mkdir(parents=True)
    path.write_text("{")
    rules, warning = load_priors()
    assert rules == [] and "priors ignored" in warning


# ---- criterion 40: show and reset


def test_c40_show_lists_every_rule_and_reset_deletes_after_confirmation(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr("assay.cli_fp._is_tty", lambda: True)
    write_priors([row(9, 1), row(5, 5, rule="rule.z")])
    shown = CLI.invoke(app, ["fp", "priors", "show"])
    assert shown.exit_code == 0
    assert "rule.x" in shown.stdout and "noise 9, real 1, marked 10" in shown.stdout
    assert "rule.z" in shown.stdout and "noise 5, real 5, marked 10" in shown.stdout
    as_json = json.loads(CLI.invoke(app, ["fp", "priors", "show", "--json"]).stdout)
    assert len(as_json["rules"]) == 2
    declined = CLI.invoke(app, ["fp", "priors", "reset"], input="n\n")
    assert declined.exit_code == 0 and noise_learn.priors_path().exists()
    assert CLI.invoke(app, ["fp", "priors", "reset"], input="y\n").exit_code == 0
    assert not noise_learn.priors_path().exists()
    assert classified([finding(1, "medium")])[0]["noise"]["signals"] == []  # next scan: none
    assert CLI.invoke(app, ["fp", "priors", "reset", "--yes"]).stdout.strip() == "no priors"
    assert "no priors" in CLI.invoke(app, ["fp", "priors", "show"]).stdout


def test_c40_without_a_terminal_reset_needs_yes():
    write_priors([row(9, 1)])
    res = CLI.invoke(app, ["fp", "priors", "reset"])  # no input, no tty
    assert res.exit_code == 2 and noise_learn.priors_path().exists()


# ---- criterion 41: propose, never write


def group(n_findings: int, n_labels: int, tmp_path: Path, rule: str = "rule.x"):
    items = [noisy(i, rule) for i in range(1, n_findings + 1)]
    repo, doc = repo_with(items, tmp_path)
    for f in doc["findings"][:n_labels]:
        noise_labels.put(repo, f["id"], "noise", None, ("semgrep", rule))
    return repo, doc


def tree(root: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_c41_five_findings_five_labels_print_the_command_and_write_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo, _ = group(5, 5, tmp_path)

    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("a suppression was written")

    monkeypatch.setattr(sup, "add_entry", boom)
    monkeypatch.setattr(sup, "prepare_add", boom)
    before = (tree(repo), tree(assay_home()))
    res = CLI.invoke(app, ["fp", "propose", "--repo", str(repo)])
    assert res.exit_code == 0, res.output
    # P8 (AD-133): the noise is one path class, so the suppression is scoped to its directory
    assert "assay suppress add --path .claude/worktrees/w1/src/** --status false_positive" in (
        res.stdout.replace("'", "")
    )
    assert "--rule" not in res.stdout.split("assay suppress add")[1]
    assert f"--repo {repo}" in res.stdout or "--repo '" in res.stdout
    assert (tree(repo), tree(assay_home())) == before  # no suppression, label or config
    assert not (assay_home() / "suppressions").exists()
    as_json = json.loads(CLI.invoke(app, ["fp", "propose", "--repo", str(repo), "--json"]).stdout)
    (p,) = as_json["proposals"]
    assert (p["tool"], p["rule_id"], p["path_class"], p["findings"]) == (
        "semgrep",
        "rule.x",
        "tooling copy",
        5,
    )
    assert 10 <= len(p["reason"]) <= 500 and p["also_covers"] == 0
    assert (p["scope"], p["path"], p["also_covers_paths"]) == (
        "path",
        ".claude/worktrees/w1/src/**",
        0,
    )


def test_c41_four_labels_or_four_findings_or_a_real_one_propose_nothing(tmp_path: Path):
    repo, _ = group(5, 4, tmp_path)
    assert "no proposals" in CLI.invoke(app, ["fp", "propose", "--repo", str(repo)]).stdout
    repo2, _ = group(4, 4, tmp_path / "two")
    assert "no proposals" in CLI.invoke(app, ["fp", "propose", "--repo", str(repo2)]).stdout
    # a sixth finding of the rule outside noise: the group of 6 is not all noise
    items = [noisy(i) for i in range(1, 6)] + [finding(9, "medium")]
    repo3, doc = repo_with(items, tmp_path / "three")
    for f in doc["findings"][:5]:
        noise_labels.put(repo3, f["id"], "noise", None, ("semgrep", "rule.x"))
    (p,) = proposals(doc, noise_labels.labels_of(repo3), repo3)  # the group of 5 is still whole
    assert p["findings"] == 5 and p["also_covers"] == 1  # and says what else the rule covers


def test_c41_a_floor_finding_or_a_suppressed_one_never_makes_a_proposal(tmp_path: Path):
    items = [noisy(i) for i in range(1, 6)]
    items[0]["severity"] = "critical"
    repo, doc = repo_with(items, tmp_path)
    for f in doc["findings"]:
        noise_labels.put(repo, f["id"], "noise", None, ("semgrep", "rule.x"))
    assert proposals(doc, noise_labels.labels_of(repo), repo) == []


def test_c41_the_command_is_quoted_for_the_shell(tmp_path: Path):
    import shlex

    items = [noisy(i, "rule; rm -rf x") for i in range(1, 6)]
    for i, f in enumerate(items):  # no shared directory: only the rule is left, with a warning
        f["location"]["path"] = f"d{i}/.claude/worktrees/w/f.py"
    repo, doc = repo_with(items, tmp_path)
    for f in doc["findings"]:
        noise_labels.put(repo, f["id"], "noise", None, ("semgrep", "rule; rm -rf x"))
    (p,) = proposals(doc, noise_labels.labels_of(repo), repo)
    argv = shlex.split(p["command"])
    assert argv[argv.index("--rule") + 1] == "rule; rm -rf x"
    assert argv[:3] == ["assay", "suppress", "add"] and len(argv) == 11
    assert (p["scope"], p["path"]) == ("rule", None)
    assert "WARNING" in render([p]) and "silences the rule everywhere" in render([p])


def test_p8_a_path_scoped_proposal_counts_what_else_the_path_would_silence(tmp_path: Path):
    items = [noisy(i) for i in range(1, 6)]
    other = noisy(9, "rule.other")  # another rule in the same directory
    repo, doc = repo_with([*items, other], tmp_path)
    for f in doc["findings"][:5]:
        noise_labels.put(repo, f["id"], "noise", None, ("semgrep", "rule.x"))
    (p,) = proposals(doc, noise_labels.labels_of(repo), repo)
    assert p["scope"] == "path" and p["also_covers_paths"] == 1
    assert "1 other live finding(s) of this path" in render([p])


def test_c41_no_surface_of_this_feature_can_write_a_suppression():
    # the criterion-9 lint of suppressions: none of these files names a writer
    for name in ("cli_fp.py", "noise_learn.py", "noise/priors.py", "noise/propose.py"):
        assert not names_a_writer(SRC / name), name
    for path in (SRC / "noise").glob("*.py"):
        assert not names_a_writer(path), path.name
    text = (SRC / "cli_fp.py").read_text() + (SRC / "noise" / "propose.py").read_text()
    assert "add_entry" not in text and "subprocess" not in text and "os.system" not in text


# ---- criterion 42: Mark as real wins over every prior


def test_c42_a_real_label_shows_needs_review_or_likely_real_whatever_the_priors(tmp_path: Path):
    write_priors([row(10, 0)])
    repo, _doc = repo_with([noisy(1)], tmp_path)
    doc2 = document([noisy(1)])
    classify_document(doc2, None, noise_learn.load_priors()[0])
    block = doc2["findings"][0]["noise"]
    assert block["hint"] == "likely_noise"
    fid = doc2["findings"][0]["id"]
    assert label_cli(repo, fid, "real").exit_code == 0
    shown = noise_labels.effective(block, noise_labels.labels_of(repo)[fid])
    assert shown["hint"] == "needs_review" and shown["signals"] == block["signals"]
    assert shown["recorded_hint"] == "likely_noise"
    # a second run (same id) shows it the same way
    again = noise_labels.overlay(doc2["findings"], noise_labels.labels_of(repo))
    assert again[0]["noise"]["hint"] == "needs_review"
    # review -> real
    doc3 = document([finding(2, "medium")])
    classify_document(doc3, None, noise_learn.load_priors()[0])
    b3 = doc3["findings"][0]["noise"]
    assert noise_labels.effective(b3, {"label": "real"})["hint"] == "likely_real"
