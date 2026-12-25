"""pr-feedback S2 (criteria 13-28): `assay pr-comment`. Pure file reads; no network, no Docker."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from tests.test_pf_s1 import doc, fid, jf

BASE_ID = "2026-01-01T00-00-00Z"
RUN_ID = "2026-01-02T00-00-00Z"
MARKER = "<!-- assay-pr-comment -->"


def write_run(repo: Path, run_id: str, document: dict[str, Any], **run: Any) -> None:
    folder = repo / ".assay" / "runs" / run_id
    folder.mkdir(parents=True, exist_ok=True)
    document = {**document, "run": {"exit_code": 0, "exit_reason": "gate passed", **run}}
    (folder / "findings.json").write_text(json.dumps(document))


def comment(repo: Path, *extra: str, run: str | None = RUN_ID, base: str | None = BASE_ID):
    args = ["pr-comment", *([run] if run else []), "--repo", str(repo)]
    if base:
        args += ["--baseline", base]
    return CliRunner().invoke(app, [*args, *extra])


def pair(repo: Path, base: list[dict], now: list[dict], **run: Any) -> None:
    write_run(repo, BASE_ID, doc(base))
    write_run(repo, RUN_ID, doc(now), **run)


def section(text: str, title: str) -> str:
    """The lines under `### <title>` up to the next heading or blank line."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"### {title}"))
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if not line.strip() or line.startswith("###"):
            break
        out.append(line)
    return "\n".join(out)


# criterion 13
@pytest.mark.parametrize(("code", "name"), [(0, "passed"), (1, "failed"), (3, "incomplete")])
def test_first_line_is_the_marker_then_the_gate_and_the_recorded_reason(
    tmp_path: Path, code: int, name: str
) -> None:
    pair(tmp_path, [jf("a")], [jf("a")], exit_code=code, exit_reason="the recorded reason")
    res = comment(tmp_path)
    assert res.exit_code == 0
    lines = res.output.splitlines()
    assert lines[0] == MARKER
    assert lines[1].startswith(f"## Assay: {name}")
    assert "the recorded reason" in res.output


# criterion 14
def test_the_comment_says_new_only_when_the_run_has_a_baseline(tmp_path: Path) -> None:
    pair(tmp_path, [jf("a")], [jf("a")], baseline={"id": BASE_ID, "commit": None, "introduced": 0})
    assert f"new-only vs `{BASE_ID}`" in comment(tmp_path).output
    pair(tmp_path, [jf("a")], [jf("a")])
    assert "new-only" not in comment(tmp_path).output


# criterion 15
def test_new_fixed_and_unchanged_against_the_base(tmp_path: Path) -> None:
    pair(tmp_path, [jf("a"), jf("b"), jf("c")], [jf("b"), jf("c"), jf("d")])
    out = comment(tmp_path).output
    assert "### New (1)" in out and "title d" in section(out, "New")
    assert "### Fixed (1)" in out and "title a" in section(out, "Fixed")
    assert "Unchanged: 2" in out
    assert "title b" not in section(out, "New") + section(out, "Fixed")


def test_severity_changes_list_from_and_to_and_leave_the_unchanged_count(tmp_path: Path) -> None:
    pair(
        tmp_path,
        [jf("a", "medium"), jf("b", "high"), jf("c")],
        [jf("a", "high"), jf("b", "low"), jf("c")],
    )
    out = comment(tmp_path).output
    assert "medium -> high" in section(out, "Severity changed")
    assert "high -> low" in section(out, "Severity changed")
    assert "Unchanged: 1" in out


# criterion 16
def test_top_risks_mark_the_introduced_and_never_show_rejected(tmp_path: Path) -> None:
    pair(
        tmp_path,
        [jf("a", "critical")],
        [jf("a", "critical"), jf("b", "high"), jf("c", "critical", "rejected")],
    )
    out = comment(tmp_path).output
    top = section(out, "Top risks").splitlines()
    assert "title a" in top[1] and "(new)" not in top[1]
    assert len(top) == 2 and "title b" in section(out, "New")  # listed once
    assert "title c" not in out
    data = json.loads(comment(tmp_path, "--json").output)
    assert [(f["title"], f["new"]) for f in data["top"]] == [("title a", False), ("title b", True)]


def test_top_risks_hold_at_most_five(tmp_path: Path) -> None:
    pair(tmp_path, [jf(c) for c in "abcdefgh"], [jf(c) for c in "abcdefgh"])
    top = section(comment(tmp_path).output, "Top risks").splitlines()
    assert len(top) == 1 + 5


# criterion 17
def test_coverage_gaps_list_failed_and_skipped_with_a_cap_of_ten(tmp_path: Path) -> None:
    gaps = [
        {"tool": f"t{i:02d}", "kind": "sast", "status": "failed", "reason": f"why{i}"}
        for i in range(12)
    ]
    ran = {"tool": "semgrep", "kind": "sast", "status": "ran", "reason": None}
    skipped = {"tool": "zap", "kind": "dast", "status": "skipped", "reason": "no recipe"}
    write_run(tmp_path, BASE_ID, doc([]))
    write_run(tmp_path, RUN_ID, doc([], [ran, skipped, *gaps]))
    gap = section(comment(tmp_path).output, "Coverage gaps").splitlines()
    assert "`zap skipped: no recipe`" in gap[1]
    assert "`t00 failed: why0`" in gap[2]
    assert gap[-1] == "- +3 more" and len(gap) == 1 + 10 + 1


def test_coverage_section_is_omitted_when_nothing_failed(tmp_path: Path) -> None:
    pair(tmp_path, [], [jf("a")])
    assert "Coverage gaps" not in comment(tmp_path).output


# criterion 18
def test_counts_carry_the_delta_against_the_base(tmp_path: Path) -> None:
    pair(
        tmp_path, [jf("a"), jf("b"), jf("c", "low")], [jf("a"), jf("b"), jf("d"), jf("e", "medium")]
    )
    line = next(ln for ln in comment(tmp_path).output.splitlines() if ln.startswith("critical"))
    assert "high 3 (+1)" in line and "medium 1 (+1)" in line and "low 0 (-1)" in line
    assert "critical 0 (0)" in line


# criterion 19
def test_without_a_baseline_there_is_no_new_fixed_or_unchanged(tmp_path: Path) -> None:
    write_run(tmp_path, RUN_ID, doc([jf("a")]))
    res = comment(tmp_path, base=None)
    assert res.exit_code == 0
    out = res.output
    assert "No baseline given: every finding is listed as current" in out
    assert "### Top risks" in out and "(new)" not in out
    for word in ("### New", "### Fixed", "Unchanged", "Severity changed", "No new findings"):
        assert word not in out


# criterion 20
def test_no_findings_and_no_new_findings(tmp_path: Path) -> None:
    pair(tmp_path, [jf("a")], [])
    assert "No findings" in comment(tmp_path).output
    pair(tmp_path, [jf("a")], [jf("a")])
    out = comment(tmp_path).output
    assert "No new findings" in out and "No findings" not in out.replace("No new findings", "")


# criterion 21
def test_list_caps_and_order(tmp_path: Path) -> None:
    ids = "abcdefghijklmnopqrstuvwxyz"
    now = [jf(c, "low") for c in ids[:20]] + [jf("z", "critical")]
    write_run(tmp_path, BASE_ID, doc([jf(c, "info") for c in "ABCDEFGHIJKL"]))
    write_run(tmp_path, RUN_ID, doc(now))
    out = comment(tmp_path).output
    new = section(out, "New").splitlines()
    assert new[0] == "### New (21)" and "**critical**" in new[1] and "title z" in new[1]
    assert new[-1] == "- +6 more" and len(new) == 1 + 15 + 1
    fixed = section(out, "Fixed").splitlines()
    assert fixed[0] == "### Fixed (12)" and fixed[-1] == "- +2 more" and len(fixed) == 1 + 10 + 1


def test_ties_break_on_title_then_id(tmp_path: Path) -> None:
    same_title = [jf("b"), jf("a")]
    for f in same_title:
        f["title"] = "same"
    pair(tmp_path, [], [*same_title, jf("c")])
    res = json.loads(comment(tmp_path, "--json").output)
    assert [f["id"] for f in res["new"]] == [fid("a"), fid("b"), fid("c")]


# criterion 22
def test_target_text_is_a_neutral_code_span(tmp_path: Path) -> None:
    nasty = "@octocat [click](http://evil) <img src=x onerror=1> `tick` #123\nsecond line"
    f = jf("a")
    f["title"] = nasty
    pair(tmp_path, [], [f])
    out = comment(tmp_path).output
    line = next(ln for ln in out.splitlines() if ln.startswith("- **high**"))
    assert "`@octocat [click](http://evil) <img src=x onerror=1> 'tick' #123 second line`" in line
    assert "\n" not in line


def test_each_field_is_cut_at_120_characters(tmp_path: Path) -> None:
    f = jf("a")
    f["title"] = "x" * 300
    pair(tmp_path, [], [f])
    line = next(ln for ln in comment(tmp_path).output.splitlines() if ln.startswith("- **high**"))
    assert "`" + "x" * 117 + "...`" in line and "x" * 118 not in line


# criterion 23
def test_a_token_in_a_title_is_redacted_everywhere(tmp_path: Path) -> None:
    token = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
    f = jf("a")
    f["title"] = f"leaked {token}"
    pair(tmp_path, [], [f])
    md = comment(tmp_path).output
    js = comment(tmp_path, "--json").output
    outfile = tmp_path / "c.md"
    comment(tmp_path, "--out", str(outfile))
    for text in (md, js, outfile.read_text()):
        assert token not in text and "[REDACTED]" in text


# criterion 24
def test_a_huge_comment_is_cut_by_section_and_keeps_marker_gate_and_counts(tmp_path: Path) -> None:
    many = []
    for i in range(5000):
        f = jf("a")
        f["id"] = f"{i:016x}"
        f["title"] = f"finding number {i} " + "t" * 80
        many.append(f)
    pair(tmp_path, [], many, exit_code=1, exit_reason="gate failed " + "r" * 400)
    out = comment(tmp_path).output
    assert len(out) <= 60_000 and out.startswith(MARKER)
    out = comment(tmp_path, "--max-chars", "1000").output
    assert len(out) <= 1000
    lines = out.splitlines()
    assert lines[0] == MARKER and lines[1].startswith("## Assay: failed")
    assert "high 5000 (+5000)" in out
    assert lines[-1].startswith("Truncated: ") and lines[-1].endswith(
        "omitted; the full result is in findings.json"
    )


def test_sections_are_dropped_in_the_documented_order(tmp_path: Path) -> None:
    def many(prefix: str, severity: str) -> list[dict]:
        out = []
        for i in range(10):
            f = jf("a", severity)
            f["id"], f["title"] = f"{prefix}{i:015x}", f"{prefix} finding {i} " + "t" * 60
            out.append(f)
        return out

    shared = many("0", "medium")
    raised = [{**f, "severity": "high"} for f in shared[:3]]
    write_run(tmp_path, BASE_ID, doc([*many("f", "low"), *shared]))
    write_run(tmp_path, RUN_ID, doc([*many("e", "high"), *shared[3:], *raised]))
    seen: list[str] = []
    for limit in range(6000, 999, -100):
        out = comment(tmp_path, "--max-chars", str(limit)).output
        assert len(out) <= limit
        last = out.splitlines()[-1]
        if last.startswith("Truncated: ") and last not in seen:
            seen.append(last)
    names = [line.split("Truncated: ")[1].split(" omitted")[0] for line in seen]
    assert names[0] == "Fixed"
    assert names[1] == "Fixed, Severity changed"
    assert names[2] == "Fixed, Severity changed, Top risks"
    assert names[3] == "Fixed, Severity changed, Top risks, New"


# criterion 25
@pytest.mark.parametrize("n", ["999", "65537", "0", "-5"])
def test_max_chars_out_of_range_exits_2(tmp_path: Path, n: str) -> None:
    pair(tmp_path, [], [])
    res = comment(tmp_path, "--max-chars", n)
    assert res.exit_code == 2
    assert "--max-chars must be between 1000 and 65536" in res.output


def test_max_chars_bounds_are_accepted(tmp_path: Path) -> None:
    pair(tmp_path, [], [jf("a")])
    assert comment(tmp_path, "--max-chars", "1000").exit_code == 0
    assert comment(tmp_path, "--max-chars", "65536").exit_code == 0


# criterion 26
def test_json_is_the_door_4_model_and_makes_no_network_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_network(*_a: Any, **_k: Any) -> None:
        raise AssertionError("network call")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    pair(tmp_path, [jf("a"), jf("b", "medium")], [jf("b", "high"), jf("c")], exit_code=1,
         exit_reason="why", baseline={"id": BASE_ID, "commit": "abc", "introduced": 1})  # fmt: skip
    res = comment(tmp_path, "--json")
    assert res.exit_code == 0
    model = json.loads(res.output)
    assert {"run", "counts", "delta", "new", "fixed", "changed", "unchanged", "top", "gaps",
            "truncated"} <= set(model)  # fmt: skip
    assert model["run"] == {"id": RUN_ID, "gate": "failed", "reason": "why",
                            "baseline": {"id": BASE_ID, "commit": "abc"}}  # fmt: skip
    assert [f["id"] for f in model["new"]] == [fid("c")]
    assert [f["id"] for f in model["fixed"]] == [fid("a")]
    assert model["changed"][0]["from"] == "medium" and model["changed"][0]["to"] == "high"
    assert model["delta"]["high"] == 1 and model["unchanged"] == 0 and model["truncated"] is False
    assert set(model["new"][0]) == {"id", "severity", "kind", "title", "where"}
    assert MARKER not in res.output


def test_json_without_a_baseline_has_no_delta(tmp_path: Path) -> None:
    write_run(tmp_path, RUN_ID, doc([jf("a")]))
    model = json.loads(comment(tmp_path, "--json", base=None).output)
    assert model["delta"] is None and model["run"]["baseline"] is None and model["new"] == []


# criterion 27
def test_unknown_runs_and_unwritable_out_exit_2_without_a_file(tmp_path: Path) -> None:
    pair(tmp_path, [], [jf("a")])
    assert comment(tmp_path, run="2000-01-01T00-00-00Z").exit_code == 2
    assert comment(tmp_path, base="nope").exit_code == 2
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert comment(tmp_path, base=str(bad)).exit_code == 2
    target = tmp_path / "no-such-dir" / "c.md"
    res = comment(tmp_path, "--out", str(target))
    assert res.exit_code == 2 and not target.exists() and not target.parent.exists()
    blocked = tmp_path / "dir-as-file"
    blocked.mkdir()
    assert comment(tmp_path, "--out", str(blocked)).exit_code == 2
    assert not list(tmp_path.glob(".*.tmp"))


def test_the_latest_run_is_the_default_and_an_empty_repo_exits_2(tmp_path: Path) -> None:
    assert comment(tmp_path, run=None, base=None).exit_code == 2
    pair(tmp_path, [], [jf("a")])
    res = comment(tmp_path, run=None)
    assert res.exit_code == 0 and "title a" in res.output


def test_out_writes_the_markdown_and_prints_nothing(tmp_path: Path) -> None:
    pair(tmp_path, [], [jf("a")])
    target = tmp_path / "c.md"
    res = comment(tmp_path, "--out", str(target))
    assert res.exit_code == 0 and res.output == ""
    assert target.read_text() == comment(tmp_path).output


# criterion 28
def test_same_inputs_give_identical_bytes(tmp_path: Path) -> None:
    pair(tmp_path, [jf("a"), jf("b", "low")], [jf("b"), jf("c")], exit_code=1, exit_reason="r")
    assert comment(tmp_path).output == comment(tmp_path).output
    assert comment(tmp_path, "--json").output == comment(tmp_path, "--json").output
