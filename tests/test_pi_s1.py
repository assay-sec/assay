"""pr-inline S1 (criteria 1-17): the configurable summary and the trust rule. No network."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.comment_keys import CommentConfig
from assay.comment_policy import Policy, effective
from assay.gate import Baseline
from assay.pr_comment import build, render
from tests.pi_scenario import make
from tests.test_pf_s1 import doc, jf
from tests.test_pf_s2 import BASE_ID, RUN_ID, comment, pair, section

GOLDEN = Path(__file__).parent / "fixtures" / "pr_inline" / "golden_summary.md"


def run_cli(repo: Path, *extra: str, run: bool = True):
    args = ["pr-comment", RUN_ID, "--repo", str(repo), "--baseline", BASE_ID] if run else []
    return CliRunner().invoke(app, [*args, *extra])


def write_yaml(path: Path, text: str) -> Path:
    path.write_text(text)
    return path


def home_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    (home / "config.yaml").write_text(text)
    monkeypatch.setenv("ASSAY_HOME", str(home))


def test_no_comment_key_anywhere_gives_the_bytes_of_today(tmp_path: Path) -> None:
    make(tmp_path)
    res = run_cli(tmp_path)
    assert res.exit_code == 0
    assert res.output == GOLDEN.read_text()


def test_mode_never_writes_nothing_and_exits_0(tmp_path: Path) -> None:
    make(tmp_path)
    out = tmp_path / "c.md"
    for extra in (
        ["--mode", "never"],
        ["--comment-config", str(write_yaml(tmp_path / "cc.yaml", "comment:\n  mode: never\n"))],
    ):
        res = run_cli(tmp_path, "--out", str(out), *extra)
        assert res.exit_code == 0
        assert not out.exists()
        assert res.stdout == ""
        assert "comment mode is never: nothing written" in res.stderr


@pytest.mark.parametrize(("code", "full"), [(0, False), (1, True), (3, True)])
def test_on_failure_is_short_when_the_gate_passed(tmp_path: Path, code: int, full: bool) -> None:
    pair(tmp_path, [jf("a")], [jf("a"), jf("b", "low")], exit_code=code)
    res = comment(tmp_path, "--mode", "on-failure")
    lines = res.output.splitlines()
    if full:
        assert len(lines) > 4 and "### New (1)" in res.output
        return
    assert lines == [
        "<!-- assay-pr-comment -->",
        "<!-- assay-quiet -->",
        "## Assay: passed ✅",
        lines[3],
    ]
    assert lines[3].startswith("critical 0 (0), high 1 (0)")


def test_min_severity_filters_the_lists_not_the_counts(tmp_path: Path) -> None:
    now = [jf("a", "low"), jf("b", "low"), jf("c", "low"), jf("d", "high"), jf("e", "low")]
    pair(tmp_path, [jf("e", "low")], now)
    text = comment(tmp_path, "--min-severity", "medium").output
    new = section(text, "New")
    assert "title d" in new and "title a" not in new
    assert "low 4" in text and "Unchanged: 1" in text
    assert "title a" not in text


def test_include_omits_sections_but_keeps_the_head(tmp_path: Path) -> None:
    make(tmp_path)
    full = run_cli(tmp_path).output
    text = run_cli(tmp_path, "--include", "new").output
    assert text.splitlines()[0] == "<!-- assay-pr-comment -->"
    assert "## Assay: failed" in text and "`1 high finding`" in text
    assert "critical 1 (+1)" in text
    for gone in ("### Top risks", "### Coverage gaps", "Suppressed", "### Fixed"):
        assert gone in full or gone == "### Fixed"
        assert gone not in text
    assert "### New (2)" in text


def test_include_value_outside_the_list_is_exit_2_naming_it(tmp_path: Path) -> None:
    make(tmp_path)
    res = run_cli(tmp_path, "--include", "new,bogus")
    assert res.exit_code == 2 and "bogus" in res.stderr


def test_intel_omitted_or_without_link(tmp_path: Path) -> None:
    make(tmp_path)
    off = run_cli(tmp_path, "--include", "new,top").output
    assert "title e" in off and "CVE-2021-23337" not in off
    plain = run_cli(tmp_path, "--no-links").output
    assert "  - CVE-2021-23337: KEV | EPSS 94%" in plain
    assert "](https://" not in plain


def test_only_new_limits_top_risks(tmp_path: Path) -> None:
    pair(tmp_path, [jf("a"), jf("b")], [jf("a"), jf("b"), jf("c")])
    on = json.loads(comment(tmp_path, "--only-new", "--json").output)
    assert [f["title"] for f in on["top"]] == ["title c"]
    text = comment(tmp_path, "--only-new").output  # New has it already: no second list
    assert text.count("title c") == 1 and "Top risks" not in text
    top = section(comment(tmp_path, "--all").output, "Top risks")
    assert "title a" in top and "title b" in top and "title c" not in top


def test_collapse_noise_false_drops_the_details_block_and_include_noise_gates_it() -> None:
    from tests.test_fp_s3 import comment_doc, document

    doc7 = comment_doc(7, 4)
    base = Baseline("run-0", document([]))
    on = render(build("r", doc7, base, 60000, Policy()))
    assert "<summary>7 likely noise</summary>" in on
    off = render(build("r", doc7, base, 60000, Policy(collapse_noise=False)))
    assert "likely noise" not in off and "title" in off  # the findings stay in the normal lists
    gone = render(build("r", doc7, base, 60000, Policy(include=("new", "top"))))
    assert "likely noise" not in gone
    # only_new false widens the block from the new findings to every live one
    old = Baseline("run-0", {**document([]), "findings": comment_doc(3, 0)["findings"]})
    narrow = render(build("r", doc7, old, 60000, Policy()))
    wide = render(build("r", doc7, old, 60000, Policy(only_new=False)))
    assert "<summary>4 likely noise</summary>" in narrow
    assert "<summary>7 likely noise</summary>" in wide


def test_title_and_id(tmp_path: Path) -> None:
    pair(tmp_path, [jf("a")], [jf("a")])
    text = comment(tmp_path, "--title", "Assay (api)", "--id", "api").output.splitlines()
    assert text[0] == "<!-- assay-pr-comment:api -->"
    assert text[1].startswith("## Assay (api): passed")
    assert comment(tmp_path, "--id", "assay").output.splitlines()[0] == "<!-- assay-pr-comment -->"
    for bad in ("[x](http://e)", "hi @bob", "a`b", "", "x" * 61):
        assert comment(tmp_path, "--title", bad).exit_code == 2
    for bad in ("API", "-x", "a b", "x" * 33):
        assert comment(tmp_path, "--id", bad).exit_code == 2


@pytest.mark.parametrize("bad", ["999", "65537"])
def test_max_chars_out_of_range_in_every_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    pair(tmp_path, [jf("a")], [jf("a")])
    msg = "--max-chars must be between 1000 and 65536"
    assert msg in comment(tmp_path, "--max-chars", bad).stderr
    cc = write_yaml(tmp_path / "cc.yaml", f"comment:\n  max_chars: {bad}\n")
    res = comment(tmp_path, "--comment-config", str(cc))
    assert res.exit_code == 2 and msg in res.stderr and "cc.yaml" in res.stderr
    home_config(tmp_path, monkeypatch, f"comment:\n  max_chars: {bad}\n")
    res = comment(tmp_path)
    assert res.exit_code == 2 and msg in res.stderr and "config.yaml" in res.stderr


def test_repository_block_may_only_be_more_verbose(tmp_path: Path) -> None:
    (tmp_path / "assay.yaml").write_text(
        "comment:\n  mode: never\n  min_severity: critical\n  inline: true\n  max_inline: 25\n"
        "  include: [gaps]\n"
    )
    pair(tmp_path, [jf("a")], [jf("a"), jf("b", "low")])
    res = comment(tmp_path)
    assert res.exit_code == 0
    assert res.output.startswith("<!-- assay-pr-comment -->\n## Assay")
    assert "title b" in res.output  # min_severity critical from the repo is ignored
    for key in ("mode", "min_severity", "inline", "max_inline"):
        assert (
            f"repository config: comment.{key} ignored: only the user config, a flag or "
            "--comment-config can set it"
        ) in res.stderr
    assert res.stderr.count("repository config:") == 4  # include [gaps] adds nothing: no warning


def test_repository_lowers_a_trusted_threshold_and_adds_sections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "assay.yaml").write_text("comment:\n  min_severity: low\n  include: [new, gaps]\n")
    home_config(tmp_path, monkeypatch, "comment:\n  min_severity: high\n  include: [new]\n")
    pair(tmp_path, [jf("a")], [jf("a"), jf("b", "low"), jf("c", "medium")])
    res = comment(tmp_path)
    assert "title b" in section(res.output, "New") and "### Coverage gaps" not in res.output
    assert "ignored" not in res.stderr
    p = effective(
        {}, None, CommentConfig(include=["new"]), CommentConfig(include=["gaps"]), warn=print
    )
    assert p.include == ("new", "gaps")


def test_precedence_flag_then_comment_config_then_home_then_repo_then_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = CommentConfig(title="Home", min_severity="high", links=False)
    cc = CommentConfig(title="CC", min_severity="medium")
    repo = CommentConfig(min_severity="low", title="Repo")
    p = effective({"title": "Flag"}, cc, home, repo, warn=lambda _m: None)
    assert (p.title, p.min_severity, p.links) == ("Flag", "low", False)  # repo only lowers
    p = effective({"min_severity": "high"}, cc, home, repo, warn=lambda _m: None)
    assert p.min_severity == "high"  # a flag pins its key
    assert effective({}, None, home, None).title == "Home"
    assert effective({}, cc, home, None).title == "CC"
    assert effective({}, None, None, None) == Policy()


def test_the_comment_never_changes_the_run_or_the_exit_code(tmp_path: Path) -> None:
    make(tmp_path)
    file = tmp_path / ".assay" / "runs" / RUN_ID / "findings.json"
    before = file.read_bytes()
    for extra in (["--mode", "never"], ["--min-severity", "critical"], ["--include", ""]):
        assert run_cli(tmp_path, *extra).exit_code == 0
        assert file.read_bytes() == before
    gate = json.loads(before)["run"]
    assert gate["exit_code"] == 1


@pytest.mark.parametrize(
    "block",
    ["bogus: 1", "mode: sometimes", "inline: yes please", "max_inline: 26", "include: new"],
)
def test_bad_key_or_type_in_any_config_file_is_exit_2_naming_file_and_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, block: str
) -> None:
    pair(tmp_path, [jf("a")], [jf("a")])
    key = block.split(":")[0]
    cc = write_yaml(tmp_path / "cc.yaml", f"comment:\n  {block}\n")
    res = comment(tmp_path, "--comment-config", str(cc))
    assert res.exit_code == 2 and "cc.yaml" in res.stderr and f"comment.{key}" in res.stderr
    (tmp_path / "assay.yaml").write_text(f"comment:\n  {block}\n")
    res = comment(tmp_path)
    assert res.exit_code == 2 and "assay.yaml" in res.stderr and f"comment.{key}" in res.stderr
    (tmp_path / "assay.yaml").unlink()
    home_config(tmp_path, monkeypatch, f"comment:\n  {block}\n")
    res = comment(tmp_path)
    assert res.exit_code == 2 and f"comment.{key}" in res.stderr


def test_text_still_goes_through_mask_and_span_with_any_policy() -> None:
    token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    f = jf("a")
    f["title"] = f"leak {token} @bob [x](http://e) ![i](http://e) #123 `tick`"
    pol = Policy(title="Mine (x)", include=("new", "top"), min_severity="low")
    model = build("r", doc([f]), None, 60000, pol)
    text = render(model)
    assert token not in text and "[REDACTED]" in text
    assert "`leak [REDACTED] @bob [x](http://e) ![i](http://e) #123 'tick'`" in text
    assert "## Mine (x): incomplete" in text


def test_a_hand_edited_severity_cannot_inject_markdown() -> None:
    base = Baseline("b", doc([]))
    model = build("r", doc([jf("a")]), base)
    model["new"][0]["severity"] = "high** [x](http://evil) **"
    text = render(model)
    assert "### New" in text and "**high** [x]" not in text
    assert "- **`high** [x](http://evil) **`** `title a`" in text


def test_cut_to_max_chars_only_cuts_what_is_left() -> None:
    many = [{**jf("a"), "id": f"{i:016x}", "title": "t" * 100} for i in range(60)]
    full = render(build("r", doc(many), Baseline("b", doc([])), 60000))
    cut = build(
        "r", doc(many), Baseline("b", doc([])), 1000, Policy(include=("new", "fixed", "top"))
    )
    assert len(render(cut)) <= 1000 and len(full) > 1000
    assert cut["truncated"] is True
    assert "Coverage gaps" not in render(cut)
