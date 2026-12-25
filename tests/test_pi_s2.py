"""pr-inline S2 (criteria 18-38): `--review-json` and the diff reader. Fixtures only, no network."""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from assay.comment_policy import Policy
from assay.pr_diff import MAX_FILES, DiffError, parse_bytes
from assay.pr_review import build_review
from tests.conftest import git
from tests.test_pf_s1 import doc, jf
from tests.test_pf_s2 import comment, pair

TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
SIMPLE = """diff --git a/app.py b/app.py
index 111..222 100644
--- a/app.py
+++ b/app.py
@@ -10,3 +10,4 @@ def f():
 ctx10
 ctx11
+added12
 ctx13
"""
# the added line is NEW line 12: 10, 11 context, 12 added, 13 context
NEW_FILE = (
    "diff --git a/n.py b/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/n.py\n@@ -0,0 +1,120 @@\n"
)
NEW_FILE += "".join(f"+l{i}\n" for i in range(1, 121))


def fl(i: Any, path: str, line: Any, sev: str = "high", kind: str = "sast", rule: Any = "r1", **x):
    f = jf("a", sev, kind=kind)
    f.update({"id": i if isinstance(i, str) else f"{i:016x}", "rule_id": rule, "title": f"t{i}"})
    f["location"] = {"path": path, "line": line}
    f.update(x)
    return f


def run(repo: Path, now: list[dict], diff: str | bytes, *extra: str, base: list | None = None):
    pair(repo, base or [], now)
    dfile = repo / "pr.diff"
    dfile.write_bytes(diff if isinstance(diff, bytes) else diff.encode())
    out = repo / "review.json"
    res = comment(repo, "--inline", "--diff", str(dfile), "--review-json", str(out), *extra)
    data = json.loads(out.read_text()) if out.exists() else None
    return res, data


def accepted(diff: str, path: str, scope: str = "added") -> list[int]:
    idx = parse_bytes(diff.encode())
    return [n for n in range(0, 300) if idx.accepts(path, n, scope)]


# criterion 19
def test_hunk_lines_added_or_added_and_context() -> None:
    assert accepted(SIMPLE, "app.py", "added") == [12]
    assert accepted(SIMPLE, "app.py", "diff") == [10, 11, 12, 13]


def test_hunk_with_a_plus_on_line_11() -> None:
    text = "--- a/x\n+++ b/x\n@@ -10,3 +10,4 @@\n c\n+n\n c\n c\n"
    assert accepted(text, "x", "added") == [11]
    assert accepted(text, "x", "diff") == [10, 11, 12, 13]


# criteria 18, 20
def test_review_comment_shape_and_identical_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_net(*a: Any, **k: Any) -> None:
        raise AssertionError("network")

    monkeypatch.setattr(socket, "socket", no_net)
    res, first = run(tmp_path, [fl(1, "app.py", 12)], SIMPLE, "--commit-id", "a" * 40)
    assert res.exit_code == 0
    (c,) = first["comments"]
    assert (c["path"], c["line"], c["side"], c["severity"], c["id"]) == (
        "app.py", 12, "RIGHT", "high", f"{1:016x}",
    )  # fmt: skip
    assert c["body"].splitlines()[0] == f"<!-- assay-inline:{1:016x} -->"
    assert list(first) == ["v", "marker", "commit_id", "cap", "comments", "left_out", "note"]
    assert first["marker"] == "<!-- assay-review -->" and first["commit_id"] == "a" * 40
    before = (tmp_path / "review.json").read_bytes()
    run(tmp_path, [fl(1, "app.py", 12)], SIMPLE, "--commit-id", "a" * 40)
    assert (tmp_path / "review.json").read_bytes() == before


def test_base_reads_git_locally(git_repo: Path) -> None:
    subprocess.run(["git", "-C", str(git_repo), "branch", "-M", "main"], check=True)
    subprocess.run(["git", "-C", str(git_repo), "checkout", "-qb", "pr"], check=True)
    (git_repo / "config.ini").write_text("x = 1\ny = 2\n")
    git(git_repo, "commit", "-qam", "pr")
    pair(git_repo, [], [fl(1, "config.ini", 2)])
    out = git_repo / "r.json"
    res = comment(git_repo, "--inline", "--base", "main", "--review-json", str(out))
    assert res.exit_code == 0, res.output
    assert [c["line"] for c in json.loads(out.read_text())["comments"]] == [2]
    bad = comment(git_repo, "--inline", "--base", "nope-ref", "--review-json", str(out))
    assert bad.exit_code == 2
    dash = comment(git_repo, "--inline", "--base", "--output=x", "--review-json", str(out))
    assert dash.exit_code == 2


# criterion 21
def test_finding_outside_the_hunk_and_in_a_deleted_file(tmp_path: Path) -> None:
    deleted = (
        "diff --git a/old.py b/old.py\ndeleted file mode 100644\n--- a/old.py\n+++ /dev/null\n"
    )
    deleted += "@@ -1,2 +0,0 @@\n-a\n-b\n"
    now = [fl(1, "app.py", 40), fl(2, "old.py", 1), fl(3, "app.py", 12)]
    _, data = run(tmp_path, now, SIMPLE + deleted)
    assert [c["id"] for c in data["comments"]] == [f"{3:016x}"]
    assert data["left_out"]["outside_diff"] == 2


# criterion 22
def test_rename_matches_the_new_name_only(tmp_path: Path) -> None:
    text = (
        "diff --git a/old.py b/new.py\nsimilarity index 80%\nrename from old.py\nrename to new.py\n"
        "index 1..2 100644\n--- a/old.py\n+++ b/new.py\n@@ -1 +1,2 @@\n a\n+b\n"
    )
    now = [fl(1, "new.py", 2), fl(2, "old.py", 2)]
    _, data = run(tmp_path, now, text)
    assert [c["path"] for c in data["comments"]] == ["new.py"]
    assert data["left_out"]["outside_diff"] == 1
    pure = "diff --git a/a.py b/b.py\nsimilarity index 100%\nrename from a.py\nrename to b.py\n"
    assert parse_bytes(pure.encode()).paths() == []


# criterion 23
@pytest.mark.parametrize("path", ["/src/app.py", "../app.py", "App.py", "app.py/", "./app.py"])
def test_finding_path_must_be_a_diff_path(tmp_path: Path, path: str) -> None:
    _, data = run(tmp_path, [fl(1, path, 12)], SIMPLE)
    assert data["comments"] == [] and data["left_out"]["outside_diff"] == 1


@pytest.mark.parametrize(
    "target", ["b/../etc/passwd", "/etc/passwd", "b/a/../../x", "b/a//b", "b/ctl\x01", '"b/\\001"']
)
def test_an_unsafe_path_in_a_diff_skips_that_file_and_counts_it(
    tmp_path: Path, target: str
) -> None:
    """P1: one hostile name costs its own file, never the comment (it used to be exit 2)."""
    text = (
        f"diff --git a/x b/x\n--- a/x\n+++ {target}\n@@ -0,0 +1 @@\n+x\n"
        "diff --git a/ok.py b/ok.py\n--- a/ok.py\n+++ b/ok.py\n@@ -0,0 +1 @@\n+y\n"
    )
    res, data = run(tmp_path, [fl(1, "x", 1), fl(2, "ok.py", 1)], text)
    assert res.exit_code == 0, res.output
    assert [c["path"] for c in data["comments"]] == ["ok.py"]
    assert "1 file(s) of the diff skipped for an unsafe path" in data["note"]
    assert "1 file(s) of the diff skipped for an unsafe path" in res.output


# criterion 24
def test_binary_mode_submodule_and_hunkless_files_are_quiet(tmp_path: Path) -> None:
    text = (
        "diff --git a/i.png b/i.png\nindex 1..2 100644\nBinary files a/i.png and b/i.png differ\n"
        "diff --git a/b.bin b/b.bin\nindex 1..2 100644\nGIT binary patch\nliteral 3\n"
        "zcmeAS@N?(o\n\n"
        "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n"
        "diff --git a/sub b/sub\nindex 1..2 160000\n--- a/sub\n+++ b/sub\n@@ -1 +1 @@\n"
        "-Subproject commit aaa\n+Subproject commit bbb\n"
        "diff --git a/empty b/empty\nnew file mode 100644\nindex 0..e69de29\n"
    )
    assert parse_bytes(text.encode()).paths() == []
    _, data = run(tmp_path, [fl(1, "sub", 1)], text)
    assert data["comments"] == [] and data["left_out"]["outside_diff"] == 1


# criterion 25
def test_crlf_no_newline_spaces_and_octal_paths_match_the_lf_diff() -> None:
    lf = (
        'diff --git "a/\\303\\251.py" "b/\\303\\251.py"\n--- "a/\\303\\251.py"\n'
        '+++ "b/\\303\\251.py"\n'
        "@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+a\n\\ No newline at end of file\n"
        "diff --git a/sp ace.py b/sp ace.py\n--- a/sp ace.py\t\n+++ b/sp ace.py\t\n"
        "@@ -1,2 +1,3 @@\n x\n+y\n z\n"
    )
    crlf = lf.replace("\n", "\r\n")
    for text in (lf, crlf):
        idx = parse_bytes(text.encode())
        assert idx.paths() == ["sp ace.py", "é.py"]
        assert idx.accepts("é.py", 1) and not idx.accepts("é.py", 2, "diff")
        assert [n for n in range(1, 6) if idx.accepts("sp ace.py", n)] == [2]


# criterion 26
def test_hunk_counts_omitted_and_new_file() -> None:
    idx = parse_bytes(b"--- a/x\n+++ b/x\n@@ -5 +5 @@\n-a\n+b\n")
    assert [n for n in range(1, 9) if idx.accepts("x", n)] == [5]
    idx = parse_bytes(NEW_FILE.encode())
    assert idx.accepts("n.py", 1) and idx.accepts("n.py", 120) and not idx.accepts("n.py", 121)
    assert not idx.accepts("n.py", 0)


def test_several_hunks_one_line_hunks_and_a_line_with_plus_plus_plus() -> None:
    text = "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n@@ -20,2 +20,3 @@\n c\n+++ evil\n c\n"
    idx = parse_bytes(text.encode())
    assert [n for n in range(1, 30) if idx.accepts("x", n)] == [1, 21]
    assert idx.paths() == ["x"]  # the `+++ evil` content line did not open a file


# criterion 27
def test_too_many_files_and_a_big_diff() -> None:
    many = "".join(
        f"diff --git a/f{i} b/f{i}\n--- a/f{i}\n+++ b/f{i}\n" for i in range(MAX_FILES + 1)
    )
    with pytest.raises(DiffError, match="diff too large"):
        parse_bytes(many.encode())
    body = "@@ -0,0 +1,100 @@\n" + "+x\n" * 100
    big = "".join(
        f"diff --git a/f{i} b/f{i}\n--- /dev/null\n+++ b/f{i}\n{body}" for i in range(4000)
    )
    idx = parse_bytes(big.encode())
    assert len(idx.paths()) == 4000
    assert idx.accepts("f3999", 100) and sum(len(f.added) for f in idx.files.values()) == 4000


def test_a_diff_over_20_mb_skips_the_inline_comments_not_the_summary(tmp_path: Path) -> None:
    res, data = run(tmp_path, [fl(1, "app.py", 12)], b"+" * (20 * 1024 * 1024 + 1))
    assert res.exit_code == 0, res.output
    assert "Inline comments skipped: diff too large: more than 20 MB" in res.output
    assert data["comments"] == [] and data["note"].startswith("Inline comments skipped: ")
    assert "## Assay" in res.output


@pytest.mark.parametrize(
    "bad",
    ["hello world\n", "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n a\n", "--- a/x\n+++ b/x\n@@ nope @@\n",
     "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\ndiff --git a/y b/y\n", "@@ -1 +1 @@\n-a\n+b\n"],
)  # fmt: skip
def test_malformed_diffs_fail_closed(tmp_path: Path, bad: str) -> None:
    res, data = run(tmp_path, [fl(1, "x", 1)], bad)
    assert res.exit_code == 2 and data is None and "diff" in res.stderr.lower()
    assert not (tmp_path / "review.json").exists()


def test_an_empty_diff_is_valid(tmp_path: Path) -> None:
    res, data = run(tmp_path, [fl(1, "app.py", 12)], "")
    assert res.exit_code == 0 and data["left_out"]["outside_diff"] == 1


# criterion 28
def test_only_sast_iac_secret_with_a_line_of_the_target_are_eligible(tmp_path: Path) -> None:
    now = [
        fl(
            1, "app.py", 12, kind="secret", location={"path": "app.py", "line": 12, "commit": "abc"}
        ),
        fl(2, "app.py", 12, kind="dast"),
        fl(3, "app.py", 12, kind="image"),
        fl(4, "app.py", 12, kind="sca"),
        fl(5, "app.py", None),
        fl(6, "app.py", 12, kind="supply-chain"),
        fl(7, "app.py", 12, kind="iac"),
        fl(8, "app.py", 12, kind="secret"),
    ]
    now[0]["location"] = {"path": "app.py", "line": 12, "commit": "abc"}
    _, data = run(tmp_path, now, SIMPLE, "--no-group-by-rule")
    assert sorted(c["id"] for c in data["comments"]) == [f"{7:016x}", f"{8:016x}"]
    assert data["left_out"]["history"] == 1 and data["left_out"]["no_line"] == 5


# criterion 29
def test_noise_suppressed_not_new_and_below_threshold_are_counted(tmp_path: Path) -> None:
    noise = fl(1, "app.py", 12, noise={"hint": "likely_noise", "signals": []})
    floor = fl(2, "app.py", 12, noise={"hint": "likely_noise", "floor": True})
    sup = fl(3, "app.py", 12, suppression={"id": "s", "status": "accepted", "reason": "r",
                                            "until": None, "state": "active"})  # fmt: skip
    low = fl(4, "app.py", 12, sev="low")
    old = fl(5, "app.py", 12)
    new = fl(6, "app.py", 12)
    pair(tmp_path, [old], [noise, floor, sup, low, old, new])
    dfile = tmp_path / "d.diff"
    dfile.write_text(SIMPLE)
    out = tmp_path / "r.json"
    comment(tmp_path, "--inline", "--diff", str(dfile), "--review-json", str(out),
            "--no-group-by-rule")  # fmt: skip
    data = json.loads(out.read_text())
    assert sorted(c["id"] for c in data["comments"]) == [f"{2:016x}", f"{6:016x}"]
    left = data["left_out"]
    assert (left["noise"], left["suppressed"], left["below_threshold"], left["not_new"]) == (
        1, 1, 1, 1,
    )  # fmt: skip


# criterion 30
def test_cap_orders_by_severity_path_line_and_counts_the_rest(tmp_path: Path) -> None:
    text = "--- a/app.py\n+++ b/app.py\n@@ -0,0 +1,40 @@\n" + "+x\n" * 40
    now = [fl(i, "app.py", i, sev="critical" if i == 40 else "high", rule=f"r{i}")
           for i in range(1, 41)]  # fmt: skip
    _, data = run(tmp_path, now, text)
    assert len(data["comments"]) == 10 and data["left_out"]["over_cap"] == 30
    assert data["comments"][0]["line"] == 40  # critical first
    assert [c["line"] for c in data["comments"][1:]] == list(range(1, 10))
    res, _ = run(tmp_path, now, text, "--max-inline", "26")
    assert res.exit_code == 2 and "max-inline" in res.stderr
    _, small = run(tmp_path, now, text, "--max-inline", "3")
    assert len(small["comments"]) == 3 and small["cap"] == 3


# criterion 31
def test_group_by_rule_merges_the_same_rule_in_a_file(tmp_path: Path) -> None:
    text = "--- a/app.py\n+++ b/app.py\n@@ -0,0 +1,30 @@\n" + "+x\n" * 30
    now = [fl(i, "app.py", 10 - i, rule="X") for i in range(1, 7)] + [fl(9, "app.py", 20, rule="Y")]
    _, data = run(tmp_path, now, text)
    assert len(data["comments"]) == 2
    grouped = next(c for c in data["comments"] if c["line"] == 4)
    assert len(grouped["also"]) == 5 and grouped["body"].count("`app.py:") == 5
    _, flat = run(tmp_path, now, text, "--no-group-by-rule")
    assert len(flat["comments"]) == 7
    many = [fl(i, "app.py", i, rule="X") for i in range(1, 16)]
    _, big = run(tmp_path, many, text)
    assert "+4 more" in big["comments"][0]["body"] and len(big["comments"][0]["also"]) == 10
    _, one_cap = run(tmp_path, [*many, fl(99, "app.py", 25, rule="Z")], text, "--max-inline", "1")
    assert len(one_cap["comments"]) == 1 and one_cap["left_out"]["over_cap"] == 1


# criteria 32, 33
def test_body_is_one_code_span_per_field_and_masked(tmp_path: Path) -> None:
    title = f"@bob [x](http://e) ![i](http://e) <img src=x> `t` #123 {TOKEN}"
    f = fl(1, "app.py", 12, title=title, rule="r`@x`")
    _, data = run(tmp_path, [f], SIMPLE)
    body = data["comments"][0]["body"]
    assert TOKEN not in json.dumps(data) and "[REDACTED]" in body
    assert "**high** `@bob [x](http://e) ![i](http://e) <img src=x> 't' #123 [REDACTED]`" in body
    assert "Rule: `r'@x'`" in body
    assert "\n[" not in body  # no link line without intel
    long = fl(2, "app.py", 12, title="y" * 5000, rule="r")
    long["title"] = "y" * 5000
    _, cut = run(tmp_path, [long], SIMPLE)
    assert len(cut["comments"][0]["body"]) <= 1500


def test_secret_in_title_is_masked_in_json_and_out_too(tmp_path: Path) -> None:
    f = fl(1, "app.py", 12, title=f"leak {TOKEN}")
    pair(tmp_path, [], [f])
    (tmp_path / "d.diff").write_text(SIMPLE)
    out = tmp_path / "c.md"
    res = comment(tmp_path, "--inline", "--diff", str(tmp_path / "d.diff"), "--review-json",
                  str(tmp_path / "r.json"), "--out", str(out), "--json")  # fmt: skip
    assert res.exit_code == 0
    shown = comment(tmp_path, "--json")
    for text in (out.read_text(), (tmp_path / "r.json").read_text(), shown.output):
        assert TOKEN not in text and "[REDACTED]" in text


def test_intel_line_in_the_body_uses_the_validated_link(tmp_path: Path) -> None:
    f = fl(1, "app.py", 12, intel={
        "v": 1, "status": "found", "as_of": "2026-11-01", "canonical": "CVE-2021-23337",
        "ids": {"cve": ["CVE-2021-23337"]}, "aliases": [], "kev": {"listed": True},
        "links": [{"id": "CVE-2021-23337", "url": "https://evil.invalid/x"}],
    })  # fmt: skip
    _, data = run(tmp_path, [f], SIMPLE)
    body = data["comments"][0]["body"]
    assert "[CVE-2021-23337](https://nvd.nist.gov/vuln/detail/CVE-2021-23337): KEV" in body
    assert "evil.invalid" not in body
    _, plain = run(tmp_path, [f], SIMPLE, "--no-links")
    assert "\nCVE-2021-23337: KEV" in plain["comments"][0]["body"]


# criterion 34
def test_summary_gets_the_inline_line_with_nonzero_counts(tmp_path: Path) -> None:
    now = [fl(1, "app.py", 12), fl(2, "app.py", 99, rule="o")]
    res, _ = run(tmp_path, now, SIMPLE, "--include", "new")
    assert "Inline: 1 comment(s) on changed lines; not inline: 1 outside the diff" in res.output
    assert "### New (2)" in res.output


# criterion 35
def test_review_json_needs_exactly_one_diff_input_and_writes_no_partial_file(
    tmp_path: Path,
) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 12)])
    out = tmp_path / "r.json"
    (tmp_path / "d.diff").write_text(SIMPLE)
    none = comment(tmp_path, "--review-json", str(out))
    both = comment(tmp_path, "--review-json", str(out), "--diff", str(tmp_path / "d.diff"),
                   "--base", "main")  # fmt: skip
    missing = comment(tmp_path, "--review-json", str(out), "--diff", str(tmp_path / "nope"))
    for res in (none, both, missing):
        assert res.exit_code == 2
    assert not out.exists() and not list(tmp_path.glob(".*.tmp"))


# criterion 36
def test_commit_id_is_validated_and_null_when_missing(tmp_path: Path) -> None:
    _, data = run(tmp_path, [fl(1, "app.py", 12)], SIMPLE)
    assert data["commit_id"] is None
    for bad in ("abc", "A" * 40, "g" * 40, "a" * 65):
        res, _ = run(tmp_path, [fl(1, "app.py", 12)], SIMPLE, "--commit-id", bad)
        assert res.exit_code == 2
    _, ok = run(tmp_path, [fl(1, "app.py", 12)], SIMPLE, "--commit-id", "b" * 64)
    assert ok["commit_id"] == "b" * 64


# criteria 37, 38
def test_inline_off_writes_an_empty_review_and_no_inline_line(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 12)])
    (tmp_path / "d.diff").write_text(SIMPLE)
    out = tmp_path / "r.json"
    res = comment(tmp_path, "--diff", str(tmp_path / "d.diff"), "--review-json", str(out))
    data = json.loads(out.read_text())
    assert data["comments"] == [] and "Inline:" not in res.output
    assert data["marker"] == "<!-- assay-review -->" and data["cap"] == 10


def test_mode_never_writes_no_review_and_on_failure_passed_writes_an_empty_one(
    tmp_path: Path,
) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 12)], exit_code=0)
    (tmp_path / "d.diff").write_text(SIMPLE)
    out = tmp_path / "r.json"
    args = ("--inline", "--diff", str(tmp_path / "d.diff"), "--review-json", str(out))
    assert comment(tmp_path, "--mode", "never", *args).exit_code == 0 and not out.exists()
    res = comment(tmp_path, "--mode", "on-failure", *args)
    assert res.exit_code == 0 and json.loads(out.read_text())["comments"] == []
    assert "Inline:" not in res.output
    pair(tmp_path, [], [fl(1, "app.py", 12)], exit_code=1)
    comment(tmp_path, "--mode", "on-failure", *args)
    assert len(json.loads(out.read_text())["comments"]) == 1


def test_no_baseline_means_nothing_is_new(tmp_path: Path) -> None:
    review = build_review(doc([fl(1, "app.py", 12)]), None, parse_bytes(SIMPLE.encode()), Policy())
    assert review["comments"] == [] and review["left_out"]["not_new"] == 1


def test_gate_and_findings_are_untouched_by_the_review(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 12)], exit_code=1)
    file = tmp_path / ".assay" / "runs" / "2026-01-02T00-00-00Z" / "findings.json"
    before = file.read_bytes()
    (tmp_path / "d.diff").write_text(SIMPLE)
    res = comment(tmp_path, "--inline", "--diff", str(tmp_path / "d.diff"), "--review-json",
                  str(tmp_path / "r.json"), "--max-inline", "1")  # fmt: skip
    assert res.exit_code == 0 and file.read_bytes() == before
