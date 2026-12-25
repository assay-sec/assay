"""pr-inline S5 (criteria 54-55): end to end, from `findings.json` and a recorded diff to the
review file, and from the review file to the posting script. Real `git diff` output is stored in
`tests/fixtures/pr_inline/pr.diff`; the large diffs are generated. No network."""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path
from typing import Any

from tests.pi_scenario import make
from tests.test_pf_s2 import comment, pair
from tests.test_pi_s2 import fl, run
from tests.test_pi_s3 import SHA, Post, writes

FIXTURE = Path(__file__).parent / "fixtures" / "pr_inline" / "pr.diff"
DIFF = FIXTURE.read_bytes()


def ids(data: dict[str, Any]) -> list[str]:
    return [c["id"] for c in data["comments"]]


def targets() -> list[dict[str, Any]]:
    """One finding per case of the recorded diff; the id is the position in this list + 1."""
    spots = [
        ("app.py", 12),  # 1 the changed line of a one-hunk file
        ("app.py", 10),  # 2 an unchanged context line of that hunk
        ("app.py", 25),  # 3 an unchanged line outside every hunk
        ("created.py", 8),  # 4 a new file, last line
        ("deleted.py", 2),  # 5 a finding in a deleted file
        ("renamed.py", 3),  # 6 a pure rename shows no lines
        ("old_name.py", 3),  # 7 the old name of that rename
        ("moved_dst.py", 6),  # 8 a rename with a change: the new name
        ("moved_src.py", 6),  # 9 the old name of that one
        ("blob.bin", 1),  # 10 a binary file
        ("my file.py", 1),  # 11 a path with a space (and a trailing tab in the header)
        ("é.py", 1),  # 12 a path quoted with octal escapes
        ("noeol.txt", 3),  # 13 the line before `\ No newline at end of file`
        ("one.txt", 1),  # 14 a hunk of one line, `@@ -1 +1 @@`
        ("win.txt", 2),  # 15 CRLF content
        ("multi.py", 3),  # 16 first hunk of two
        ("multi.py", 36),  # 17 second hunk of two
        ("multi.py", 20),  # 18 between the hunks
        ("../app.py", 12),  # 19 a path that is not a path of the diff
        ("App.py", 12),  # 20 a different case
    ]
    return [fl(i + 1, path, line, rule=f"rule{i}") for i, (path, line) in enumerate(spots)]


def hex_id(i: int) -> str:
    return f"{i:016x}"


# criterion 54
def test_recorded_git_diff_end_to_end_added_scope(tmp_path: Path) -> None:
    res, data = run(tmp_path, targets(), DIFF, "--max-inline", "25")
    assert res.exit_code == 0, res.output
    # the lines the PR added, by finding number
    assert sorted(int(i, 16) for i in ids(data)) == [1, 4, 8, 11, 12, 13, 14, 15, 16, 17]
    by_id = {c["id"]: (c["path"], c["line"]) for c in data["comments"]}
    assert by_id[hex_id(12)] == ("é.py", 1), "the octal-quoted path is read as the real name"
    assert by_id[hex_id(11)] == ("my file.py", 1)
    assert by_id[hex_id(13)] == ("noeol.txt", 3), "`\\ No newline` is not a line"
    # 2 and 3 unchanged, 5 deleted, 6 7 9 renames, 10 binary, 18 between hunks, 19 20 not diff paths
    assert data["left_out"]["outside_diff"] == 10
    assert data["left_out"]["over_cap"] == 0


def test_recorded_git_diff_end_to_end_diff_scope_accepts_context_only_inside_a_hunk(
    tmp_path: Path,
) -> None:
    res, data = run(tmp_path, targets(), DIFF, "--max-inline", "25", "--inline-scope", "diff")
    assert res.exit_code == 0, res.output
    got = sorted(int(i, 16) for i in ids(data))
    assert 2 in got, "a context line inside the hunk is accepted with scope diff"
    assert 3 not in got, "a line outside every hunk never is"
    assert 5 not in got and 6 not in got and 7 not in got and 9 not in got and 10 not in got
    assert 18 not in got and 19 not in got and 20 not in got
    assert got == [1, 2, 4, 8, 11, 12, 13, 14, 15, 16, 17]


def test_a_finding_in_a_deleted_file_or_on_an_unchanged_line_is_counted_not_commented(
    tmp_path: Path,
) -> None:
    now = [fl(1, "deleted.py", 2), fl(2, "app.py", 25), fl(3, "app.py", 12, rule="other")]
    res, data = run(tmp_path, now, DIFF)
    assert res.exit_code == 0
    assert ids(data) == [hex_id(3)]
    assert data["left_out"]["outside_diff"] == 2
    assert "outside the diff" in data["note"]


def test_the_same_rule_in_one_file_is_one_comment_on_the_lowest_line(tmp_path: Path) -> None:
    now = [fl(1, "multi.py", 36), fl(2, "multi.py", 3)]
    _, data = run(tmp_path, now, DIFF)
    (c,) = data["comments"]
    assert (c["path"], c["line"]) == ("multi.py", 3) and c["also"] == [hex_id(1)]


def test_a_crlf_diff_gives_the_same_review_as_the_lf_diff(tmp_path: Path) -> None:
    lf = tmp_path / "lf"
    crlf = tmp_path / "crlf"
    lf.mkdir()
    crlf.mkdir()
    _, a = run(lf, targets(), DIFF, "--max-inline", "25")
    _, b = run(crlf, targets(), DIFF.replace(b"\n", b"\r\n"), "--max-inline", "25")
    assert a == b and len(a["comments"]) == 10
    assert (lf / "review.json").read_bytes() == (crlf / "review.json").read_bytes()


def test_a_4000_file_diff_is_read_within_limits_end_to_end(tmp_path: Path) -> None:
    parts = []
    for n in range(4000):
        parts.append(
            f"diff --git a/d/f{n}.py b/d/f{n}.py\nnew file mode 100644\n--- /dev/null\n"
            f"+++ b/d/f{n}.py\n@@ -0,0 +1,100 @@\n" + "".join(f"+v{n}_{i}\n" for i in range(100))
        )
    big = "".join(parts).encode()
    assert big.count(b"\n") > 400_000
    now = [fl(1, "d/f3999.py", 50), fl(2, "d/f0.py", 100), fl(3, "d/f0.py", 101, rule="x")]
    pair(tmp_path, [], now)
    dfile = tmp_path / "big.diff"
    dfile.write_bytes(big)
    out = tmp_path / "r.json"
    tracemalloc.start()
    res = comment(tmp_path, "--inline", "--diff", str(dfile), "--review-json", str(out))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text())
    assert ids(data) == [hex_id(2), hex_id(1)], "path order: d/f0.py before d/f3999.py"
    assert data["left_out"]["outside_diff"] == 1
    assert peak < 120 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB for a {len(big) / 1e6:.0f} MB diff"


def test_over_5000_files_or_20_mb_skips_the_inline_part_and_writes_the_summary(
    tmp_path: Path,
) -> None:
    many = "".join(
        f"diff --git a/f{n} b/f{n}\n--- a/f{n}\n+++ b/f{n}\n@@ -1 +1 @@\n-a\n+b\n"
        for n in range(5001)
    )
    res, data = run(tmp_path, [fl(1, "f1", 1)], many)
    assert res.exit_code == 0 and "Inline comments skipped: diff too large" in res.output
    assert data["comments"] == [] and "5000 files" in data["note"]
    sub = tmp_path / "mb"
    sub.mkdir()
    huge = b"--- a/x\n+++ b/x\n@@ -0,0 +1,3 @@\n" + b"+" + b"a" * (21 * 1024 * 1024) + b"\n"
    res, data = run(sub, [fl(1, "x", 1)], huge)
    assert res.exit_code == 0 and "Inline comments skipped: diff too large" in res.output
    assert data["comments"] == [] and "20 MB" in data["note"]


# criterion 55
def test_comment_md_and_review_json_are_identical_bytes_for_the_same_inputs(
    tmp_path: Path,
) -> None:
    outputs = []
    for name in ("one", "two"):
        repo = tmp_path / name
        repo.mkdir()
        make(repo)
        dfile = repo / "pr.diff"
        dfile.write_bytes(DIFF)
        cmd = [
            "--inline", "--diff", str(dfile), "--review-json", str(repo / "review.json"),
            "--out", str(repo / "comment.md"), "--commit-id", SHA, "--inline-min-severity", "low",
        ]  # fmt: skip
        res = comment(repo, *cmd)
        assert res.exit_code == 0, res.output
        outputs.append(((repo / "comment.md").read_bytes(), (repo / "review.json").read_bytes()))
    assert outputs[0] == outputs[1]
    assert outputs[0][0].startswith(b"<!-- assay-pr-comment -->\n")


def test_the_key_order_of_review_json_is_fixed_and_independent_of_the_input_order(
    tmp_path: Path,
) -> None:
    now = targets()
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    run(a, now, DIFF, "--max-inline", "25")
    run(b, list(reversed(now)), DIFF, "--max-inline", "25")
    first = json.loads((a / "review.json").read_text(), object_pairs_hook=list)
    assert [k for k, _ in first] == [
        "v", "marker", "commit_id", "cap", "comments", "left_out", "note",
    ]  # fmt: skip
    comments = dict(first)["comments"]
    assert [k for k, _ in comments[0]] == [
        "id", "path", "line", "side", "severity", "body", "also",
    ]  # fmt: skip
    assert [k for k, _ in dict(first)["left_out"]] == [
        "over_cap", "outside_diff", "not_new", "noise", "suppressed", "below_threshold",
        "no_line", "history",
    ]  # fmt: skip
    assert (a / "review.json").read_bytes() == (b / "review.json").read_bytes()


# limits, then the whole chain into the posting script
def test_the_cap_limits_the_file_and_the_posting_script_accepts_what_pr_comment_wrote(
    tmp_path: Path,
) -> None:
    now = [fl(i + 1, "created.py", (i % 8) + 1, rule=f"r{i}") for i in range(8)]
    now += [fl(100 + i, f"d/n{i}.py", 1, rule=f"s{i}") for i in range(40)]
    diff = DIFF.decode() + "".join(
        f"diff --git a/d/n{i}.py b/d/n{i}.py\nnew file mode 100644\n--- /dev/null\n"
        f"+++ b/d/n{i}.py\n@@ -0,0 +1,2 @@\n+a\n+b\n"
        for i in range(40)
    )
    res, data = run(tmp_path, now, diff, "--max-inline", "25", "--commit-id", SHA)
    assert res.exit_code == 0, res.output
    assert len(data["comments"]) == 25 and data["left_out"]["over_cap"] == 23
    assert data["cap"] == 25
    post = Post(tmp_path / "post")
    post.write("review.json", (tmp_path / "review.json").read_bytes())
    proc = post.run(ASSAY_REVIEW_FILE="review.json", ASSAY_COMMIT_ID="", ASSAY_POST_DELAY="0")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert writes(post) == [("POST", "repos/o/r/pulls/7/comments")] * 25
    posted = [c["body"] for c in post.calls() if c["method"] == "POST"]
    assert {p["commit_id"] for p in posted} == {SHA}
    assert [p["path"] for p in posted] == [c["path"] for c in data["comments"]]
    # a second run changes nothing: every comment is already there
    again = post.run(ASSAY_REVIEW_FILE="review.json", ASSAY_COMMIT_ID="", ASSAY_POST_DELAY="0")
    assert again.returncode == 0 and len(writes(post)) == 25


def test_inline_off_writes_an_empty_review_the_posting_script_accepts(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 12)])
    dfile = tmp_path / "pr.diff"
    dfile.write_bytes(DIFF)
    out = tmp_path / "r.json"
    res = comment(tmp_path, "--diff", str(dfile), "--review-json", str(out))
    assert res.exit_code == 0
    assert json.loads(out.read_text())["comments"] == []
    post = Post(tmp_path / "post")
    post.write("r.json", out.read_bytes())
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 0 and post.calls() == []
