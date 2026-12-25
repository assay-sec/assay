"""pr-inline fix pass (review P1-P10, AD-137): every test here failed before the fix. Real `git`
runs only in temp repositories with a temp HOME; no network, no GitHub."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tracemalloc
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from assay import pr_review
from assay.comment_policy import Policy
from assay.config import UsageError, load_config, read_yaml
from assay.pr_comment import span
from assay.pr_diff import MAX_FILES, DiffError, DiffTooLarge, from_git, parse, parse_bytes
from tests.test_pf_s2 import comment, pair
from tests.test_pi_s2 import fl, run
from tests.test_pi_s3 import SCRIPT, SUMMARY, Post, combined, item, review

ROOT = Path(__file__).resolve().parent.parent
GOOD = "diff --git a/ok.py b/ok.py\n--- a/ok.py\n+++ b/ok.py\n@@ -0,0 +1 @@\n+y\n"


def file_diff(n: int) -> str:
    return "".join(
        f"diff --git a/f{i} b/f{i}\n--- a/f{i}\n+++ b/f{i}\n@@ -1 +1 @@\n-a\n+b\n" for i in range(n)
    )


# ------------------------------------------------------------------------------------------ P1


@pytest.mark.parametrize(
    "target", ['"b/tab\\tname.txt"', '"b/esc\\033x"', "b/del\x7fx", '"b/nl\\nx"', '"b/..\\057x"']
)
def test_p1_a_quoted_unsafe_path_skips_its_file_and_the_comment_survives(
    tmp_path: Path, target: str
) -> None:
    text = f"diff --git a/x b/x\n--- a/x\n+++ {target}\n@@ -0,0 +1 @@\n+x\n{GOOD}"
    res, data = run(tmp_path, [fl(1, "ok.py", 1)], text)
    assert res.exit_code == 0, res.output
    assert [c["path"] for c in data["comments"]] == ["ok.py"]
    assert data["note"].endswith("; 1 file(s) of the diff skipped for an unsafe path")
    assert "1 file(s) of the diff skipped for an unsafe path" in res.output
    assert "## Assay" in res.output and "t1" in res.output


def test_p1_git_quoting_is_decoded_where_it_is_safe() -> None:
    text = (
        'diff --git "a/\\303\\251.py" "b/\\303\\251.py"\n--- "a/\\303\\251.py"\n'
        '+++ "b/\\303\\251.py"\n@@ -0,0 +1 @@\n+x\n'
        'diff --git "a/q\\"uote" "b/q\\"uote"\n--- a/q\n+++ "b/q\\"uote"\n@@ -0,0 +1 @@\n+x\n'
    )
    index = parse_bytes(text.encode())
    assert index.paths() == ['q"uote', "é.py"] and index.unsafe_files == 0


def test_p1_the_skipped_file_hunks_are_still_read_in_step() -> None:
    text = f'--- a/x\n+++ "b/t\\tx"\n@@ -1,2 +1,3 @@\n a\n+b\n c\n{GOOD}'
    index = parse_bytes(text.encode())
    assert index.paths() == ["ok.py"] and index.unsafe_files == 1


@pytest.mark.parametrize("count", [4999, 5000])
def test_p1_files_up_to_the_limit_are_read(count: int) -> None:
    assert len(parse_bytes(file_diff(count).encode()).paths()) == count


def test_p1_one_file_over_the_limit_is_too_large() -> None:
    with pytest.raises(DiffTooLarge, match="more than 5000 files"):
        parse_bytes(file_diff(MAX_FILES + 1).encode())


def test_p1_bare_header_pairs_count_as_files() -> None:
    pairs = "".join(f"--- a/f{i}\n+++ b/f{i}\n" for i in range(MAX_FILES))
    assert len(parse_bytes(pairs.encode()).paths()) == 0
    with pytest.raises(DiffTooLarge):
        parse_bytes((pairs + "--- a/z\n+++ b/z\n").encode())
    mixed = file_diff(MAX_FILES) + "--- a/z\n+++ b/z\n"
    with pytest.raises(DiffTooLarge):
        parse_bytes(mixed.encode())


def test_p1_a_missing_diff_file_and_a_malformed_diff_stay_exit_2(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "x", 1)])
    res = comment(tmp_path, "--inline", "--diff", str(tmp_path / "nope.diff"), "--review-json",
                  str(tmp_path / "r.json"))  # fmt: skip
    assert res.exit_code == 2 and not (tmp_path / "r.json").exists()
    res, data = run(tmp_path, [fl(1, "x", 1)], "hello world\n")
    assert res.exit_code == 2 and data is None
    assert issubclass(DiffTooLarge, DiffError)


def test_p1_the_workflow_note_does_not_blame_assay_yaml() -> None:
    assert "invalid \\`assay.yaml\\`" not in SCRIPT and "invalid `assay.yaml`" not in SCRIPT
    text = (ROOT / "docs/integrations/github-actions.md").read_text()
    assert "the pull request cannot change the file" not in text
    assert "Inline comments skipped" in text


# ------------------------------------------------------------------------------------------ P2


def test_p2_the_fork_section_does_not_call_shape_validation_a_mitigation() -> None:
    text = (ROOT / "docs/integrations/github-actions.md").read_text()
    assert "validates the two files before it posts" not in text
    assert "The validation is not a mitigation" in text
    assert "job summary only" in text and "spoofable" in text
    assert "### Threat model" in text
    assert "`pull_request_target`" in text and "branch protection" in text
    assert "the workflow file is the pull request's" in text


# ------------------------------------------------------------------------------------------ P3


def test_p3_span_strips_nul_esc_and_other_controls() -> None:
    out = span("t\x00\x1b[31m\x01x\x9f")
    assert not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f]", out)
    assert out == "`t[31mx`"
    assert span("\x00\x1b") == "`-`"
    assert span("a\tb\nc") == "`a b c`"


def test_p3_a_nul_in_a_title_no_longer_makes_the_summary_unpostable(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 1, title="bad\x00title\x1b[31m")])
    out = tmp_path / "c.md"
    res = comment(tmp_path, "--out", str(out))
    assert res.exit_code == 0
    text = out.read_text()
    assert not re.search("[\x00\x1b]", text) and "badtitle" in text
    post = Post(tmp_path / "p")
    post.write("c.md", text)
    proc = post.run(ASSAY_COMMENT_FILE="c.md")
    assert proc.returncode == 0, combined(proc)


def test_p3_post_sh_refuses_control_characters_in_the_bodies(tmp_path: Path) -> None:
    for name, text in (
        ("summary", SUMMARY + "x\x1b[31m\n"),
        ("nul", SUMMARY.replace("body", "a\x00")),
    ):
        sub = tmp_path / name
        post = Post(sub)
        post.write("c.md", text)
        proc = post.run(ASSAY_COMMENT_FILE="c.md")
        assert proc.returncode == 1 and "control character" in combined(proc)
        assert post.calls() == []
    post = Post(tmp_path / "inline")
    bad = item("aaaaaaaaaaaaaaaa", body="<!-- assay-inline:aaaaaaaaaaaaaaaa -->\n`t\\u001b[31m`")
    post.write("r.json", review(bad).replace("\\\\u001b", "\\u001b"))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 1 and "invalid comment file" in combined(proc)
    assert post.calls() == []


# ------------------------------------------------------------------------------------------ P4


def test_p4_a_deeply_nested_head_config_is_exit_2_not_a_traceback(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 1)])
    (tmp_path / "assay.yaml").write_text("comment: " + "[" * 100_000)
    res = comment(tmp_path)
    assert res.exit_code == 2, res.output
    assert "assay.yaml" in res.stderr and "nested too deeply" in res.stderr
    assert not isinstance(res.exception, (RecursionError, MemoryError))


def test_p4_the_shared_loader_catches_recursion_size_and_encoding(tmp_path: Path) -> None:
    deep = tmp_path / "deep.yaml"
    deep.write_text("[" * 4000 + "]" * 4000)  # under the bracket guard: the parser itself gives up
    with pytest.raises(UsageError, match="nested too deeply"):
        read_yaml(deep)
    with pytest.raises(UsageError, match="nested too deeply"):
        load_config(deep)
    big = tmp_path / "big.yaml"
    big.write_text("a: " + "x" * (1024 * 1024 + 1))
    with pytest.raises(UsageError, match="larger than 1024 KiB"):
        read_yaml(big)
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(UsageError, match="not valid UTF-8"):
        read_yaml(bad)
    ok = tmp_path / "ok.yaml"
    ok.write_text("comment:\n  inline: true\n")
    assert read_yaml(ok) == {"comment": {"inline": True}}


def test_p4_the_failure_note_supersedes_an_earlier_comment_for_any_failed_step(
    tmp_path: Path,
) -> None:
    old = {"id": 1, "user": {"login": "github-actions[bot]"},
           "body": "<!-- assay-pr-comment -->\n## Assay: passed\n"}  # fmt: skip
    for code in ("1", "2", "125"):
        sub = tmp_path / code
        post = Post(sub, {"issue_comments": [old]})
        proc = post.run(ASSAY_COMMENT_EXIT=code)
        assert proc.returncode == 0, combined(proc)
        body = post.data()["issue_comments"][0]["body"]
        assert "could not build the comment" in body and "passed" not in body
        assert "assay.yaml" not in body
    sub = tmp_path / "ok"
    post = Post(sub, {"issue_comments": [old]})
    assert post.run(ASSAY_COMMENT_EXIT="0").returncode == 0
    assert post.calls() == [] or all(c["method"] == "GET" for c in post.calls())


# ------------------------------------------------------------------------------------------ P5


def git(repo: Path, *args: str, env: dict[str, str] | None = None) -> None:
    full = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", **(env or {})}
    full.update(GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=full)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "a.txt").write_text("one\n")
    (r / "top.py").write_text("x = 1\n")
    git(r, "add", ".")
    git(r, "commit", "-qm", "base")
    git(r, "checkout", "-qb", "pr")
    (r / "a.txt").write_text("one\ntwo\n")
    (r / "top.py").write_text("x = 2\n")
    git(r, "commit", "-qam", "change")
    return r


@pytest.mark.parametrize(
    "config",
    [
        ["diff.dstPrefix", "DST/"],
        ["diff.srcPrefix", "SRC/"],
        ["diff.noprefix", "true"],
        ["diff.mnemonicPrefix", "true"],
    ],
)
def test_p5_user_diff_prefix_settings_cannot_break_the_mapping(
    repo: Path, config: list[str]
) -> None:
    git(repo, "config", "--global", *config)
    index = from_git(repo, "main")
    assert index.paths() == ["a.txt", "top.py"]
    assert index.accepts("a.txt", 2) and index.accepts("top.py", 1)


# ------------------------------------------------------------------------------------------ P6


def fake_git(tmp: Path, body: str) -> dict[str, str]:
    bindir = tmp / "fakebin"
    bindir.mkdir()
    exe = bindir / "git"
    exe.write_text("#!/bin/sh\n" + body + "\n")
    exe.chmod(0o755)
    return {"PATH": f"{bindir}:{os.environ['PATH']}"}


def test_p6_git_output_is_streamed_and_the_process_is_killed_at_20_mb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fake git never stops writing: only a streaming reader with a cap returns."""
    env = fake_git(tmp_path, "exec yes " + "a" * 78)
    monkeypatch.setenv("PATH", env["PATH"])
    tracemalloc.start()
    with pytest.raises(DiffTooLarge, match="more than 20 MB"):
        from_git(tmp_path, "main")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 60 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB"


def test_p6_a_30_mb_real_git_diff_is_too_large_with_bounded_memory(repo: Path) -> None:
    (repo / "big.txt").write_text("x" * 79 + "\n" * 1)
    with (repo / "big.txt").open("w") as handle:
        for _ in range(380_000):
            handle.write("y" * 79 + "\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "big")
    tracemalloc.start()
    with pytest.raises(DiffTooLarge):
        from_git(repo, "main")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 60 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB for a 30 MB diff"


def test_p6_alternating_hunks_keep_ranges_in_compact_arrays() -> None:
    pairs = 1_000_000
    size = 16 + 4 * pairs

    def lines() -> Iterator[bytes]:
        yield from (b"--- a/x\n", b"+++ b/x\n", b"@@ -1,%d +1,%d @@\n" % (pairs, pairs * 2))
        for _ in range(pairs):
            yield b"+a\n"
            yield b" b\n"

    tracemalloc.start()
    index = parse(lines())
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    added = index.files["x"].added
    assert len(added) == pairs and index.accepts("x", 1) and not index.accepts("x", 2)
    assert len(added.starts) == pairs and added.starts.itemsize == 8
    assert peak < 120 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB for {size / 1e6:.0f} MB"


# ------------------------------------------------------------------------------------------ P7


def test_p7_api_text_is_one_line_without_workflow_commands(tmp_path: Path) -> None:
    post = Post(
        tmp_path,
        {"fail": {"POST pulls/7/comments": "500"},
         "stderr_tail": "\n::add-mask::x\n::error::forged\r\n::set-output name=a::b"},
    )  # fmt: skip
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa")))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == 1
    for line in proc.stdout.splitlines():
        assert line.startswith(("::warning::inline comment", "::error::some inline")), line
    assert "forged" in proc.stdout and "\n::" not in proc.stdout.replace("\n::warning", "").replace(
        "\n::error::some", ""
    )


@pytest.mark.parametrize(("line", "code"), [(10_000_000, 0), (10_000_001, 1), (10**30, 1)])
def test_p7_line_has_an_upper_bound(tmp_path: Path, line: int, code: int) -> None:
    post = Post(tmp_path)
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa", line=line)))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert proc.returncode == code, combined(proc)
    assert bool(post.calls()) == (code == 0)


def test_p7_head_repo_is_compared_case_insensitively(tmp_path: Path) -> None:
    post = Post(tmp_path)
    post.write("c.md", SUMMARY)
    proc = post.run(ASSAY_COMMENT_FILE="c.md", ASSAY_HEAD_REPO="O/R", GITHUB_REPOSITORY="o/r")
    assert proc.returncode == 0 and "fork" not in proc.stdout
    assert [c["method"] for c in post.calls()] == ["GET", "POST"]
    fork = Post(tmp_path / "fork")
    fork.write("c.md", SUMMARY)
    proc = fork.run(ASSAY_COMMENT_FILE="c.md", ASSAY_HEAD_REPO="someone/r")
    assert "fork pull request" in proc.stdout and fork.calls() == []


# ------------------------------------------------------------------------------------------ P8


def _group(width: int, pad: int) -> list[dict[str, Any]]:
    lead = fl(1, "a.py", 1, title="T" * 150, rule="R" * 150)
    rest = [fl(i, "p" * (width + (pad if i == 2 else 0)) + f"{i}.py", 5) for i in range(2, 12)]
    return [lead, *rest]


def _full_length(width: int, pad: int) -> int:
    saved = pr_review.BODY_CHARS
    pr_review.BODY_CHARS = 10**9
    try:
        return len(pr_review._body(_group(width, pad), Policy()))
    finally:
        pr_review.BODY_CHARS = saved


def test_p8_body_chars_is_exactly_1500() -> None:
    spot = next((w, p) for w in range(60, 112) for p in range(10) if _full_length(w, p) == 1500)
    width, pad = spot
    kept = pr_review._body(_group(width, pad), Policy())
    assert len(kept) == 1500 and "Also at:" in kept
    longer = _group(width, pad + 1)  # 1501 characters: the last line is cut whole
    assert _full_length(width, pad + 1) == 1501
    assert "Also at:" not in pr_review._body(longer, Policy())
    shorter = _group(width, pad - 1) if pad else _group(width - 1, 9)
    assert len(pr_review._body(shorter, Policy())) == 1499


def test_p8_span_cuts_at_exactly_120_characters() -> None:
    assert span("x" * 120) == f"`{'x' * 120}`"
    cut = span("x" * 121)
    assert cut == f"`{'x' * 117}...`" and len(cut) == 122
    assert span("x" * 300, 50) == f"`{'x' * 47}...`"


def test_p8_del_in_a_diff_path_is_unsafe() -> None:
    text = "--- a/x\n+++ b/de\x7fl.py\n@@ -0,0 +1 @@\n+x\n"
    index = parse_bytes(text.encode())
    assert index.paths() == [] and index.unsafe_files == 1


@pytest.mark.parametrize(("size", "ok"), [(65536, True), (65537, False)])
def test_p8_post_sh_comment_limit_is_exactly_65536(tmp_path: Path, size: int, ok: bool) -> None:
    head = "<!-- assay-pr-comment -->\n"
    text = head + "x" * (size - len(head))
    post = Post(tmp_path)
    post.write("c.md", text)
    proc = post.run(ASSAY_COMMENT_FILE="c.md")
    assert (proc.returncode == 0) == ok, combined(proc)
    if not ok:
        assert "over 65536 characters" in combined(proc) and post.calls() == []


@pytest.mark.parametrize(("size", "ok"), [(65536, True), (65537, False)])
def test_p8_post_sh_inline_body_limit_is_exactly_65536(tmp_path: Path, size: int, ok: bool) -> None:
    head = "<!-- assay-inline:aaaaaaaaaaaaaaaa -->\n"
    post = Post(tmp_path)
    post.write("r.json", review(item("aaaaaaaaaaaaaaaa", body=head + "x" * (size - len(head)))))
    proc = post.run(ASSAY_REVIEW_FILE="r.json")
    assert (proc.returncode == 0) == ok, combined(proc)


def test_p8_from_git_never_runs_an_external_diff_or_textconv_driver(repo: Path) -> None:
    marker = repo.parent / "RAN"
    script = repo.parent / "drv.sh"
    script.write_text(f'#!/bin/sh\necho ran >> {marker}\ncat "$1" 2>/dev/null\n')
    script.chmod(stat.S_IRWXU)
    git(repo, "config", "diff.external", str(script))
    git(repo, "config", "diff.evil.textconv", str(script))
    (repo / ".gitattributes").write_text("*.txt diff=evil\n")
    index = from_git(repo, "main")
    assert not marker.exists(), "a configured diff driver ran"
    assert index.accepts("a.txt", 2)


# ------------------------------------------------------------------------------------- P9, P10


def test_p9_the_cli_doc_example_body_is_the_real_format() -> None:
    f = fl("3f2a9c1d7b5e4a60", "src/app.py", 12, title="SQL built from user input",
           rule="python.sql.injection")  # fmt: skip
    body = pr_review._body([f], Policy())
    doc = (ROOT / "docs/integrations/cli.md").read_text()
    assert f'"body": {json.dumps(body)},' in doc


def test_p10_a_head_key_equal_to_the_effective_value_is_not_warned(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 1)])
    (tmp_path / "assay.yaml").write_text("comment:\n  mode: always\n")
    res = comment(tmp_path)
    assert res.exit_code == 0 and "ignored" not in res.stderr
    (tmp_path / "assay.yaml").write_text("comment:\n  mode: never\n")
    res = comment(tmp_path)
    assert "comment.mode ignored" in res.stderr and "## Assay" in res.output


def test_p10_a_symlinked_head_config_is_followed_like_the_scan_does(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 1)])
    (tmp_path / "real.yaml").write_text("comment:\n  mode: never\n")
    (tmp_path / "assay.yaml").symlink_to("real.yaml")
    res = comment(tmp_path)
    assert res.exit_code == 0 and "comment.mode ignored" in res.stderr
    assert yaml.safe_load((tmp_path / "assay.yaml").read_text()) == {"comment": {"mode": "never"}}
    assert "is followed" in (ROOT / "docs/integrations/github-actions.md").read_text()


def test_p10_an_unwritable_review_json_leaves_no_out_file(tmp_path: Path) -> None:
    pair(tmp_path, [], [fl(1, "app.py", 1)])
    dfile = tmp_path / "pr.diff"
    dfile.write_text(GOOD)
    out = tmp_path / "comment.md"
    res = comment(tmp_path, "--inline", "--diff", str(dfile), "--out", str(out),
                  "--review-json", str(tmp_path / "no-such-dir" / "r.json"))  # fmt: skip
    assert res.exit_code == 2 and "cannot write" in res.stderr
    assert not out.exists()
    assert not list(tmp_path.glob(".*.tmp"))


def test_p10_the_docs_say_to_scan_the_repository_root() -> None:
    text = (ROOT / "docs/integrations/cli.md").read_text()
    assert "scan the repository root" in text and "sub-folder" in text
