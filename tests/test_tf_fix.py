"""Trial findings 1 and 2: a location is never masked as a key/value secret, and the New and Top
risks lists put a real planted secret before test fixtures."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from assay import pr_comment
from assay.gate import Baseline
from assay.insight.overview import rank_top
from assay.pr_check import build as check_build
from assay.redact import mask_secrets
from tests.test_pc_s1 import fl
from tests.test_pf_s1 import doc

NAMES = [
    "planted_secret.py",
    "secrets.py",
    "token_store.ts",
    "password_reset.rb",
    "auth/credentials.yml",
]


@pytest.mark.parametrize("name", NAMES)
def test_location_line_number_is_never_masked(name: str) -> None:
    assert mask_secrets(f"in `{name}:8`") == f"in `{name}:8`"
    assert mask_secrets(f"{name}:8:3 and {name}:120") == f"{name}:8:3 and {name}:120"


def test_real_secrets_next_to_a_location_stay_masked() -> None:
    text = "secrets.py:8 password: hunter2 token=abc123def api_key: 12345"
    out = mask_secrets(text)
    assert out.startswith("secrets.py:8 ")
    assert "hunter2" not in out and "abc123def" not in out and "12345" not in out
    assert mask_secrets("token: 8") == "token: [REDACTED]"
    assert mask_secrets("secrets.py: hunter2") == "secrets.py: [REDACTED]"
    assert mask_secrets("password=12345") == "password=[REDACTED]"


def _run(items: list[dict]) -> dict:
    return {**doc(items), "run": {"exit_code": 1, "exit_reason": "x"}}


def test_pr_comment_and_check_print_the_line() -> None:
    items = [
        fl(1, path="planted_secret.py", line=8, sev="high"),
        fl(2, path="secrets.py", line=3, sev="medium"),
    ]
    model = pr_comment.build("r", _run(items), Baseline("b", doc([])))
    text = pr_comment.render(model)
    assert "planted_secret.py:8" in text and "secrets.py:3" in text
    assert "[REDACTED]" not in text
    out = json.dumps(check_build(_run(items), Baseline("b", doc([])), blocking=True))
    assert "planted_secret.py" in out and "[REDACTED]" not in out


def _f(i: int, path: str, hint: str, sev: str = "medium", line: int = 1) -> dict:
    f = fl(i, path=path, line=line, sev=sev)
    f["title"] = "Secret: x"
    f["noise"] = {"v": 1, "hint": hint, "score": 0, "signals": []}
    return f


def test_new_order_puts_the_planted_secret_before_test_fixtures() -> None:
    items = [
        _f(1, "tests/test_a.py", "likely_noise", line=5),
        _f(2, "tests/test_a.py", "likely_real", line=258),
        _f(3, "planted_secret.py", "likely_real", line=4),
        _f(4, "src/b.py", "needs_review", line=9),
        _f(5, "src/a.py", "needs_review", line=2),
        _f(6, "z.py", "likely_noise", sev="critical"),
        _f(7, "src/c.py", "likely_real", sev="high"),
    ]
    model = pr_comment.build("r", _run(items), Baseline("b", doc([])))
    order = [5, 6, 2, 1, 4, 3, 0]  # indexes into items
    assert [f["id"] for f in model["new"]] == [items[i]["id"] for i in order]


def test_new_more_count_stays_and_nothing_is_dropped() -> None:
    fixtures = [_f(i, f"tests/t{i}.py", "likely_noise") for i in range(10, 30)]
    planted = _f(1, "planted_secret.py", "likely_real", line=4)
    model = pr_comment.build("r", _run([*fixtures, planted]), Baseline("b", doc([])))
    assert model["new"][0]["id"] == planted["id"]
    assert len(model["new"]) == 15 and model["more"]["new"] == 6


def test_top_risks_prefer_real_and_non_test() -> None:
    items = [
        _f(1, "tests/test_a.py", "likely_noise"),
        _f(2, "tests/test_a.py", "likely_real"),
        _f(3, "planted_secret.py", "likely_real"),
    ]
    assert [f["id"] for f in rank_top(items)] == [items[2]["id"], items[1]["id"], items[0]["id"]]


# -- finding 3: which refs the history scan reads ------------------------------------------------


def _ctx(tmp_path, refs: str = "all", history: bool = True, repo: bool = True):
    from assay.redact import Redactor
    from assay.tools.base import ToolContext
    from tests.conftest import FakeRunner

    return ToolContext(
        tmp_path, repo, history, False, False, FakeRunner(), Redactor(), tmp_path, history_refs=refs
    )


def test_default_history_reads_every_ref(tmp_path) -> None:
    from assay.tools import gitleaks, trufflehog

    c = _ctx(tmp_path)
    assert not any(a.startswith("--log-opts") for a in gitleaks.argv(c, "r.json"))
    assert "--branch" not in trufflehog.argv(c)


def test_head_refs_narrow_both_secret_tools(tmp_path) -> None:
    from assay.tools import gitleaks, trufflehog

    c = _ctx(tmp_path, refs="head")
    assert "--log-opts=HEAD" in gitleaks.argv(c, "r.json")
    t = trufflehog.argv(c)
    assert t[t.index("--branch") + 1] == "HEAD"
    # a current-files scan has no history to narrow
    d = _ctx(tmp_path, refs="head", repo=False)
    assert "--log-opts=HEAD" not in gitleaks.argv(d, "r.json")


def test_history_note_names_the_refs() -> None:
    from assay.tools.base import history_note

    assert history_note("all") == "history: all refs"
    assert history_note("head").startswith("history: HEAD only (--history-refs head")


def test_pr_comment_says_when_history_was_narrowed() -> None:
    narrowed = "history: HEAD only (--history-refs head; other branches and tags are not read)"
    cov = [
        {"tool": "gitleaks", "kind": "secret", "status": "ran", "reason": None,
         "notes": [narrowed]},
        {"tool": "trufflehog", "kind": "secret", "status": "ran", "reason": None,
         "notes": ["history: all refs"]},
    ]  # fmt: skip
    now = {**_run([]), "coverage": cov}
    text = pr_comment.render(pr_comment.build("r", now, Baseline("b", doc([]))))
    line = next(x for x in text.splitlines() if x.startswith("History: HEAD only"))
    assert "`--history-refs head`" in line and "gitleaks" in line and "trufflehog" not in line
    clean = {**_run([]), "coverage": [cov[1]]}
    quiet = pr_comment.render(pr_comment.build("r", clean, Baseline("b", doc([]))))
    assert "History: HEAD only" not in quiet


def test_cli_validates_history_refs(tmp_path) -> None:
    from typer.testing import CliRunner

    from assay.cli import app

    for args, msg in (
        (["--history-refs", "x"], "must be all or head"),
        (["--history-refs", "head", "--no-history"], "drop --no-history"),
    ):
        res = CliRunner().invoke(app, ["scan", str(tmp_path), *args])
        assert res.exit_code == 2, res.output
        assert msg in res.output


# -- finding 4 and 3 in the Action ---------------------------------------------------------------


def test_review_file_without_diff_file_is_exit_2_before_the_scan_naming_both() -> None:
    from tests.test_pi_s3 import run_step

    with tempfile.TemporaryDirectory() as raw:
        proc, calls, out = run_step(Path(raw), "scan", {"ASSAY_REVIEW_FILE": "r.json"})
    assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
    assert "::error::review-file needs diff-file" in proc.stdout


def test_review_file_with_diff_file_still_runs_the_scan() -> None:
    from tests.test_pi_s3 import run_step

    with tempfile.TemporaryDirectory() as raw:
        env = {"ASSAY_REVIEW_FILE": "r.json", "ASSAY_DIFF_FILE": "pr.diff"}
        proc, calls, _ = run_step(Path(raw), "scan", env)
    assert proc.returncode == 0 and len(calls) == 1


def test_history_refs_input_is_validated_and_passed_only_when_head() -> None:
    from tests.test_pi_s3 import run_step

    with tempfile.TemporaryDirectory() as raw:
        proc, calls, out = run_step(Path(raw), "scan", {"ASSAY_HISTORY_REFS": "other"})
        assert proc.returncode == 2 and calls == [] and out == "exit-code=2\n"
        assert "history-refs has an invalid value" in proc.stdout
    with tempfile.TemporaryDirectory() as raw:
        proc, calls, _ = run_step(Path(raw), "scan", {"ASSAY_HISTORY_REFS": "head"})
        assert proc.returncode == 0 and "--history-refs head" in calls[0]
    with tempfile.TemporaryDirectory() as raw:
        proc, calls, _ = run_step(Path(raw), "scan", {"ASSAY_HISTORY_REFS": "all"})
        assert proc.returncode == 0 and "--history-refs" not in calls[0]


def test_the_recipe_fetches_the_remote_tracking_refs_into_the_base_clone() -> None:
    page = (
        Path(__file__).resolve().parent.parent / "docs/integrations/github-actions.md"
    ).read_text()
    start = page.index("name: pr-feedback")
    block = page[start : page.index("```", start)]
    fetch = "'+refs/remotes/origin/*:refs/remotes/origin/*'"
    assert fetch in block
    assert block.index("git clone") < block.index(fetch) < block.index("docker run")


# -- comment-code-first (AD-245): image findings after code and config --------------------------


def _k(i: int, kind: str, sev: str, path: str = "app.py") -> dict:
    f = fl(i, path=path, sev=sev)
    f["title"] = f"t{i}"
    f["kind"] = kind
    return f


def test_new_lists_code_before_image() -> None:
    items = [_k(1, "image", "critical"), _k(2, "sast", "low"), _k(3, "image", "high")]
    model = pr_comment.build("r", _run(items), Baseline("b", doc([])))
    assert [f["id"] for f in model["new"]] == [items[i]["id"] for i in (1, 0, 2)]


def test_top_risks_list_code_before_image() -> None:
    items = [_k(1, "image", "critical"), _k(2, "sast", "medium")]
    model = pr_comment.build("r", _run(items), Baseline("b", doc([])))
    assert [f["id"] for f in model["top"]] == [items[1]["id"], items[0]["id"]]
    assert [f["id"] for f in rank_top(items)] == [items[0]["id"], items[1]["id"]]


def test_code_first_keeps_cap_count_and_totals() -> None:
    images = [_k(i, "image", "high") for i in range(10, 30)]
    sast = _k(1, "sast", "low")
    model = pr_comment.build("r", _run([*images, sast]), Baseline("b", doc([])))
    assert model["new"][0]["id"] == sast["id"]
    assert len(model["new"]) == 15 and model["more"]["new"] == 6
    assert model["counts"]["high"] == 20 and model["counts"]["low"] == 1
