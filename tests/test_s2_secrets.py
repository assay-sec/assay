"""S2: secrets in the history, verified, not duplicated (criteria 17-21)."""

from __future__ import annotations

import json
from pathlib import Path

from assay.config import ScanOptions
from assay.runner import Outcome
from tests.conftest import (
    EMPTY_TRIVY,
    FakeRunner,
    Handler,
    fixture,
    git,
    gitleaks_handler,
    run_cli,
    trivy_handler,
)

COMMIT_A = "959c7dd8224010c6c87bd22ffb25c1c4b0ddb6ac"  # added old.ini in the recorded repo
COMMIT_C = "bcaf09cbde51bb3c90eab62c1590e1991658ae69"
VALUES = [
    "AKIAZ3MSJV4WWMEXEUFW",
    "Xw2pBf8sPq1LmNv7Ty0RcEe4KjHgUi6OaZdYs9Wq",
    "ghp_kwC4ZviwPjzV87GlLisMnBqFTXp1a2WA3kns",
]


def trufflehog_handler(jsonl: str, rc: int = 0, stderr: str = "") -> Handler:
    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "", "trufflehog 3.97.5\n")
        target = argv[2].removeprefix("file://")
        return Outcome(rc, jsonl.replace("__TARGET__", target), stderr)

    return handle


def verified(jsonl: str, detector: str, error: bool = False) -> str:
    """The recorded output with one detector's result marked verified (or errored)."""
    lines = []
    for line in jsonl.splitlines():
        item = json.loads(line)
        if item["DetectorName"] == detector:
            if error:
                item["VerificationError"] = "connection refused"
            else:
                item["Verified"] = True
        lines.append(json.dumps(item))
    return "\n".join(lines) + "\n"


def handlers(th: str | None = None, gl: str | None = None) -> dict[str, Handler]:
    return {
        "trivy": trivy_handler(EMPTY_TRIVY),
        "gitleaks": gitleaks_handler(gl if gl is not None else fixture("gitleaks", "history.json")),
        "trufflehog": trufflehog_handler(
            th if th is not None else fixture("trufflehog", "git.jsonl")
        ),
    }


def scan(target: Path, tmp: Path, runner: FakeRunner, **kw: object) -> tuple[dict, object]:
    out = tmp / "f.json"
    opts = ScanOptions(target=str(target), out=out, tools=["gitleaks", "trufflehog"], **kw)
    result = run_cli(opts, runner)
    return json.loads(out.read_text()), result


def secrets(doc: dict) -> list[dict]:
    return [f for f in doc["findings"] if f["kind"] == "secret"]


def call(runner: FakeRunner, binary: str) -> list[str]:
    return next(
        c for c in runner.calls if c[0] == binary and c[1:2] not in (["--version"], ["version"])
    )


# criterion 17
def test_git_target_scans_history_with_both_tools(git_repo: Path, tmp_path: Path):
    runner = FakeRunner(handlers())
    scan(git_repo, tmp_path, runner)
    assert call(runner, "gitleaks")[1] == "git"
    # AD-273: the history is read through the clean git directory, never the target's own config
    tru = call(runner, "trufflehog")
    assert tru[1] == "git" and tru[2].startswith("file://") and tru[2].endswith("/trufflehog-git")
    assert call(runner, "gitleaks")[2].endswith("/gitleaks-git")


def test_secret_only_in_old_commit_carries_that_commit(git_repo: Path, tmp_path: Path):
    doc, _ = scan(git_repo, tmp_path, FakeRunner(handlers()))
    old = [
        f for f in secrets(doc) if f["location"]["path"] == "old.ini" and f["location"]["line"] == 1
    ]
    assert len(old) == 1
    assert old[0]["location"]["commit"] == COMMIT_A


def test_non_git_target_scans_current_files_and_ledger_says_so(plain_dir: Path, tmp_path: Path):
    runner = FakeRunner(
        handlers(th=fixture("trufflehog", "filesystem.jsonl"), gl=fixture("gitleaks", "dir.json"))
    )
    doc, _ = scan(plain_dir, tmp_path, runner)
    assert call(runner, "gitleaks")[1] == "dir"
    assert call(runner, "trufflehog")[1] == "filesystem"
    for tool in ("gitleaks", "trufflehog"):
        entry = next(c for c in doc["coverage"] if c["tool"] == tool)
        assert "history: not a git repository" in entry["notes"]
    cur = next(f for f in secrets(doc) if f["location"]["path"] == "cur.ini")
    assert cur["location"]["commit"] is None


def test_filesystem_mode_excludes_the_git_directory(plain_dir: Path, tmp_path: Path):
    seen: dict[str, str] = {}

    def th(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "", "trufflehog 3.97.5")
        seen["exclude"] = Path(argv[argv.index("--exclude-paths") + 1]).read_text()
        return Outcome(0, "", "")

    runner = FakeRunner({**handlers(), "trufflehog": th})
    scan(plain_dir, tmp_path, runner)
    assert r"(^|/)\.git/" in seen["exclude"].splitlines()


# criterion 18
def test_no_history_scans_current_files_only(git_repo: Path, tmp_path: Path):
    runner = FakeRunner(
        handlers(th=fixture("trufflehog", "filesystem.jsonl"), gl=fixture("gitleaks", "dir.json"))
    )
    doc, _ = scan(git_repo, tmp_path, runner, history=False)
    assert call(runner, "gitleaks")[1] == "dir"
    assert call(runner, "trufflehog")[1] == "filesystem"
    assert all(f["location"]["commit"] is None for f in secrets(doc))
    entry = next(c for c in doc["coverage"] if c["tool"] == "gitleaks")
    assert "history: off (--no-history)" in entry["notes"]


# criterion 19
def test_verified_credential_is_confirmed_critical(git_repo: Path, tmp_path: Path):
    th = verified(fixture("trufflehog", "git.jsonl"), "Github")
    doc, result = scan(git_repo, tmp_path, FakeRunner(handlers(th=th)))
    gh = next(f for f in secrets(doc) if f["location"]["path"] == "cur.ini")
    assert (gh["state"], gh["severity"]) == ("confirmed", "critical")
    assert result.code == 1


def test_an_unverified_key_of_a_real_format_is_high_and_fails_the_gate(
    git_repo: Path, tmp_path: Path
):
    th = verified(fixture("trufflehog", "git.jsonl"), "AWS", error=True)
    doc, result = scan(git_repo, tmp_path, FakeRunner(handlers(th=th)))
    for f in secrets(doc):
        assert f["state"] == "needs_validation"
    assert {f["severity"] for f in secrets(doc)} == {"high", "medium"}  # medium: no known format
    assert result.code == 1


# criterion 20
def test_no_verification_flag_and_ledger(git_repo: Path, tmp_path: Path):
    runner = FakeRunner(handlers())
    doc, _ = scan(git_repo, tmp_path, runner, verification=False)
    assert "--no-verification" in call(runner, "trufflehog")
    entry = next(c for c in doc["coverage"] if c["tool"] == "trufflehog")
    assert "verification: off" in entry["notes"]


def test_verification_on_by_default(git_repo: Path, tmp_path: Path):
    runner = FakeRunner(handlers())
    doc, _ = scan(git_repo, tmp_path, runner)
    assert "--no-verification" not in call(runner, "trufflehog")
    assert (
        "verification: on" in next(c for c in doc["coverage"] if c["tool"] == "trufflehog")["notes"]
    )


# criterion 21
def test_same_file_line_commit_is_one_finding_with_two_sources(git_repo: Path, tmp_path: Path):
    doc, _ = scan(git_repo, tmp_path, FakeRunner(handlers()))
    aws = [
        f
        for f in secrets(doc)
        if f["location"] == {"path": "old.ini", "line": 1, "commit": COMMIT_A}
    ]
    assert len(aws) == 1
    assert {s["tool"] for s in aws[0]["sources"]} == {"gitleaks", "trufflehog"}
    gh = [f for f in secrets(doc) if f["location"]["path"] == "cur.ini"]
    assert len(gh) == 1 and len(gh[0]["sources"]) == 2
    assert gh[0]["location"]["commit"] == COMMIT_C


def test_different_lines_of_same_file_are_two_findings(git_repo: Path, tmp_path: Path):
    doc, _ = scan(git_repo, tmp_path, FakeRunner(handlers()))
    old = [f for f in secrets(doc) if f["location"]["path"] == "old.ini"]
    assert sorted(f["location"]["line"] for f in old) == [1, 2]


def test_merged_finding_is_confirmed_when_only_trufflehog_verified(git_repo: Path, tmp_path: Path):
    th = verified(fixture("trufflehog", "git.jsonl"), "AWS")
    doc, _ = scan(git_repo, tmp_path, FakeRunner(handlers(th=th)))
    aws = next(
        f for f in secrets(doc) if f["location"]["path"] == "old.ini" and f["location"]["line"] == 1
    )
    assert len(aws["sources"]) == 2
    assert (aws["state"], aws["severity"]) == ("confirmed", "critical")


def test_trufflehog_values_never_written(git_repo: Path, tmp_path: Path):
    _doc, result = scan(git_repo, tmp_path, FakeRunner(handlers()))
    text = (tmp_path / "f.json").read_text() + result.out + result.err
    for value in VALUES:
        assert value not in text


def test_trufflehog_error_is_failed_and_masked(git_repo: Path, tmp_path: Path):
    th = trufflehog_handler(
        fixture("trufflehog", "git.jsonl"),
        rc=1,
        stderr="fatal: bad token ghp_kwC4ZviwPjzV87GlLisMnBqFTXp1a2WA3kns",
    )
    runner = FakeRunner({**handlers(), "trufflehog": th})
    doc, result = scan(git_repo, tmp_path, runner)
    entry = next(c for c in doc["coverage"] if c["tool"] == "trufflehog")
    assert entry["status"] == "failed"
    assert VALUES[2] not in entry["reason"]
    assert result.code == 1 and "also incomplete: trufflehog failed" in result.out


def test_real_history_repo_commit_is_resolved(tmp_path: Path):
    """A git repo whose secret file was deleted: the target is still a git repo with history."""
    repo = tmp_path / "h"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "old.ini").write_text("k = v\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "A")
    git(repo, "rm", "-q", "old.ini")
    git(repo, "commit", "-qm", "B")
    runner = FakeRunner(handlers())
    doc, _ = scan(repo, tmp_path, runner)
    assert doc["target"]["commit"] == git(repo, "rev-parse", "HEAD")


# history-scan-hardening criterion 11 (AD-273): the config that can run a program is one finding
def test_a_git_config_that_can_run_a_program_is_one_high_finding(git_repo: Path, tmp_path: Path):
    git(git_repo, "config", "--local", "diff.x.textconv", "/x/ev.sh")
    doc, _ = scan(git_repo, tmp_path, FakeRunner(handlers()))
    (cfg,) = [f for f in doc["findings"] if f["rule_id"] == "git-config-exec"]
    assert (cfg["kind"], cfg["severity"], cfg["state"]) == ("iac", "high", "confirmed")
    assert {s["tool"] for s in cfg["sources"]} == {"gitleaks", "trufflehog"}
    assert "diff.x.textconv" in cfg["evidence"] and "ev.sh" not in cfg["evidence"]


def test_a_plain_git_repository_has_no_config_finding(git_repo: Path, tmp_path: Path):
    doc, _ = scan(git_repo, tmp_path, FakeRunner(handlers()))
    assert [f for f in doc["findings"] if f["rule_id"] == "git-config-exec"] == []
