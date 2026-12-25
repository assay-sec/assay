"""S1: `assay scan` on a local path with Trivy and Gitleaks (criteria 1-16)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema
import pytest

from assay import severity
from assay.config import ScanOptions
from assay.gate import decide
from assay.model import CoverageEntry, Finding, Source, finding_id
from assay.output import validate
from tests.conftest import (
    EMPTY_TRIVY,
    FakeRunner,
    default_handlers,
    fixture,
    git,
    gitleaks_handler,
    run_cli,
    trivy_handler,
)

SECRET = "AKIAZ3MSJV4WWMEXEUFW"  # the fake key in tests/fixtures/gitleaks/git.json


def scan(target: Path, out: Path, runner: FakeRunner | None = None, **kw: object):
    opts = ScanOptions(target=str(target), out=out, tools=["trivy", "gitleaks"], **kw)
    return run_cli(opts, runner or FakeRunner(default_handlers()))


def load(path: Path) -> dict:
    return json.loads(path.read_text())


# criterion 1
def test_writes_valid_findings_json_with_three_states_and_ledger(git_repo: Path, tmp_path: Path):
    out = tmp_path / "findings.json"
    result = scan(git_repo, out)
    doc = load(out)
    validate(doc)
    schema = json.loads(Path("schema/findings.v1.json").read_text())
    assert schema["$defs"]["finding"]["properties"]["state"]["enum"] == [
        "confirmed",
        "needs_validation",
        "rejected",
    ]
    assert {f["state"] for f in doc["findings"]} == {"confirmed", "needs_validation"}
    assert doc["coverage"], "the coverage ledger is attached"
    assert result.code == 1


def test_zero_findings_is_valid_with_empty_list_and_ledger(plain_dir: Path, tmp_path: Path):
    runner = FakeRunner(
        {"trivy": trivy_handler(EMPTY_TRIVY), "gitleaks": gitleaks_handler("[]", 0)}
    )
    out = tmp_path / "f.json"
    result = scan(plain_dir, out, runner)
    doc = load(out)
    validate(doc)
    assert doc["findings"] == []
    entries = [(c["tool"], c["kind"], c["status"]) for c in doc["coverage"]]
    assert {("trivy", "sca", "ran"), ("trivy", "iac", "ran"), ("gitleaks", "secret", "ran")} <= set(
        entries
    )
    assert result.code == 0


# AD-081 supersedes criterion 1 for the default location: the target's .assay/ keeps the run
def test_default_output_is_a_run_folder_in_the_target(
    git_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.chdir(tmp_path)
    opts = ScanOptions(target=str(git_repo), tools=["trivy", "gitleaks"])
    run_cli(opts, FakeRunner(default_handlers()))
    assert not (tmp_path / "findings.json").exists()
    assert len(list((git_repo / ".assay" / "runs").glob("*/findings.json"))) == 1


def test_schema_rejects_unknown_state():
    doc = {
        "schema_version": 1,
        "run": {
            "assay_version": "0",
            "started_at": "",
            "finished_at": "",
            "exit_code": 0,
            "exit_reason": "",
        },
        "target": {"source": "x", "commit": None},
        "tools": [],
        "findings": [
            {
                "id": "0123456789abcdef",
                "kind": "sca",
                "severity": "high",
                "state": "maybe",
                "title": "t",
                "rule_id": None,
                "sources": [{"tool": "trivy", "rule_id": None}],
                "location": {},
                "references": {"cve": None, "cwe": []},
            }
        ],
        "coverage": [],
    }
    with pytest.raises(jsonschema.ValidationError):
        validate(doc)


# criteria 2, 3
def test_trivy_vulnerability_is_confirmed_sca_with_package_versions_and_advisory(
    git_repo: Path, tmp_path: Path
):
    out = tmp_path / "f.json"
    scan(git_repo, out)
    sca = [f for f in load(out)["findings"] if f["kind"] == "sca"]
    lodash = next(f for f in sca if f["references"]["cve"] == "CVE-2020-8203")
    assert lodash["state"] == "confirmed"
    assert lodash["location"]["package"] == "lodash"
    assert lodash["location"]["installed_version"] == "4.17.15"
    assert lodash["location"]["fixed_version"] == "4.17.19"
    assert lodash["location"]["path"] == "package-lock.json"
    assert lodash["severity"] == "high"
    assert "CWE-1321" in lodash["references"]["cwe"]


def test_trivy_misconfiguration_is_iac_needs_validation(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(git_repo, out)
    iac = [f for f in load(out)["findings"] if f["kind"] == "iac"]
    assert iac
    assert {f["state"] for f in iac} == {"needs_validation"}
    latest = next(f for f in iac if f["rule_id"] == "DS-0001")
    assert latest["location"] == {"path": "Dockerfile", "line": 1}


# criterion 4
@pytest.mark.parametrize(
    ("fn", "value", "expected"),
    [
        (severity.trivy, "CRITICAL", "critical"),
        (severity.trivy, "HIGH", "high"),
        (severity.trivy, "MEDIUM", "medium"),
        (severity.trivy, "LOW", "low"),
        (severity.trivy, "UNKNOWN", "medium"),  # AD-286: unrated reads medium
        (severity.semgrep, "ERROR", "high"),
        (severity.semgrep, "WARNING", "medium"),
        (severity.semgrep, "INFO", "low"),
        (severity.codeql, "9.0", "critical"),
        (severity.codeql, "8.9", "high"),
        (severity.codeql, "7.0", "high"),
        (severity.codeql, "6.9", "medium"),
        (severity.codeql, "4.0", "medium"),
        (severity.codeql, "3.9", "low"),
        (severity.codeql, None, "medium"),
        (lambda v: severity.zap(riskdesc=v), "High (Medium)", "high"),
        (lambda v: severity.zap(riskdesc=v), "Informational (Low)", "info"),
        (lambda v: severity.zap(riskcode=v), "3", "high"),
        (lambda v: severity.zap(riskcode=v), "0", "info"),
        (severity.secret, True, "critical"),
        (severity.secret, False, "medium"),
    ],
)
def test_severity_normalization(fn, value, expected):
    assert fn(value) == expected


# criterion 5
def test_gitleaks_secret_has_file_line_rule_and_no_value(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(git_repo, out)
    secrets = [f for f in load(out)["findings"] if f["kind"] == "secret"]
    aws = next(f for f in secrets if f["rule_id"] == "aws-access-token")
    assert aws["location"]["path"] == "config.ini"
    assert aws["location"]["line"] == 1
    assert aws["sources"] == [{"tool": "gitleaks", "rule_id": "aws-access-token"}]
    assert SECRET not in out.read_text()


# criterion 6
def test_secret_value_never_written_to_findings_stdout_or_stderr(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    result = scan(git_repo, out)
    other = "Xw2pBf8sPq1LmNv7Ty0RcEe4KjHgUi6OaZdYs9Wq"  # second fake value in the fixture
    for text in (out.read_text(), result.out, result.err):
        assert SECRET not in text
        assert other not in text


def test_secret_inside_a_tool_error_message_is_masked(git_repo: Path, tmp_path: Path):
    handlers = default_handlers()
    handlers["trivy"] = trivy_handler("", rc=1, stderr=f"FATAL cannot parse token {SECRET}")
    out = tmp_path / "f.json"
    result = scan(git_repo, out, FakeRunner(handlers))
    doc = load(out)
    trivy = next(c for c in doc["coverage"] if c["tool"] == "trivy")
    assert "[REDACTED]" in trivy["reason"]
    assert SECRET not in out.read_text() + result.out + result.err


def test_no_temporary_file_with_the_secret_survives(
    git_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    scan(git_repo, tmp_path / "f.json")
    leftovers = list(scratch.rglob("*"))
    assert leftovers == []


# criteria 7, 8
def test_missing_tool_is_failed_naming_binary_others_continue_exit_3(
    plain_dir: Path, tmp_path: Path
):
    runner = FakeRunner({"trivy": trivy_handler(EMPTY_TRIVY)})  # gitleaks not installed
    out = tmp_path / "f.json"
    result = scan(plain_dir, out, runner)
    doc = load(out)
    entry = next(c for c in doc["coverage"] if c["tool"] == "gitleaks")
    assert entry["status"] == "failed"
    assert "gitleaks" in entry["reason"]
    assert next(c for c in doc["coverage"] if c["tool"] == "trivy")["status"] == "ran"
    assert result.code == 3
    assert doc["run"]["exit_code"] == 3


def test_every_entry_not_ran_carries_a_reason(plain_dir: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(plain_dir, out, FakeRunner({}))
    for entry in load(out)["coverage"]:
        assert entry["status"] in ("ran", "skipped", "failed")
        if entry["status"] != "ran":
            assert entry["reason"]


# criterion 9
def test_trivy_database_update_failure_is_failed_not_ran(plain_dir: Path, tmp_path: Path):
    handlers = default_handlers()
    handlers["trivy"] = trivy_handler(
        "", rc=1, stderr="FATAL init error: DB error: failed to download vulnerability DB"
    )
    out = tmp_path / "f.json"
    scan(plain_dir, out, FakeRunner(handlers))
    trivy = [c for c in load(out)["coverage"] if c["tool"] == "trivy" and c["kind"] != "image"]
    assert {c["status"] for c in trivy} == {"failed"}
    assert "DB" in trivy[0]["reason"]


# criteria 10, 11
def _f(sev: str, kind: str = "sast", state: str = "needs_validation") -> Finding:
    return Finding(
        finding_id(kind, [sev, state]), kind, sev, state, "t", "r", [Source("x", "r")], {}
    )


RAN = [CoverageEntry("trivy", "sca", "ran")]
FAILED = [CoverageEntry("trivy", "sca", "ran"), CoverageEntry("gitleaks", "secret", "failed", "x")]


@pytest.mark.parametrize(
    ("findings", "coverage", "fail_on", "code"),
    [
        ([_f("high")], RAN, "high", 1),
        ([_f("medium")], RAN, "high", 0),
        ([_f("medium", "secret")], RAN, "high", 0),
        ([_f("high")], FAILED, "high", 1),
        ([_f("medium")], FAILED, "high", 3),
        ([_f("critical")], RAN, "high", 1),
        ([_f("high", state="rejected")], RAN, "high", 0),
        ([_f("critical", "secret", "confirmed")], RAN, "critical", 1),
        ([_f("medium", "secret", "confirmed")], RAN, "critical", 1),  # verified credential
        ([_f("medium")], RAN, "medium", 1),
        ([_f("low")], RAN, "medium", 0),
        ([_f("critical"), _f("critical", "secret", "confirmed")], RAN, "never", 0),
        ([_f("critical")], FAILED, "never", 3),
        ([], RAN, "high", 0),
    ],
)
def test_gate(findings, coverage, fail_on, code):
    assert decide(findings, coverage, fail_on).code == code


def test_fail_on_flag_wins_over_assay_yaml(git_repo: Path, tmp_path: Path):
    (git_repo / "assay.yaml").write_text("fail_on: never\n")
    runner = FakeRunner(default_handlers())
    out = tmp_path / "f.json"
    opts = ScanOptions(target=str(git_repo), out=out, tools=["trivy", "gitleaks"])
    assert run_cli(opts, runner).code == 0  # assay.yaml: never
    opts = ScanOptions(target=str(git_repo), out=out, tools=["trivy", "gitleaks"], fail_on="high")
    assert run_cli(opts, runner, given={"fail_on"}).code == 1


def test_fail_on_medium_from_assay_yaml(plain_dir: Path, tmp_path: Path):
    (plain_dir / "assay.yaml").write_text("fail_on: medium\n")
    runner = FakeRunner(
        {
            "trivy": trivy_handler(EMPTY_TRIVY),
            "gitleaks": gitleaks_handler(fixture("gitleaks", "dir.json")),
        }
    )
    assert scan(plain_dir, tmp_path / "f.json", runner).code == 1  # unverified secrets are medium


# criterion 12
def _sf(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "assay", *args], cwd=cwd, capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "/definitely/not/here"],
        ["scan", ".", "--fail-on", "sometimes"],
        ["scan", ".", "--bogus"],
        ["scan", ".", "--only", "nope"],
        ["scan", ".", "--tools", "trivy,nmap"],
        ["scan", ".", "--config", "missing.yaml"],
    ],
)
def test_usage_errors_exit_2_one_line_no_file(args: list[str], plain_dir: Path):
    done = _sf(*args, cwd=plain_dir)
    assert done.returncode == 2
    assert len(done.stderr.strip().splitlines()) == 1
    assert done.stderr.startswith("assay: error:")
    assert not (plain_dir / "findings.json").exists()


@pytest.mark.parametrize(
    "content",
    [
        "fail_on: sometimes\n",
        "unknown_key: 1\n",
        "tools: [trivy, nmap]\n",
        "a: [unclosed\n",
        "run:\n  compose: c.yml\n  base_url: ftp://x\n",
    ],
)
def test_invalid_assay_yaml_exits_2_without_file(content: str, plain_dir: Path, tmp_path: Path):
    (plain_dir / "assay.yaml").write_text(content)
    out = tmp_path / "f.json"
    result = scan(plain_dir, out)
    assert result.code == 2
    assert len(result.err.strip().splitlines()) == 1
    assert not out.exists()


# criterion 13
def test_interrupted_scan_leaves_no_file(plain_dir: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    out.write_text('{"stale": true}')

    def boom(argv: list[str]):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        scan(plain_dir, out, FakeRunner({"trivy": boom}))
    assert not out.exists()
    assert list(tmp_path.glob(".f.json.*")) == []


def test_tool_failing_midway_still_writes_complete_file(plain_dir: Path, tmp_path: Path):
    handlers = default_handlers()
    handlers["gitleaks"] = gitleaks_handler("", rc=1, stderr="panic: runtime error")
    out = tmp_path / "f.json"
    scan(plain_dir, out, FakeRunner(handlers))
    doc = load(out)
    validate(doc)
    assert next(c for c in doc["coverage"] if c["tool"] == "gitleaks")["status"] == "failed"


def test_sigterm_during_scan_exits_without_file(plain_dir: Path, tmp_path: Path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    slow = fake_bin / "trivy"
    started = tmp_path / "trivy-started"
    # the version probe answers at once; only the scan itself (any other call) marks the file and
    # blocks, so the signal always lands while a tool is running and never on the probe
    slow.write_text(
        "#!/bin/sh\n"
        '[ "$1" = "--version" ] && { echo "Version: 0.74.0"; exit 0; }\n'
        f"touch {started}\n"
        "exec sleep 300\n"
    )
    slow.chmod(0o755)
    out = tmp_path / "f.json"
    import os
    import signal
    import time

    home = tmp_path / "home"  # the real ~/.assay/tools/bin must not shadow the fake
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "PATH": f"{fake_bin}:{os.environ['PATH']}"}
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "assay",
            "scan",
            str(plain_dir),
            "--out",
            str(out),
            "--tools",
            "trivy",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # wait on the condition (the tool is running), with a generous limit for a loaded machine
        deadline = time.monotonic() + 120
        while not started.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert started.exists(), "the fake trivy never started"
        proc.send_signal(signal.SIGTERM)
        # the tool sleeps 300 s, so only the interrupt can end the scan within this limit
        _, err = proc.communicate(timeout=120)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 130, err
    assert "interrupted" in err
    assert not out.exists()


def test_sigterm_ends_two_concurrent_tools_and_starts_no_new_child(plain_dir: Path, tmp_path: Path):
    import os
    import signal
    import time

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marks = tmp_path / "marks"
    marks.mkdir()
    for name, version in (("zizmor", "zizmor 1.0.0"), ("kube-linter", "0.7.0")):
        tool = fake_bin / name
        # the version probe answers at once; a scan call records its pid and any later call, then
        # blocks: a second marker file would show a child started after the signal
        tool.write_text(
            "#!/bin/sh\n"
            f'case "$1" in --version|version) echo "{version}"; exit 0;; esac\n'
            f"echo $$ >> {marks}/{name}.pids\n"
            f"touch {marks}/{name}.started\n"
            "exec sleep 300\n"
        )
        tool.chmod(0o755)
    (plain_dir / ".github" / "workflows").mkdir(parents=True)
    (plain_dir / ".github" / "workflows" / "ci.yml").write_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n"
    )
    (plain_dir / "k8s.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n"
        "    - name: c\n      image: nginx\n"
    )
    home = tmp_path / "home"
    home.mkdir()
    out = tmp_path / "f.json"
    env = {**os.environ, "HOME": str(home), "PATH": f"{fake_bin}:{os.environ['PATH']}"}
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "assay",
            "scan",
            str(plain_dir),
            "--out",
            str(out),
            "--tools",
            "zizmor,kube-linter",
            "--jobs",
            "4",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    def pids(name: str) -> list[int]:
        f = marks / f"{name}.pids"
        return [int(x) for x in f.read_text().split()] if f.exists() else []

    def alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True

    try:
        deadline = time.monotonic() + 120
        while (
            not all((marks / f"{n}.started").exists() for n in ("zizmor", "kube-linter"))
            and proc.poll() is None
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        assert (marks / "zizmor.started").exists(), "fake zizmor never started"
        assert (marks / "kube-linter.started").exists(), "fake kube-linter never started"
        before = {n: pids(n) for n in ("zizmor", "kube-linter")}
        proc.send_signal(signal.SIGTERM)
        _, err = proc.communicate(timeout=120)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert proc.returncode == 130, err
    assert not out.exists()
    for name, started in before.items():
        assert len(started) == 1
        assert pids(name) == started, "a child started after the signal"
        deadline = time.monotonic() + 30
        while alive(started[0]) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not alive(started[0]), f"{name} child still running"


# criterion 14
def test_summary_counts_tools_path_and_exit_reason(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    result = scan(git_repo, out)
    assert "sca     high 4, medium 2" in result.out
    assert "secret  high 1, medium 1" in result.out
    assert "gitleaks   secret  ran" in result.out
    assert str(out) in result.out
    assert "exit 1: gate failed" in result.out


# criterion 15
def test_tools_versions_and_git_target_commit(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(git_repo, out)
    doc = load(out)
    assert {"name": "trivy", "version": "0.74.0"} in doc["tools"]
    assert {"name": "gitleaks", "version": "8.30.1"} in doc["tools"]
    assert doc["target"]["commit"] == git(git_repo, "rev-parse", "HEAD")
    assert doc["target"]["source"] == str(git_repo.resolve())


def test_non_git_target_commit_is_null(plain_dir: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(plain_dir, out)
    assert load(out)["target"]["commit"] is None


def test_tool_that_did_not_run_is_not_in_tools(plain_dir: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(plain_dir, out, FakeRunner({"trivy": trivy_handler(EMPTY_TRIVY)}))
    assert [t["name"] for t in load(out)["tools"]] == ["trivy"]


# criterion 16
def test_same_input_same_ids_same_order(git_repo: Path, tmp_path: Path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    scan(git_repo, a)
    scan(git_repo, b)
    ids_a = [f["id"] for f in load(a)["findings"]]
    assert ids_a == [f["id"] for f in load(b)["findings"]]
    assert len(set(ids_a)) == len(ids_a)
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    keys = [(-rank[f["severity"]], f["kind"], f["id"]) for f in load(a)["findings"]]
    assert keys == sorted(keys)


def test_finding_id_is_sha256_of_kind_and_key():
    import hashlib

    expected = hashlib.sha256(b"secret\nconfig.ini\n1\nHEAD").hexdigest()[:16]
    assert finding_id("secret", ["config.ini", 1, "HEAD"]) == expected
