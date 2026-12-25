"""live-logs S1: the structured, masked log of every source, and `assay logs` (criteria 1-19)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay import docker_log, runlog
from assay.cli import app
from assay.config import ScanOptions
from assay.output import write_run_dir
from assay.redact import Redactor
from assay.runner import Outcome, run_binary
from assay.runs import resolve_run, resolve_run_folder
from tests.conftest import FakeRunner, Handler, default_handlers, fixture, run_cli
from tests.test_s3_sast import semgrep_handler
from tests.timing_support import assert_scales_linearly, wait_until

T0 = datetime(2026, 11, 18, 14, 3, 22, tzinfo=UTC)
RUN_ID = "2026-11-18T14-03-22Z"
AWS_ID = "AKIAIOSFODNN7EXAMPLE"
PLANTED = "plantedtoken0123456789abcdef"
PASSWORD = "hunter2hunter2"


class Tick:
    """A clock that moves 1 ms per call, so records are ordered and deterministic."""

    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        self.now += timedelta(milliseconds=1)
        return self.now


def make_log(tmp_path: Path, redactor: Redactor | None = None, **kw: Any) -> runlog.RunLog:
    kw.setdefault("heartbeat", None)
    kw.setdefault("now", Tick())
    return runlog.RunLog(tmp_path / "run.run", "scan", redactor, **kw).start()


def records(logs: Path, source: str) -> list[dict[str, Any]]:
    path = logs / f"{source}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def all_text(logs: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(logs.glob("*.jsonl")))


def scan(target: Path, handlers: dict[str, Handler], tools: list[str], **kw: Any):
    opts = ScanOptions(target=str(target), tools=tools, **kw.pop("opts", {}))
    kw.setdefault("now", lambda: T0)
    result = run_cli(opts, FakeRunner(handlers), **kw)
    run = (target / ".assay" / "latest").resolve()
    return result, run


def logs_of(run: Path) -> Path:
    return run / "findings.run" / "logs"


def static_handlers(**extra: Handler) -> dict[str, Handler]:
    handlers = default_handlers()
    handlers["semgrep"] = semgrep_handler(fixture("semgrep", "p-default.json"))
    handlers.update(extra)
    return handlers


# criterion 1


def test_scan_creates_jsonl_per_source(plain_dir: Path):
    result, run = scan(plain_dir, static_handlers(), ["gitleaks", "semgrep"])
    logs = logs_of(run)
    assert result.code in (0, 1)
    assert sorted(p.name for p in logs.glob("*.jsonl")) == ["gitleaks.jsonl", "semgrep.jsonl"]
    for source in ("gitleaks", "semgrep"):
        recs = records(logs, source)
        assert {r["source"] for r in recs} == {source}
    lines = fixture("semgrep", "p-default.json").splitlines()
    stdout = [r for r in records(logs, "semgrep") if r["stream"] == "stdout"]
    assert [r["line"] for r in stdout][: len(lines)] == [line.rstrip() for line in lines]
    quiet = records(logs, "gitleaks")  # the fake gitleaks prints nothing: events only
    assert {r["stream"] for r in quiet} == {"event"}
    assert quiet[0]["event"] == "start" and quiet[-1]["event"] == "end"


def test_seq_grows_by_one_per_source(plain_dir: Path):
    _result, run = scan(plain_dir, static_handlers(), ["gitleaks", "semgrep"])
    for source in ("gitleaks", "semgrep"):
        seqs = [r["seq"] for r in records(logs_of(run), source)]
        assert seqs == list(range(1, len(seqs) + 1))


# criterion 2 and 3


def _fake_binary(code: str) -> list[str]:
    return [sys.executable, "-u", "-c", code]


def test_stream_line_before_next_line(tmp_path: Path):
    log = make_log(tmp_path)
    runner = runlog.LoggingRunner(run_binary, log)
    release = tmp_path / "release"
    code = (
        "import pathlib, time\nprint('first', flush=True)\n"
        f"end = time.monotonic() + 120\nrel = pathlib.Path({str(release)!r})\n"
        "while not rel.exists() and time.monotonic() < end:\n    time.sleep(0.02)\n"
        "print('second', flush=True)\n"
    )
    done: list[Outcome] = []
    thread = threading.Thread(target=lambda: done.append(runner(_fake_binary(code))))
    thread.start()
    path = log.dir / "scan.jsonl"

    def printed() -> list[str]:
        if not path.exists():
            return []
        recs = [json.loads(x) for x in path.read_text().splitlines()]
        return [r["line"] for r in recs if r["stream"] == "stdout"]

    wait_until(printed, what="the first line")
    assert printed() == ["first"]  # written while the binary still runs (it waits for `release`)
    release.touch()
    thread.join()
    assert done[0].stdout == "first\nsecond\n"
    assert printed() == ["first", "second"]


def test_run_binary_outcome_unchanged():
    code = "import sys\nprint('out1')\nprint('err1', file=sys.stderr)\nprint('out2')\nsys.exit(3)\n"
    plain = run_binary(_fake_binary(code))
    got: list[tuple[str, str]] = []
    streamed = run_binary(_fake_binary(code), on_line=lambda s, line: got.append((s, line)))
    assert streamed == plain == Outcome(3, "out1\nout2\n", "err1\n")
    assert sorted(got) == [("stderr", "err1"), ("stdout", "out1"), ("stdout", "out2")]


def test_run_binary_missing_and_timeout():
    for on_line in (None, lambda s, line: None):
        gone = run_binary(["assay-no-such-binary-xyz"], on_line=on_line)
        assert (gone.rc, gone.missing) == (127, True)
        assert gone.stderr == "assay-no-such-binary-xyz: not installed"
        slow = run_binary(
            _fake_binary("import time\ntime.sleep(10)\n"), timeout=0.5, on_line=on_line
        )
        assert (slow.rc, slow.timed_out) == (124, True)
        assert slow.stderr.endswith(f"\n{sys.executable}: timed out after 0.5 s")


def test_tool_log_and_out_files_are_still_written(plain_dir: Path):
    _result, run = scan(plain_dir, static_handlers(), ["gitleaks", "semgrep"])
    assert (run / "findings.run" / "tools" / "semgrep.out").read_text().strip()
    assert (run / "findings.run" / "tools" / "gitleaks.log").is_file()


# criterion 4


def test_logging_runner_wraps_fake_runner(tmp_path: Path):
    log = make_log(tmp_path)
    fake = FakeRunner({"semgrep": lambda argv: Outcome(0, "one\ntwo\nthree\n", "")})
    runner = runlog.LoggingRunner(fake, log)
    out = runner(["semgrep", "scan"])
    assert out.stdout == "one\ntwo\nthree\n"
    assert fake.calls == [["semgrep", "scan"]] and runner.calls == fake.calls
    stdout = [r for r in records(log.dir, "semgrep") if r["stream"] == "stdout"]
    assert [r["line"] for r in stdout] == ["one", "two", "three"]


# criterion 5


SOURCE_CASES = {
    "trivy": (["trivy", "fs", "."], None),
    "trivy-image": (["trivy", "image", "nginx"], None),
    "gitleaks": (["gitleaks", "dir", "."], None),
    "trufflehog": (["trufflehog", "filesystem", "."], None),
    "semgrep": (["semgrep", "scan"], None),
    "codeql": (["codeql", "version"], None),
    "docker": (["docker", "info"], None),
    "scan": (["git", "status"], None),
    "zap": (["docker", "start", "-a", "c"], "zap"),
    "nuclei": (["docker", "run", "--rm", "img"], "nuclei"),
    "supply-chain": (["guarddog", "scan"], "supply-chain"),
    "triage": (["docker", "ps"], "triage"),
    "fix-guide": (["docker", "ps"], "fix-guide"),
}


@pytest.mark.parametrize("source", sorted(SOURCE_CASES))
def test_every_source_writes(tmp_path: Path, source: str):
    argv, override = SOURCE_CASES[source]
    log = make_log(tmp_path)
    work = tmp_path / "work"  # `FakeRunner` runs `git` for real: never in a folder that is no repo
    work.mkdir()
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    runner = runlog.LoggingRunner(FakeRunner({argv[0]: lambda a: Outcome(0, "x\n", "")}), log)
    if override:
        with runlog.log_source(override):
            runner(argv, cwd=work)
    else:
        runner(argv, cwd=work)
    recs = records(log.dir, source)
    assert recs[0]["event"] == "start" and recs[-1]["event"] == "end" and recs[-1]["rc"] == 0


def test_hunter_is_one_of_the_twenty_six_sources(tmp_path: Path):
    # 14 + sqlmap (AD-188) + agent-config (AD-200) + zizmor (AD-248) + opengrep
    # + checkov and kube-linter (AD-299) + controls (AD-302) + licenses (AD-313) + canary (AD-335)
    # + params and dalfox (param-xss) + osv (AD-463)
    assert len(runlog.SOURCES) == 26 and "hunter" in runlog.SOURCES
    log = make_log(tmp_path)
    log.append("hunter", "event", "hello", kind="note")
    assert records(log.dir, "hunter")[0]["kind"] == "note"


def test_dynamic_stage_writes_docker_zap_nuclei(tmp_path: Path):
    from tests.test_s5_dynamic import ASSAY_YAML, COMPOSE, FakeClock, FakeDocker, trivy_with_image

    target = tmp_path / "app"
    (target / "init").mkdir(parents=True)
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    opts = ScanOptions(target=str(target), tools=["trivy", "zap", "nuclei"], trust_repo_recipe=True)
    clock = FakeClock()
    result = run_cli(opts, trivy_with_image(), docker=FakeDocker(clock=clock), clock=clock)
    assert result.code in (0, 1, 3)
    logs = logs_of((target / ".assay" / "latest").resolve())
    names = sorted(p.stem for p in logs.glob("*.jsonl"))
    assert {"docker", "zap", "nuclei", "trivy-image"} <= set(names)
    docker = records(logs, "docker")
    assert docker[0]["event"] == "start" and docker[-1]["event"] == "end"
    assert records(logs, "zap")[0]["event"] == "start"
    assert records(logs, "nuclei")[0]["event"] == "start"
    image = [r for r in records(logs, "trivy-image") if r["stream"] == "event"]
    assert image[0]["event"] == "start" and image[-1]["event"] == "end"


def test_supply_chain_writes_start_and_end(plain_dir: Path):
    (plain_dir / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {}}), encoding="utf-8"
    )
    result, run = scan(plain_dir, {}, ["supply-chain"], http=lambda *a, **k: (200, "{}"))
    assert result.code in (0, 1, 3)
    recs = records(logs_of(run), "supply-chain")
    assert recs[0]["event"] == "start"
    assert recs[-1]["event"] in ("end", "fail")


def test_failed_tool_ends_with_fail_and_unselected_tool_has_no_source(plain_dir: Path):
    handlers = static_handlers()
    handlers["gitleaks"] = lambda argv: Outcome(1, "", "boom")
    _result, run = scan(plain_dir, handlers, ["gitleaks", "semgrep"])
    last = records(logs_of(run), "gitleaks")[-1]
    assert last["event"] == "fail" and "gitleaks exited 1" in last["line"]
    assert not (logs_of(run) / "trivy.jsonl").exists()  # not in --tools: no source at all


# criterion 7


def test_mask_before_write_table(tmp_path: Path):
    redactor = Redactor(["zz-registered-value"])
    log = make_log(tmp_path, redactor)
    cases = [
        (f"key {AWS_ID} used", "key [REDACTED] used"),
        (f"password={PASSWORD}", "password=[REDACTED]"),
        ("the registered zz-registered-value here", "the registered [REDACTED] here"),
        ("nothing to hide on this line", "nothing to hide on this line"),
    ]
    for line, _ in cases:
        log.append("semgrep", "stdout", line)
    got = [r["line"] for r in records(log.dir, "semgrep")]
    assert got == [expected for _, expected in cases]
    assert AWS_ID not in all_text(log.dir) and PASSWORD not in all_text(log.dir)


def test_trufflehog_gitleaks_stdout_withheld(plain_dir: Path, tmp_path: Path):
    raw = fixture("trufflehog", "filesystem.jsonl")

    def trufflehog(argv: list[str]) -> Outcome:
        return (
            Outcome(0, "trufflehog 3.90.0\n") if argv[1] == "--version" else Outcome(0, raw, "warn")
        )

    _result, run = scan(plain_dir, static_handlers(trufflehog=trufflehog), ["trufflehog"])
    recs = records(logs_of(run), "trufflehog")
    assert not [r for r in recs if r["stream"] == "stdout"]
    count = len(raw.splitlines())
    withheld = [r["line"] for r in recs if r["line"].startswith("stdout withheld")]
    assert withheld == [
        f"stdout withheld: {count} lines (see tools/trufflehog.out)",
        "stdout withheld: 1 lines (see tools/trufflehog.out)",  # `trufflehog --version`
    ]
    assert [r["line"] for r in recs if r["stream"] == "stderr"] == ["warn"]
    for secret in re.findall(r'"Raw": ?"([^"]+)"', raw):
        assert secret not in all_text(logs_of(run))
    assert (run / "findings.run" / "tools" / "trufflehog.out").is_file()
    # gitleaks the same, driven directly: two stdout lines, only a count is written
    log = make_log(tmp_path)
    fake = FakeRunner({"gitleaks": lambda argv: Outcome(0, "secret-a\nsecret-b\n", "")})
    runlog.LoggingRunner(fake, log)(["gitleaks", "dir", "."])
    gl = records(log.dir, "gitleaks")
    assert [r["line"] for r in gl if r["stream"] == "event"][1] == (
        "stdout withheld: 2 lines (see tools/gitleaks.out)"
    )
    assert "secret-a" not in all_text(log.dir)


# criterion 8


def test_pem_block_across_lines(tmp_path: Path):
    log = make_log(tmp_path)
    block = [
        "before",
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEpAIBAAKCAQEAplantedkeybodyline",
        "anotherkeybodyline0123456789",
        "-----END RSA PRIVATE KEY-----",
        "after",
    ]
    for line in block:
        log.append("semgrep", "stderr", line)
    got = [r["line"] for r in records(log.dir, "semgrep")]
    assert got == ["before", "[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "after"]
    assert "plantedkeybodyline" not in all_text(log.dir)


# criterion 9


def test_late_secret_swept_in_static_scan(plain_dir: Path):
    def gitleaks(argv: list[str]) -> Outcome:
        if argv[1] == "version":
            return Outcome(0, "8.30.1\n")
        report = argv[argv.index("--report-path") + 1]
        body = [{"Secret": PLANTED}] if argv[2].endswith("/logs") else []
        Path(report).write_text(json.dumps(body))
        return Outcome(2 if body else 0)

    stderr = f"one\ntwo\nvalue {PLANTED} here\nfour\n"
    handlers = static_handlers(
        gitleaks=gitleaks, semgrep=semgrep_handler(fixture("semgrep", "p-default.json"), 0, stderr)
    )
    result, run = scan(plain_dir, handlers, ["gitleaks", "semgrep"])
    assert result.code in (0, 1)
    recs = [r for r in records(logs_of(run), "semgrep") if r["stream"] == "stderr"]
    assert [r["line"] for r in recs] == ["one", "two", "value [REDACTED] here", "four"]
    assert PLANTED not in all_text(logs_of(run))


def test_sweep_without_gitleaks_ledger_note(plain_dir: Path):
    handlers = {"semgrep": semgrep_handler(fixture("semgrep", "p-default.json"))}
    _result, run = scan(plain_dir, handlers, ["semgrep"])
    doc = json.loads((run / "findings.json").read_text())
    notes = [n for c in doc["coverage"] for n in c.get("notes", [])]
    assert "secret masking limited: gitleaks not installed" in notes


# criterion 10 and 11


def test_ansi_cap_and_carriage_return(tmp_path: Path):
    log = make_log(tmp_path)
    log.append("semgrep", "stdout", "\x1b[31mERROR\x1b[0m done\x00\x07")
    log.append("semgrep", "stdout", "x" * 10_000)
    log.append("semgrep", "stdout", "10%\r50%\r100% done")
    log.append("semgrep", "stdout", "tab\tkept")
    got = [r["line"] for r in records(log.dir, "semgrep")]
    assert got[0] == "ERROR done"
    assert got[1] == "x" * 8192 + " ... [+1808 chars]"
    assert got[2] == "100% done"
    assert got[3] == "tab\tkept"


def test_file_cap_truncation_marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    assert runlog.FILE_CAP == 52_428_800
    cap = 20_000  # the same rule at a size a test can write: cap - 1 bytes, then a 100-byte line
    monkeypatch.setattr(runlog, "FILE_CAP", cap)
    run = tmp_path / "run.run"
    path = run / "logs" / "semgrep.jsonl"
    path.parent.mkdir(parents=True)
    head = b'{"seq": 7, "line": "'
    path.write_bytes(head + b"x" * (cap - 1 - len(head) - 3) + b'"}\n')
    assert path.stat().st_size == cap - 1
    log = runlog.RunLog(run, "scan", heartbeat=None, now=Tick()).start()
    log.append("semgrep", "stdout", "y" * 100)
    log.append("semgrep", "stdout", "never written")
    last = records_tail(path)
    assert last["line"] == "log truncated at 50 MB" and last["level"] == "warn"
    assert last["seq"] == 8
    assert b"never written" not in path.read_bytes() and b"y" * 100 not in path.read_bytes()
    assert runlog.summarize(log.dir, "semgrep", False)["truncated"] is True


def test_long_line_is_masked_then_cut_without_crawling(tmp_path: Path):
    log = make_log(tmp_path)
    log.append("semgrep", "stdout", "password=hunter2hunter2 " + "a" * 5_000_000)
    # "without crawling": 8x the line must not cost 64x (a quadratic pass), judged by ratio
    counter = iter(range(1_000))

    def one_line(n: int) -> None:
        own = make_log(tmp_path / f"scaling{next(counter)}")
        own.append("semgrep", "stdout", "password=hunter2hunter2 " + "a" * n)

    assert_scales_linearly(one_line, 250_000)
    got = records(log.dir, "semgrep")[0]["line"]
    assert got.startswith("password=[REDACTED] ") and got.endswith(" chars]")
    assert len(got) < 8300 and PASSWORD not in got


def records_tail(path: Path) -> dict[str, Any]:
    return json.loads(path.read_bytes().rstrip(b"\n").rsplit(b"\n", 1)[1])


# criterion 12 and 13


def test_live_json_heartbeat(tmp_path: Path):
    log = runlog.RunLog(tmp_path / "run.run", "scan", heartbeat=0.4).start()
    live = log.dir / "live.json"
    first = json.loads(live.read_text())
    assert first["state"] == "running" and first["kind"] == "scan" and first["pid"] == os.getpid()
    second = wait_until(
        lambda: (s := json.loads(live.read_text()))["updated"] != first["updated"] and s,
        what="a heartbeat",
    )
    assert second["updated"] != first["updated"] and second["started"] == first["started"]
    log.close("done")
    assert json.loads(live.read_text())["state"] == "done"


def test_default_heartbeat_is_two_seconds():
    assert runlog.HEARTBEAT_S == 2.0 and runlog.STALE_S == 10.0


def test_live_state_done_and_failed(plain_dir: Path, monkeypatch: pytest.MonkeyPatch):
    _result, run = scan(plain_dir, static_handlers(), ["gitleaks", "semgrep"], opts={})
    assert json.loads((logs_of(run) / "live.json").read_text())["state"] == "done"
    # a gate failure (exit 1) is still `done`
    plain_dir2 = plain_dir.parent / "t2"
    plain_dir2.mkdir()
    (plain_dir2 / "a.js").write_text("1\n")
    result, run2 = scan(plain_dir2, static_handlers(), ["gitleaks"], opts={"fail_on": "low"})
    assert result.code in (0, 1)
    assert json.loads((logs_of(run2) / "live.json").read_text())["state"] == "done"
    # an exception ends `failed`
    closed: list[str | None] = []
    real_close = runlog.RunLog.close

    def spy(self, state=None):
        closed.append(state)
        real_close(self, state)

    monkeypatch.setattr(runlog.RunLog, "close", spy)

    def explode(argv: list[str]) -> Outcome:
        raise RuntimeError("boom")

    plain_dir3 = plain_dir.parent / "t3"
    plain_dir3.mkdir()
    (plain_dir3 / "a.js").write_text("1\n")
    from assay.cli import run_scan
    from assay.scan import Deps

    runner = FakeRunner({"gitleaks": explode})
    with pytest.raises(RuntimeError):
        run_scan(
            ScanOptions(target=str(plain_dir3), tools=["gitleaks"]), set(), Deps(runner=runner)
        )
    # the folder of a crashed run is removed, but the marker was closed `failed` first
    assert closed == ["failed"]
    assert runlog.current() is None


def test_session_marks_failed_on_exception(tmp_path: Path):
    with pytest.raises(ValueError), runlog.session(tmp_path / "r.run", "hunt"):
        raise ValueError("x")
    assert json.loads((tmp_path / "r.run" / "logs" / "live.json").read_text())["state"] == "failed"
    assert runlog.current() is None


def test_unwritable_logs_scan_continues(
    plain_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    base, _ = scan(plain_dir, static_handlers(), ["gitleaks", "semgrep"])
    second = plain_dir.parent / "t2"
    second.mkdir()
    (second / "a.js").write_text("console.log(1)\n")

    def deny(path: Path) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(runlog, "_open_dir", deny)
    result, run = scan(second, static_handlers(), ["gitleaks", "semgrep"])
    assert result.code == base.code
    assert result.err.count("live logs unavailable: Permission denied") == 1
    doc = json.loads((run / "findings.json").read_text())
    notes = [n for c in doc["coverage"] for n in c.get("notes", [])]
    assert "live logs unavailable: Permission denied" in notes
    assert not (run / "findings.run" / "logs").exists()


# criterion 14


def test_write_run_dir_preserves_logs(tmp_path: Path):
    out = tmp_path / "f.json"
    logs = tmp_path / "f.run" / "logs"
    logs.mkdir(parents=True)
    (logs / "semgrep.jsonl").write_bytes(b'{"seq": 1, "line": "a"}\n{"seq": 2, "line": "b"}\n')
    (logs / "live.json").write_text('{"v": 1}')
    before = {p.name: p.read_bytes() for p in logs.iterdir()}
    write_run_dir(out, [], None, lambda text: text)
    after = {p.name: p.read_bytes() for p in (tmp_path / "f.run" / "logs").iterdir()}
    assert after == before


def test_write_run_dir_failure_keeps_logs(tmp_path: Path):
    out = tmp_path / "f.json"
    logs = tmp_path / "f.run" / "logs"
    logs.mkdir(parents=True)
    (logs / "scan.jsonl").write_text('{"seq": 1}\n')

    def boom(directory: Path) -> None:
        raise RuntimeError("masking failed")

    with pytest.raises(RuntimeError):
        write_run_dir(out, [], None, lambda t: t, boom)
    assert (logs / "scan.jsonl").read_text() == '{"seq": 1}\n'


# criterion 15-18: assay logs


def build_run(repo: Path, run_id: str = RUN_ID, with_findings: bool = True) -> Path:
    folder = repo / ".assay" / "runs" / run_id
    folder.mkdir(parents=True)
    if with_findings:
        (folder / "findings.json").write_text("{}")
    clock = Tick()
    log = runlog.RunLog(folder / "findings.run", "scan", heartbeat=None, now=clock).start()
    log.event("semgrep", "$ semgrep scan", event="start")
    log.append("semgrep", "stdout", "scanning 3 files")
    log.append("semgrep", "stderr", "slow rule", "warn")
    log.append("gitleaks", "stdout", "no leaks")
    log.append("semgrep", "stderr", "error: rule failed", "error")
    log.event("semgrep", "exit 2", event="end", rc=2, level="warn")
    log.event("gitleaks", "exit 0", event="end", rc=0)
    log.close("done")
    return folder


def invoke(*args: str):
    return CliRunner().invoke(app, ["logs", *args])


def test_assay_logs_format_and_order(tmp_path: Path):
    build_run(tmp_path)
    result = invoke(RUN_ID, "--repo", str(tmp_path))
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    pattern = re.compile(
        r"^\d\d:\d\d:\d\d\.\d{3} (semgrep|gitleaks)( \[(stderr|WARN|ERROR)\])? .+$"
    )
    assert all(pattern.match(line) for line in lines), lines
    stamps = [line.split(" ")[0] for line in lines]
    assert stamps == sorted(stamps)
    assert "14:03:22.004 semgrep scanning 3 files" in lines
    assert any(line.endswith("semgrep [WARN] slow rule") for line in lines)
    assert any(line.endswith("semgrep [ERROR] error: rule failed") for line in lines)
    assert any(" gitleaks no leaks" in line for line in lines)


def test_assay_logs_run_argument_forms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    folder = build_run(tmp_path)
    by_id = invoke(RUN_ID, "--repo", str(tmp_path)).stdout
    assert by_id
    assert invoke(str(folder)).stdout == by_id
    assert invoke(str(folder / "findings.json")).stdout == by_id
    assert invoke("--repo", str(tmp_path)).stdout == by_id  # no argument: the newest run
    build_run(tmp_path, "2026-11-21T09-00-00Z")
    newest = invoke("--repo", str(tmp_path), "--list", "--json")
    assert json.loads(newest.stdout)["run"] == "2026-11-21T09-00-00Z"


def test_assay_logs_filters(tmp_path: Path):
    build_run(tmp_path)
    repo = ["--repo", str(tmp_path)]
    only = invoke(RUN_ID, *repo, "--source", "semgrep", "--level", "warn").stdout.splitlines()
    assert only and all(" semgrep " in x for x in only)
    assert [x.split(" ", 2)[2] for x in only] == [
        "[WARN] slow rule",
        "[ERROR] error: rule failed",
        "[WARN] exit 2",
    ]
    stderr = invoke(RUN_ID, *repo, "--stream", "stderr").stdout.splitlines()
    assert len(stderr) == 2
    both = invoke(RUN_ID, *repo, "--source", "semgrep", "--source", "gitleaks").stdout
    assert " gitleaks " in both and " semgrep " in both
    old = datetime.now(UTC) - timedelta(minutes=10)
    assert invoke(RUN_ID, *repo, "--since", "10m").stdout == ""  # the run is from 2026-11-20
    assert invoke(RUN_ID, *repo, "--since", "2026-11-18T14:03:22.006Z").stdout.count("\n") == 4
    assert old < datetime.now(UTC)


def test_assay_logs_since_forms():
    from assay.cli_logs import parse_since

    now = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
    assert parse_since("10m", now) == now - timedelta(minutes=10)
    assert parse_since("90s", now) == now - timedelta(seconds=90)
    assert parse_since("2h", now) == now - timedelta(hours=2)
    assert parse_since("2026-11-20T10:00:00Z", now) == datetime(2026, 11, 20, 10, tzinfo=UTC)
    assert parse_since("2026-11-20T10:00:00", now) == datetime(2026, 11, 20, 10, tzinfo=UTC)


def test_assay_logs_json_only_records(tmp_path: Path):
    build_run(tmp_path)
    result = invoke(RUN_ID, "--repo", str(tmp_path), "--json")
    assert result.exit_code == 0
    recs = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(recs) == 7
    assert {"ts", "seq", "source", "stream", "level", "line"} <= set(recs[0])
    assert [r["ts"] for r in recs] == sorted(r["ts"] for r in recs)


def test_assay_logs_list(tmp_path: Path):
    build_run(tmp_path)
    text = invoke(RUN_ID, "--repo", str(tmp_path), "--list").stdout.splitlines()
    assert len(text) == 2
    assert text[0].startswith("gitleaks") and "done" in text[0]
    assert text[1].startswith("semgrep") and "failed" in text[1]  # its last `end` has rc 2
    data = json.loads(invoke(RUN_ID, "--repo", str(tmp_path), "--list", "--json").stdout)
    rows = {r["source"]: r for r in data["sources"]}
    assert rows["semgrep"]["lines"] == 5 and rows["gitleaks"]["lines"] == 2
    assert rows["semgrep"]["rc"] == 2 and rows["semgrep"]["status"] == "failed"
    assert rows["gitleaks"]["status"] == "done"
    assert data["live"]["state"] == "done"
    assert set(rows["semgrep"]) >= {
        "source", "status", "lines", "bytes", "started", "ended", "rc", "truncated",
    }  # fmt: skip


def test_assay_logs_exit_2_cases(tmp_path: Path):
    repo = ["--repo", str(tmp_path)]
    build_run(tmp_path)
    old = tmp_path / ".assay" / "runs" / "2026-01-01T00-00-00Z"
    old.mkdir(parents=True)
    (old / "findings.json").write_text("{}")
    missing = invoke("2026-01-01T00-00-00Z", *repo)
    assert missing.exit_code == 2
    assert (
        "run 2026-01-01T00-00-00Z has no logs (it ran before live logs existed)" in missing.stderr
    )
    unknown = invoke("2030-01-01T00-00-00Z", *repo)
    assert unknown.exit_code == 2 and "2030-01-01T00-00-00Z" in unknown.stderr
    bad = invoke(RUN_ID, *repo, "--source", "nope")
    assert bad.exit_code == 2 and "valid sources" in bad.stderr and "semgrep" in bad.stderr
    assert invoke(RUN_ID, *repo, "--level", "loud").exit_code == 2
    assert invoke(RUN_ID, *repo, "--since", "soon").exit_code == 2
    assert invoke(RUN_ID, *repo, "--stream", "x").exit_code == 2


def test_assay_logs_control_chars_replaced(tmp_path: Path):
    folder = build_run(tmp_path)
    path = folder / "findings.run" / "logs" / "gitleaks.jsonl"
    record = {"ts": "2026-11-20T14:03:22.500Z", "seq": 9, "source": "gitleaks"}
    record |= {"stream": "stdout", "level": "info", "line": "\x1b[2J" + "bell\x07" + "c1\x9bx"}
    with path.open("a") as handle:
        handle.write(json.dumps(record) + "\n")
    out = invoke(RUN_ID, "--repo", str(tmp_path)).stdout
    assert "\ufffd[2Jbell\ufffdc1\ufffdx" in out
    assert "\x1b" not in out and "\x07" not in out and "\x9b" not in out


def test_assay_logs_remasks_on_read(tmp_path: Path):
    folder = build_run(tmp_path)
    path = folder / "findings.run" / "logs" / "gitleaks.jsonl"
    record = {"ts": "2026-11-20T14:03:22.500Z", "seq": 9, "source": "gitleaks"}
    record |= {"stream": "stdout", "level": "info", "line": f"password={PASSWORD} {AWS_ID}"}
    with path.open("a") as handle:
        handle.write(json.dumps(record) + "\n")
    for args in ([], ["--json"]):
        out = invoke(RUN_ID, "--repo", str(tmp_path), *args).stdout
        assert PASSWORD not in out and AWS_ID not in out and "[REDACTED]" in out


# criterion 19


def plant(target: Path) -> None:
    (target / "config.py").write_text(f'password = "{PASSWORD}"\nkey = "{AWS_ID}"\n')


def test_planted_secrets_absent_from_logs(plain_dir: Path):
    plant(plain_dir)
    token = PLANTED

    def trufflehog(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "trufflehog 3.90.0\n")
        item = {"SourceMetadata": {"Data": {"Filesystem": {"file": "config.py", "line": 1}}}}
        item |= {"DetectorName": "Generic", "Raw": token, "Verified": False}
        return Outcome(0, json.dumps(item) + "\n", f"found {token}\n")

    def gitleaks(argv: list[str]) -> Outcome:
        if argv[1] == "version":
            return Outcome(0, "8.30.1\n")
        leak = {"Secret": PASSWORD, "File": "config.py", "StartLine": 1, "RuleID": "generic"}
        body = [] if argv[2].endswith("/logs") else [leak]
        Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps(body))
        return Outcome(2 if body else 0, "", f"early line with {token}\n")  # before trufflehog

    semgrep = semgrep_handler(
        fixture("semgrep", "p-default.json"), 0, f"stderr {token}\nlogin {PASSWORD} {AWS_ID}\n"
    )
    handlers = static_handlers(trufflehog=trufflehog, gitleaks=gitleaks, semgrep=semgrep)
    result, run = scan(plain_dir, handlers, ["gitleaks", "trufflehog", "semgrep"])
    assert result.code in (0, 1)
    text = all_text(logs_of(run))
    for value in (token, PASSWORD, AWS_ID):
        assert value not in text, value
    assert "[REDACTED]" in text
    everything = (run / "findings.json").read_text() + all_text(logs_of(run))
    assert token not in everything and PASSWORD not in everything


def test_scan_outputs_unchanged_by_logging(plain_dir: Path, tmp_path: Path, monkeypatch):
    first, run1 = scan(plain_dir, static_handlers(), ["gitleaks", "semgrep"])
    other = tmp_path / "other"
    other.mkdir()
    (other / "app.js").write_text("console.log(1)\n")
    with monkeypatch.context() as m:
        m.setattr(runlog, "set_current", lambda log: None)  # no log at all
        m.setattr(runlog.RunLog, "start", lambda self: self)
        second, run2 = scan(other, static_handlers(), ["gitleaks", "semgrep"])
    assert not (run2 / "findings.run" / "logs").exists()
    assert first.code == second.code and first.out.splitlines()[:-2] == second.out.splitlines()[:-2]
    doc1 = json.loads((run1 / "findings.json").read_text())
    doc2 = json.loads((run2 / "findings.json").read_text())
    for doc in (doc1, doc2):
        doc["target"]["source"] = "x"
        # measured times: the same tools, but not the same tenth of a second on a busy machine
        doc["run"]["speed"]["seconds"] = sorted(doc["run"]["speed"]["seconds"])
        for entry in doc["coverage"]:
            entry["log"] = "x"
    assert doc1 == doc2
    tools1, tools2 = run1 / "findings.run" / "tools", run2 / "findings.run" / "tools"
    assert sorted(p.name for p in tools1.iterdir()) == sorted(p.name for p in tools2.iterdir())
    for p in tools1.iterdir():
        assert p.read_bytes() == (tools2 / p.name).read_bytes()


# the hunter source


def test_hunter_kinds_written(tmp_path: Path):
    from assay.hunt.tools import HuntLog, HuntTools

    class Session:
        def box_exec(self, command: str, timeout_s: int):
            return 0, "line one\nline two\n", f"warn password={PASSWORD}\n"

        def restart(self) -> str:
            return "ready"

    run_dir = tmp_path / "f.run"
    redactor = Redactor([PLANTED])
    with runlog.session(run_dir, "hunt", redactor):
        log = HuntLog(run_dir / "hunt", redactor)
        tools = HuntTools(Session(), log, 10)
        tools.box_exec(f"curl -s http://t/login -d token={PLANTED}")
        tools.target_restart()
        log.event({"event": "candidate", "number": 1, "id": "c1"})
        log.event({"type": "stderr", "text": "driver warning"})
        runlog.emit("hunter", "replay c1 confirmed", kind="replay")
        runlog.emit("hunter", "hunt started", kind="driver")
    recs = records(run_dir / "logs", "hunter")
    kinds = [r["kind"] for r in recs]
    assert kinds == [
        "tool_call", "box_cmd", "box_out", "box_out", "box_out", "tool_call", "candidate",
        "driver", "replay", "driver",
    ]  # fmt: skip
    streams = [r["stream"] for r in recs if r["kind"] == "box_out"]
    assert streams == ["stdout", "stdout", "stderr"]
    assert next(r for r in recs if r["kind"] == "candidate")["line"].startswith("candidate #1 c1")
    text = all_text(run_dir / "logs")
    assert PLANTED not in text and PASSWORD not in text


def test_hunter_legacy_logs_unchanged(tmp_path: Path):
    from assay.hunt.tools import HuntLog

    run_dir = tmp_path / "f.run"
    log = HuntLog(run_dir / "hunt", Redactor())
    log.command("id", 0, 0.5)
    log.event({"type": "assistant", "text": "hi"})
    assert re.match(
        r"\S+ exit=0 duration=0.50s command=\"id\"", (run_dir / "hunt" / "commands.log").read_text()
    )
    assert json.loads((run_dir / "hunt" / "transcript.jsonl").read_text()) == {
        "type": "assistant",
        "text": "hi",
    }
    assert (run_dir / "logs" / "hunter.jsonl").is_file()


# door shapes, cursor, stale rule, resolver


def test_door1_record_shape_and_closed_list(tmp_path: Path):
    log = make_log(tmp_path)
    log.event("semgrep", "go", event="start")
    log.append("semgrep", "stdout", "x", "debug")
    log.append("hunter", "stderr", "y", "error", kind="box_out")
    rec = records(log.dir, "semgrep")[0]
    assert list(rec) == ["ts", "seq", "source", "stream", "level", "line", "event"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", rec["ts"])
    assert set(records(log.dir, "hunter")[0]) >= {"kind"}
    for bad in (
        lambda: log.append("nope", "stdout", "x"),
        lambda: log.append("semgrep", "tty", "x"),
        lambda: log.append("semgrep", "stdout", "x", "loud"),
        lambda: log.append("semgrep", "stdout", "x", event="start"),
        lambda: log.append("semgrep", "event", "x", event="halt"),
        lambda: log.append("semgrep", "event", "x", kind="box_cmd"),
        lambda: log.append("hunter", "event", "x", kind="nope"),
    ):
        with pytest.raises(ValueError):
            bad()
    # one assert per contract: a formatter can never fold the LEVELS comparison into a comment
    # checkov and kube-linter (AD-299), controls (AD-302), licenses (AD-313), sqlmap,
    # agent-config, zizmor, opengrep, canary (AD-335), params and dalfox (param-xss)
    assert len(runlog.SOURCES) == 26
    assert runlog.LEVELS == ("debug", "info", "warn", "error")
    assert runlog.HUNTER_KINDS[:3] == ("box_cmd", "box_out", "tool_call")


def test_door2_live_json_fields_and_stale_rule(tmp_path: Path):
    log = make_log(tmp_path)
    live = log.dir / "live.json"
    body = json.loads(live.read_text())
    assert set(body) == {"v", "pid", "host", "kind", "started", "updated", "state"}
    assert body["v"] == 1 and body["state"] == "running"
    assert not list(log.dir.glob(".live.json.*"))  # replaced atomically, no temp left
    now = datetime.fromisoformat(body["updated"].replace("Z", "+00:00"))
    host = body["host"]
    dead = lambda pid: False  # noqa: E731
    alive = lambda pid: True  # noqa: E731

    def state(age_s: float, **kw: Any) -> str:
        return runlog.live_state(log.dir, now + timedelta(seconds=age_s), **kw)["state"]

    assert state(3, host=host, pid_alive=alive) == "running"
    assert state(3, host=host, pid_alive=dead) == "running"
    assert state(60, host=host, pid_alive=dead) == "interrupted"
    assert state(60, host=host, pid_alive=alive) == "running"
    assert state(60, host="another-host", pid_alive=dead) == "running"
    assert runlog.in_progress(log.dir, now + timedelta(seconds=3)) is not None
    assert runlog.in_progress(log.dir, now + timedelta(seconds=60)) is None
    log.close("failed")
    assert runlog.live_state(log.dir)["state"] == "failed"
    assert runlog.live_state(tmp_path) is None


def test_read_page_cursor_and_tail(tmp_path: Path):
    log = make_log(tmp_path)
    for i in range(10):
        log.append("semgrep", "stdout", f"line {i}")
    page = runlog.read_page(log.dir, "semgrep", 0, 4)
    assert [r["line"] for r in page["lines"]] == [f"line {i}" for i in range(4)]
    assert page["from"] == 0 and page["eof"] is False
    rest = runlog.read_page(log.dir, "semgrep", page["next"])
    assert [r["line"] for r in rest["lines"]] == [f"line {i}" for i in range(4, 10)]
    assert rest["eof"] is True and rest["next"] == rest["size"]
    # the cursor is always the start of a line
    raw = (log.dir / "semgrep.jsonl").read_bytes()
    assert raw[page["next"] - 1 : page["next"]] == b"\n"
    for bad in (7, -1, rest["size"] + 5):
        with pytest.raises(runlog.LogRangeError):
            runlog.read_page(log.dir, "semgrep", bad)
    for count in (0, 5001):
        with pytest.raises(runlog.LogRangeError):
            runlog.read_page(log.dir, "semgrep", 0, count)
    tail = runlog.read_page(log.dir, "semgrep", tail=3)
    assert [r["line"] for r in tail["lines"]] == ["line 7", "line 8", "line 9"]
    assert raw[tail["from"] : tail["next"]].count(b"\n") == 3
    assert runlog.read_page(log.dir, "semgrep", tail["from"])["lines"] == tail["lines"]
    with pytest.raises(runlog.LogRangeError):
        runlog.read_page(log.dir, "semgrep", 5, tail=2)
    with pytest.raises(runlog.LogRangeError):
        runlog.read_page(log.dir, "../findings")
    # a half-written last line waits for its newline
    with (log.dir / "semgrep.jsonl").open("ab") as handle:
        handle.write(b'{"ts": "x", "seq": 11, "line": "half')
    again = runlog.read_page(log.dir, "semgrep", rest["next"])
    assert again["lines"] == [] and again["next"] == rest["next"] and again["eof"] is True
    assert runlog.read_page(log.dir, "semgrep", tail=1)["lines"][0]["line"] == "line 9"


def test_resolve_run_folder_rules(tmp_path: Path):
    build_run(tmp_path, with_findings=False)
    assert resolve_run_folder(tmp_path, RUN_ID) == tmp_path / ".assay" / "runs" / RUN_ID
    assert resolve_run(tmp_path, RUN_ID) is None  # still needs findings.json
    assert resolve_run_folder(tmp_path, "..") is None
    assert resolve_run_folder(tmp_path, "latest") is None
    link = tmp_path / ".assay" / "runs" / "2026-11-22T00-00-00Z"
    link.symlink_to(tmp_path / ".assay" / "runs" / RUN_ID)
    assert resolve_run_folder(tmp_path, "2026-11-22T00-00-00Z") is None
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (tmp_path / ".assay" / "runs" / "2026-11-23T00-00-00Z").symlink_to(outside)
    assert resolve_run_folder(tmp_path, "2026-11-23T00-00-00Z") is None
    assert resolve_run_folder(tmp_path, "2026-11-24T00-00-00Z") is None  # does not exist


def test_runlog_unit_status_and_rewrite(tmp_path: Path):
    ev = lambda **kw: kw  # noqa: E731
    assert runlog.source_status(ev(event="end", rc=0), "semgrep", False) == "done"
    assert runlog.source_status(ev(event="end", rc=2), "semgrep", False) == "failed"
    assert runlog.source_status(ev(event="end", rc=2), "gitleaks", False) == "done"
    assert runlog.source_status(ev(event="fail", rc=1), "semgrep", False) == "failed"
    assert runlog.source_status(ev(event="skip"), "semgrep", False) == "skipped"
    assert runlog.source_status(ev(event="start"), "semgrep", True) == "running"
    assert runlog.source_status(None, "semgrep", True) == "running"
    log = make_log(tmp_path)
    log.append("semgrep", "stdout", "before late-value-123 after")
    assert runlog.rewrite_masked(log.dir, Redactor(["late-value-123"])) == 1
    assert records(log.dir, "semgrep")[0]["line"] == "before [REDACTED] after"
    assert runlog.rewrite_masked(log.dir, Redactor(["late-value-123"])) == 0
    assert runlog.guess_level("Traceback (most recent call last)") == "error"
    assert runlog.guess_level("WARNING: slow") == "warn"
    assert runlog.guess_level("all good") == "info"


def test_only_stderr_is_read_for_level(tmp_path: Path):
    log = make_log(tmp_path)
    fake = FakeRunner(
        {"semgrep": lambda a: Outcome(0, '{"errors": []}\n', "Error: boom\nwarning: slow\n")}
    )
    runlog.LoggingRunner(fake, log)(["semgrep", "scan"])
    levels = {(r["stream"], r["line"]): r["level"] for r in records(log.dir, "semgrep")}
    assert levels[("stdout", '{"errors": []}')] == "info"
    assert levels[("stderr", "Error: boom")] == "error"
    assert levels[("stderr", "warning: slow")] == "warn"


def test_source_override_reaches_worker_threads(tmp_path: Path):
    from concurrent.futures import ThreadPoolExecutor

    log = make_log(tmp_path)
    runner = runlog.LoggingRunner(FakeRunner({"guarddog": lambda a: Outcome(0, "ok\n")}), log)
    with runlog.log_source("supply-chain"), ThreadPoolExecutor(2) as pool:
        call = docker_log.carry_source(lambda n: runner(["guarddog", "scan", str(n)]))
        list(pool.map(call, range(3)))
    assert (log.dir / "supply-chain.jsonl").is_file() and not (log.dir / "scan.jsonl").exists()


def test_source_override_is_per_thread(tmp_path: Path):
    import threading

    log = make_log(tmp_path)
    runner = runlog.LoggingRunner(FakeRunner({"guarddog": lambda a: Outcome(0, "ok\n")}), log)
    both_in = threading.Barrier(2, timeout=10)

    def call(label: str) -> None:
        with runlog.log_source(label):
            both_in.wait()  # both overrides are on their stacks at the same time
            runner(["guarddog", "scan", label])
            both_in.wait()

    threads = [threading.Thread(target=call, args=(n,)) for n in ("supply-chain", "zap")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    assert any("supply-chain" in r["line"] for r in records(log.dir, "supply-chain"))
    assert any("zap" in r["line"] for r in records(log.dir, "zap"))
    assert not any("zap" in r["line"] for r in records(log.dir, "supply-chain"))
