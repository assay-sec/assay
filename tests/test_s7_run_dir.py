"""S7: the run's trail stays for the agent that comes next (criteria 48-52; 52 is in S6)."""

from __future__ import annotations

import json
from pathlib import Path

from assay.config import ScanOptions
from assay.runner import Outcome
from tests.conftest import FakeRunner, default_handlers, fixture, run_cli, trivy_handler
from tests.test_s2_secrets import VALUES
from tests.test_s2_secrets import handlers as secret_handlers
from tests.test_s5_dynamic import ASSAY_YAML, COMPOSE, FakeClock, FakeDocker, trivy_with_image


def scan(target: Path, out: Path, runner: FakeRunner, tools: list[str], **deps):
    opts = ScanOptions(target=str(target), out=out, tools=tools, trust_repo_recipe=True)
    return run_cli(opts, runner, **deps)


# criterion 48
def test_run_dir_next_to_default_output(git_repo: Path, tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    opts = ScanOptions(target=str(git_repo), tools=["trivy", "gitleaks"])
    run_cli(opts, FakeRunner(default_handlers()))
    (findings,) = (git_repo / ".assay" / "runs").glob("*/findings.json")
    run = findings.parent / "findings.run" / "tools"
    assert (run / "trivy.out").read_text() == fixture("trivy", "fs.json")
    assert (run / "gitleaks.out").exists()
    assert (run / "trivy.log").exists() and (run / "gitleaks.log").exists()


def test_run_dir_follows_out(git_repo: Path, tmp_path: Path):
    out = tmp_path / "out" / "a.json"
    scan(git_repo, out, FakeRunner(default_handlers()), ["trivy", "gitleaks"])
    assert (tmp_path / "out" / "a.run" / "tools" / "trivy.out").exists()


def test_failed_tool_log_holds_the_reason(git_repo: Path, tmp_path: Path):
    handlers = default_handlers()
    handlers["trivy"] = trivy_handler("", rc=1, stderr="FATAL DB error: download failed")
    out = tmp_path / "f.json"
    scan(git_repo, out, FakeRunner(handlers), ["trivy", "gitleaks"])
    log = (tmp_path / "f.run" / "tools" / "trivy.log").read_text()
    assert "DB error: download failed" in log
    assert "failed: trivy exited 1" in log


# criterion 49
def test_target_logs_and_zap_urls_are_kept(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    out = tmp_path / "f.json"
    scan(
        target,
        out,
        trivy_with_image(),
        ["trivy", "zap", "nuclei"],
        docker=FakeDocker(),
        clock=FakeClock(),
    )
    run = tmp_path / "f.run"
    assert (run / "target" / "web.log").read_text() == "web | started\n"
    assert (run / "target" / "db.log").exists()
    assert "http://web:80/robots.txt" in (run / "dast" / "urls.txt").read_text()
    assert (run / "tools" / "zap.out").exists()
    assert (run / "tools" / "trivy-image.out").exists()


# criterion 50
def test_every_file_in_the_run_dir_is_masked(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(git_repo, out, FakeRunner(secret_handlers()), ["gitleaks", "trufflehog"])
    raw = (tmp_path / "f.run" / "tools" / "trufflehog.out").read_text()
    assert '"Raw": "[REDACTED]"' in raw or '"Raw":"[REDACTED]"' in raw
    for path in (tmp_path / "f.run").rglob("*"):
        if path.is_file():
            text = path.read_text()
            for value in VALUES:
                assert value not in text, path


def test_secret_printed_by_the_target_is_masked_in_its_log(tmp_path: Path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)

    class Leaky(FakeDocker):
        def compose(self, project, file, project_dir, *args, timeout=0.0):
            if args and args[0] == "logs":
                self.calls.append(("compose", *args))
                from assay.runner import Outcome

                return Outcome(0, f"booting with key {VALUES[0]}\n")
            return super().compose(project, file, project_dir, *args, timeout=timeout)

    handlers = secret_handlers()
    image_runner = trivy_with_image()
    handlers["trivy"] = image_runner.handlers["trivy"]
    out = tmp_path / "f.json"
    scan(
        target,
        out,
        FakeRunner(handlers),
        ["trivy", "gitleaks", "trufflehog", "zap"],
        docker=Leaky(),
        clock=FakeClock(),
    )
    log = (tmp_path / "f.run" / "target" / "web.log").read_text()
    assert VALUES[0] not in log
    assert "[REDACTED]" in log


# criterion 51
def test_each_coverage_entry_names_its_log_relative_to_findings(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    scan(git_repo, out, FakeRunner(default_handlers()), ["trivy", "gitleaks"])
    doc = json.loads(out.read_text())
    for entry in doc["coverage"]:
        assert entry["log"].startswith("f.run/tools/")
        assert (tmp_path / entry["log"]).exists(), entry
    image = next(c for c in doc["coverage"] if c["kind"] == "image")
    assert image["log"] == "f.run/tools/trivy-image.log"


def test_previous_run_dir_is_replaced(git_repo: Path, tmp_path: Path):
    out = tmp_path / "f.json"
    stale = tmp_path / "f.run" / "tools" / "old.out"
    stale.parent.mkdir(parents=True)
    stale.write_text("stale")
    scan(git_repo, out, FakeRunner(default_handlers()), ["trivy"])
    assert not stale.exists()


TOKEN = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"  # 43 characters
AWS_KEY = "AKIA" + "QYLPMN5HHHFPZAM2"


def _scan_with_target_log(tmp_path: Path, log: str, runner: FakeRunner):
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    out = tmp_path / "f.json"
    scan(
        target,
        out,
        runner,
        ["trivy", "zap"],
        docker=FakeDocker(logs={"web": log}),
        clock=FakeClock(),
    )
    return out, tmp_path / "f.run"


def _everything(out: Path, run: Path) -> str:
    return out.read_text() + "".join(p.read_text() for p in run.rglob("*") if p.is_file())


def test_token_in_a_target_log_is_masked_without_gitleaks(tmp_path: Path):
    log = f"web | Open http://127.0.0.1:4242/?token={TOKEN}\nweb | GET /?page=2\n"
    out, run = _scan_with_target_log(tmp_path, log, trivy_with_image())
    assert TOKEN not in _everything(out, run)
    assert "?page=2" in (run / "target" / "web.log").read_text()
    notes = [n for c in json.loads(out.read_text())["coverage"] for n in c.get("notes", [])]
    assert "secret masking limited: gitleaks not installed" in notes


def test_gitleaks_pass_over_the_run_dir_masks_what_the_target_prints(tmp_path: Path):
    log = f"web | aws key {AWS_KEY} loaded\n"

    def gitleaks(argv: list[str]) -> Outcome:
        found = Path(argv[argv.index("dir") + 1])
        text = "".join(p.read_text() for p in found.rglob("*.log") if p.is_file())
        leaks = [{"Secret": AWS_KEY}] if AWS_KEY in text else []
        Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps(leaks))
        return Outcome(2 if leaks else 0)

    runner = trivy_with_image()
    runner.handlers["gitleaks"] = gitleaks
    out, run = _scan_with_target_log(tmp_path, log, runner)
    assert AWS_KEY not in _everything(out, run)
    assert "[REDACTED]" in (run / "target" / "web.log").read_text()
    notes = [n for c in json.loads(out.read_text())["coverage"] for n in c.get("notes", [])]
    assert "secret masking limited: gitleaks not installed" not in notes


def test_credential_query_parameters_are_masked_in_zap_urls(tmp_path: Path):
    from assay.redact import mask_query_secrets

    text = "http://a/?Token=short&page=2&x=1&API_KEY=k3y&monkey=1\nhttp://a/?auth=zz#f"
    assert mask_query_secrets(text) == (
        "http://a/?Token=[REDACTED]&page=2&x=1&API_KEY=[REDACTED]&monkey=1\n"
        "http://a/?auth=[REDACTED]#f"
    )
