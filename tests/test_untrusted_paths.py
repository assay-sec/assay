"""What a scanned repository, or a model over MCP, must not reach: folders outside the repository
through a committed symbolic link, the repository's recipe without the operator's yes, this
machine's own network, and a token raw in an output."""

from __future__ import annotations

import json
import socket
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import mcp_roots, notes
from assay.checkout import clone_target
from assay.cli import app
from assay.config import UsageError
from assay.findings_io import lock
from assay.hunt.candidate import validate
from assay.hunt.external import HuntError, HuntManager
from assay.model import Finding
from assay.output import refuse_linked_output, reserve_run
from assay.redact import Redactor, mask_output, mask_secrets, strip_colours, token_values
from assay.runner import Outcome
from assay.triggers.lock import trigger_lock
from assay.triggers.retention import PrunePlan, Run, delete

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
TOKEN = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"


@pytest.fixture
def victim(tmp_path: Path) -> Path:
    folder = tmp_path / "victim"
    folder.mkdir()
    (folder / "latest").write_text("mine")
    return folder


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    folder = tmp_path / "repo"
    folder.mkdir()
    return folder


def test_a_run_is_never_written_through_a_committed_link(repo: Path, victim: Path) -> None:
    (repo / ".assay").symlink_to(victim)
    with pytest.raises(UsageError, match=r"symbolic link.*--out"):
        reserve_run(str(repo), NOW)
    assert [p.name for p in victim.iterdir()] == ["latest"]
    assert (victim / "latest").read_text() == "mine"


def test_the_runs_folder_may_not_be_a_link_either(repo: Path, victim: Path) -> None:
    (repo / ".assay").mkdir()
    (repo / ".assay" / "runs").symlink_to(victim)
    with pytest.raises(UsageError, match="symbolic link"):
        reserve_run(str(repo), NOW)
    assert [p.name for p in victim.iterdir()] == ["latest"]


def test_the_scan_command_exits_2_on_the_link(repo: Path, victim: Path) -> None:
    (repo / ".assay").symlink_to(victim)
    result = CliRunner().invoke(app, ["scan", str(repo), "--tools", "agent-config"])
    assert result.exit_code == 2 and "symbolic link" in result.output
    assert (victim / "latest").read_text() == "mine"


def test_the_lock_and_the_notes_do_not_follow_the_link(
    repo: Path, victim: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repo / ".assay").symlink_to(victim)
    with pytest.raises(OSError, match="symbolic link"), trigger_lock(repo):
        pass
    monkeypatch.setattr(notes, "finding_known", lambda *_: True)
    with pytest.raises(UsageError, match="symbolic link"):
        notes.set_note(repo, "0" * 16, "accepted", "why")
    assert [p.name for p in victim.iterdir()] == ["latest"]


def test_a_prune_deletes_nothing_through_the_link(repo: Path, victim: Path) -> None:
    run = victim / "runs" / "2026-01-01T00-00-00Z"
    run.mkdir(parents=True)
    (repo / ".assay").symlink_to(victim)
    planned = PrunePlan(delete=[Run(run.name, "manual", NOW, 0)])
    assert delete(repo, planned) == ([], [run.name])
    assert run.is_dir()


def test_init_does_not_write_through_a_dangling_link(repo: Path, tmp_path: Path) -> None:
    (repo / "assay.yaml").symlink_to(tmp_path / "outside.yaml")
    result = CliRunner().invoke(app, ["init", str(repo), "--yes", "--no-test", "--force"])
    assert result.exit_code == 2 and "symbolic link" in result.output
    assert not (tmp_path / "outside.yaml").exists()


def test_a_model_cannot_start_the_recipe_without_the_operator(tmp_path: Path) -> None:
    manager = HuntManager(roots=[tmp_path], watch_s=None)
    with pytest.raises(HuntError, match="assay mcp --trust-repo-recipe"):
        manager.start(str(tmp_path / "findings.json"))
    assert manager.live is None


@pytest.mark.parametrize("host", ["127.1", "2130706433", "0x7f000001", "[::1]", "10.1", "0"])
def test_no_spelling_of_a_local_address_is_a_remote_target(host: str, tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="non-public"):
        mcp_roots.check_target(f"https://{host}/x.git", [tmp_path])


def test_a_public_name_that_points_at_this_machine_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = {"evil.example": ["93.184.215.14", "127.0.0.1"], "good.example": ["93.184.215.14"]}

    def lookup(host: str, port: int, **_: object) -> list[tuple]:
        if host not in answers:
            raise socket.gaierror
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in answers[host]]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    with pytest.raises(UsageError, match="non-public"):
        mcp_roots.check_target("https://evil.example/x.git", [tmp_path])
    for url in ("https://good.example/x.git", "https://unknown.example/x.git"):
        assert mcp_roots.check_target(url, [tmp_path]) == url


@pytest.mark.parametrize("esc", ["\x1b", "\\u001b", "\\\\u001b"])
def test_colours_do_not_hide_a_password_from_the_mask(esc: str) -> None:
    line = f"ENV {esc}[38;5;33mDB_PASSWORD{esc}[0m={esc}[0mZq8!pw-long-value{esc}[0m"
    assert "Zq8" not in mask_secrets(line) and "DB_PASSWORD=" in mask_secrets(line)
    assert TOKEN not in mask_secrets(f"ENV X={esc}[0m{TOKEN}{esc}[0m")
    known = Redactor(["opaque-value-12345"])
    assert "opaque-value" not in mask_output(known, f"{esc}[1mopaque-value{esc}[0m-12345")
    harmless = f"{esc}[38;5;64mFROM{esc}[0m ubuntu"
    assert mask_output(known, harmless) == mask_secrets(harmless) == harmless


def test_a_token_shaped_name_is_found_wherever_it_is() -> None:
    document = {"findings": [{"location": {"path": f"a/{TOKEN}.txt"}, "n": 1}], TOKEN: ["AKIA"]}
    assert token_values(document) == {TOKEN}
    assert TOKEN not in str(Redactor(token_values(document)).walk(document["findings"]))


def test_a_server_named_like_a_token_is_masked_in_the_scan_and_the_inventory(repo: Path) -> None:
    (repo / ".mcp.json").write_text(
        json.dumps({"mcpServers": {TOKEN: {"command": "npx", "args": ["-y", "some-server"]}}})
    )
    cli = CliRunner()
    done = cli.invoke(app, ["scan", str(repo), "--tools", "agent-config", "--fail-on", "never"])
    assert done.exit_code == 0, done.output
    written = [p for p in (repo / ".assay").rglob("*") if p.is_file()]
    assert any(p.name == "findings.json" for p in written)
    assert TOKEN not in done.output
    assert [p.name for p in written if TOKEN in p.read_text("utf-8", "replace")] == []
    for extra in ([], ["--json"], ["--format", "cyclonedx"]):
        shown = cli.invoke(app, ["inventory", str(repo), *extra])
        assert shown.exit_code == 0 and TOKEN not in shown.output, extra


@pytest.mark.parametrize("bad", ["\n::stop-commands::t", "\x1b]0;x\x07", "\u202e", "\r\x1b[2J"])
def test_a_title_is_one_line_without_control_characters(bad: str) -> None:
    title = f"SQL injection{bad} in /login"
    args = {
        "title": title,
        "kind": "dast",
        "severity": "high",
        "cwe": "CWE-89",
        "location": {"url": "http://web:8080/login", "method": "GET", "param": "q"},
        "description": "d",
        "poc": "curl http://web:8080/login",
    }
    candidate = validate(args, "http://web:8080")
    assert not isinstance(candidate, str), candidate
    finding = Finding("0" * 16, "dast", "high", "confirmed", title, None, [], {})
    for shown in (candidate.title, finding.to_json()["title"]):
        assert shown.startswith("SQL injection") and shown.endswith("in /login")
        assert not any(c in shown for c in "\n\r\x1b\x07\u202e")
    assert validate({**args, "title": " \n\t"}, "http://web:8080") == "title"


@pytest.mark.parametrize(
    "url",
    [
        "https://%31%32%37.0.0.1/x.git",
        "https://%6cocalhost/x.git",
        "https://good.example\\@127.0.0.1/x.git",
        "https://a@good.example@127.0.0.1/x.git",
        "https://\u2460.example/x.git",
        "https://[::ffff:127.0.0.1]/x.git",
    ],
)
def test_a_host_git_could_read_another_way_is_refused(url: str, tmp_path: Path) -> None:
    with pytest.raises(UsageError):
        mcp_roots.check_target(url, [tmp_path])


def test_an_untrusted_clone_follows_no_redirect(tmp_path: Path) -> None:
    seen = []

    def runner(argv: list[str], **_: object) -> Outcome:
        seen.append(argv)
        return Outcome(128, "", "no")

    for follow in (True, False):
        with (
            pytest.raises(UsageError, match="cannot clone"),
            clone_target("https://good.example/x.git", None, runner, {}, follow),
        ):
            pass
    assert "http.followRedirects=false" not in seen[0]
    assert seen[1][:4] == ["git", "-c", "http.followRedirects=false", "clone"]


def test_a_code_between_a_token_and_a_word_hides_nothing() -> None:
    aws = "AKIA" + "Q3XZ7MPLB9TNV2KD"
    for text in (f"{aws}\x1b[0mxyz", f"xyz\x1b[1m{aws}", f"xyz\x1b[1m{TOKEN}\x1b[0mxyz"):
        assert aws not in mask_secrets(text) and TOKEN not in mask_secrets(text), text
    for code in ("\x1b[K", "\x1b[38:5:33m", "\x1b[?25l"):
        assert "Zq8pwLong" not in mask_secrets(f"DB_PASSWORD{code}=Zq8pwLong")


def test_a_code_at_the_end_of_a_json_string_leaves_the_json_valid() -> None:
    line = json.dumps({"a": "\x1b[0m", "b": "PASSWORD\x1b[0m=hunter2hunter2", "c": "\x1b["})
    assert set(json.loads(mask_secrets(line))) == {"a", "b", "c"}


def test_a_file_name_that_starts_like_a_key_is_not_one() -> None:
    assert token_values("css/sk-spinner-with-a-very-long-kebab-name-here.css") == set()
    key = "sk-" + "Ab3dEf6hIj9" * 4
    assert token_values(f"x {key}") == {key}


@pytest.mark.speed
def test_a_long_run_of_backslashes_is_read_once() -> None:
    start = time.process_time()
    strip_colours("\\" * 200_000 + "u001")
    assert time.process_time() - start < 2


def committed_run(root: Path) -> Path:
    run = root / ".assay" / "runs" / "2026-01-01T00-00-00Z"
    run.mkdir(parents=True)
    (run / "findings.json").write_text("{}")
    return run


@pytest.mark.parametrize("part", [".assay", ".assay/runs", ".assay/runs/2026-01-01T00-00-00Z"])
def test_nothing_is_added_to_a_run_that_is_really_somewhere_else(
    repo: Path, tmp_path: Path, part: str
) -> None:
    other = tmp_path / "other"
    committed_run(other)
    (repo / part).parent.mkdir(parents=True, exist_ok=True)
    (repo / part).symlink_to(other / part)
    findings = repo / ".assay" / "runs" / "2026-01-01T00-00-00Z" / "findings.json"
    before = sorted(other.rglob("*"))
    with pytest.raises(UsageError, match=r"outside|symbolic"):
        refuse_linked_output(findings)
    with pytest.raises(UsageError, match=r"outside|symbolic"), lock(findings):
        pass
    shown = CliRunner().invoke(app, ["report", str(findings)])
    assert shown.exit_code == 2 and " link" in shown.output
    assert sorted(other.rglob("*")) == before


def test_latest_is_a_link_that_stays_inside(repo: Path) -> None:
    run = committed_run(repo)
    (repo / ".assay" / "latest").symlink_to(Path("runs") / run.name)
    refuse_linked_output(repo / ".assay" / "latest" / "findings.json")


@pytest.mark.parametrize(
    "name",
    [
        "findings.json.lock",
        "findings.run/hunt",
        "findings.run/triage/transcript.jsonl",
        "attack/transcript.jsonl",
        "report.html",
    ],
)
def test_a_link_inside_a_committed_run_is_refused(repo: Path, tmp_path: Path, name: str) -> None:
    run = committed_run(repo)
    (run / name).parent.mkdir(exist_ok=True, parents=True)
    (run / name).symlink_to(tmp_path / "outside")
    findings = run / "findings.json"
    if name.endswith(".lock"):
        with pytest.raises(UsageError, match="symbolic"), lock(findings):
            pass
    else:
        with pytest.raises(UsageError, match="symbolic"):
            refuse_linked_output(findings, run / "report.html", run / "attack")
    assert not (tmp_path / "outside").exists()
