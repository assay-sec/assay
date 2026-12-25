"""What a hostile repository or pull request must not do to the person who scans it: take over an
image or a volume of theirs, receive a password from their home folder, hide a file from the gate,
or pass a gate that checked nothing."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from assay.config import HuntConfig, Price, ScanOptions
from assay.dynamic.images import project_names
from assay.dynamic.recipe import Compose, isolated
from assay.gate import EXIT_INCOMPLETE, EXIT_OK, NOTHING_RAN, Baseline, decide
from assay.globalconfig import GlobalConfig, merge_hunt
from assay.model import CoverageEntry
from assay.runner import run_binary, tool_env
from assay.scope import Scope
from assay.scope_trust import tracked_hidden, unread_changes
from assay.tools import trivy
from tests.conftest import FakeRunner, git, run_cli, trivy_handler
from tests.test_pet_s1 import SCHEMA

COMPOSE = """services:
  web:
    build: .
    image: python:3.12-slim
    volumes: ["data:/d"]
  worker:
    image: python:3.12-slim
    pull_policy: always
  db:
    image: postgres:16
volumes:
  data:
    name: someone-elses-data
    labels: {a: b}
  plain:
"""


def compose_of(text: str) -> Compose:
    return Compose(Path("/x/compose.yaml"), Path("/x"), yaml.safe_load(text))


def test_the_run_never_writes_an_image_or_volume_name_the_recipe_chose() -> None:
    compose = compose_of(COMPOSE)
    out = isolated(compose, "net", "assay-1")
    assert out["services"]["web"]["image"] == "assay-1-web"
    assert out["volumes"] == {"data": {"labels": {"a": "b"}}, "plain": None}
    assert (
        compose.data["volumes"]["data"]["name"] == "someone-elses-data"
    )  # the input is not changed
    assert project_names(compose, "assay-1") == {"web": "assay-1-web"}


def test_a_service_that_uses_the_image_of_a_built_one_gets_that_build() -> None:
    services = isolated(compose_of(COMPOSE), "net", "assay-1")["services"]
    assert services["worker"]["image"] == "assay-1-web"
    assert "pull_policy" not in services["worker"]
    assert services["db"]["image"] == "postgres:16"
    untagged = compose_of("services: {a: {build: ., image: app}, b: {image: 'app:latest'}}")
    assert untagged.built_tags("p") == {"a": "p-a", "b": "p-a"}


def test_any_service_name_gives_an_image_name_docker_accepts() -> None:
    names = ("webApp", "webapp", "a__.b_", "_", "webapp-x")
    compose = Compose(Path("/x/c"), Path("/x"), {"services": {n: {"build": "."} for n in names}})
    tags = compose.built_tags("assay-1")
    assert tags["webApp"] == "assay-1-webapp" and len(set(tags.values())) == len(names)
    assert all(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", t) for t in tags.values()), tags


def test_findings_keep_the_image_name_of_the_recipe() -> None:
    vuln = {"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1"}
    text = json.dumps({"Results": [{"Target": "run-web (debian 12)", "Vulnerabilities": [vuln]}]})
    (found,) = trivy.parse_image(text, "acme/web:1", "run-web")
    assert found.location["image"] == "acme/web:1"
    assert found.location["target"] == "acme/web:1 (debian 12)"
    assert compose_of(COMPOSE).image_names("assay-1") == {"assay-1-web": "python:3.12-slim"}


def test_trivy_does_not_see_the_home_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, work = tmp_path / "home", tmp_path / "work"
    (home / ".m2" / "repository").mkdir(parents=True)
    (home / ".m2" / "settings.xml").write_text("<password>planted</password>")
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    env = tool_env(trivy.private_env(work))
    seen = Path(env["HOME"])
    assert seen != home and not (seen / ".m2" / "settings.xml").exists()
    assert (seen / ".m2" / "repository").resolve() == (home / ".m2" / "repository").resolve()
    assert env["TRIVY_CACHE_DIR"].startswith(str(home))  # the database is not downloaded again
    assert env["GIT_ALLOW_PROTOCOL"] == "none"
    assert trivy.private_env(work)["HOME"] == str(seen)  # a second call is harmless


def test_git_refuses_a_module_source_with_that_environment(tmp_path: Path) -> None:
    out = run_binary(
        ["git", "ls-remote", "http://127.0.0.1:9/x.git"], extra_env=trivy.private_env(tmp_path)
    )
    assert out.rc != 0 and "not allowed" in out.stderr


def repo_with_base(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "r"
    (repo / ".assay").mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / ".assay" / "old.txt").write_text("in the base\n")
    git(repo, "add", "-f", "-A")
    git(repo, "commit", "-qm", "base")
    return repo, run_binary(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()


def unread(repo: Path, base: object) -> CoverageEntry | None:
    scope = Scope(presets=("worktrees",))
    held = tracked_hidden(repo, run_binary, scope)
    return unread_changes(repo, run_binary, scope, held, {"target": {"commit": base}})


@pytest.mark.parametrize("path", [".assay/deploy.py", ".claude/worktrees/x/deploy.py"])
def test_a_change_in_a_folder_the_scan_never_reads_fails_the_scan(
    tmp_path: Path, path: str
) -> None:
    repo, base = repo_with_base(tmp_path)
    assert unread(repo, base) is None  # what the base already had is not the change
    (repo / path).parent.mkdir(parents=True, exist_ok=True)
    (repo / path).write_text("TOKEN = 1\n")
    git(repo, "add", "-f", "-A")
    entry = unread(repo, base)  # staged is enough
    assert entry is not None and entry.status == "failed" and path in str(entry.reason)
    git(repo, "commit", "-qm", "head")
    assert unread(repo, base) == entry
    assert decide([], [CoverageEntry("gitleaks", "secret", "ran"), entry], "high").code == (
        EXIT_INCOMPLETE
    )


def test_a_file_named_like_the_folder_counts_and_so_does_a_folder_of_the_repository(
    tmp_path: Path,
) -> None:
    repo, _ = repo_with_base(tmp_path)
    git(repo, "rm", "-rqf", ".assay")
    git(repo, "commit", "-qm", "none")
    base = run_binary(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
    (repo / ".assay").write_text("TOKEN = 1\n")
    (repo / "svc" / ".assay").mkdir(parents=True)
    (repo / "svc" / ".assay" / "x.py").write_text("TOKEN = 1\n")
    git(repo, "add", "-f", "-A")
    root, folder = unread(repo, base), unread(repo / "svc", base)
    assert root is not None and str(root.reason).endswith(": .assay")
    assert folder is not None and str(folder.reason).endswith(": .assay/x.py")


def hostile_scan(repo: Path, tmp_path: Path, **kw: Any) -> tuple[FakeRunner, dict[str, Any], int]:
    """A real `execute` over fake scanners."""
    runner = FakeRunner({"trivy": trivy_handler('{"Results": []}')})
    opts = ScanOptions(
        target=str(repo), tools=["trivy", "licenses"], out=tmp_path / "f.json", history=False, **kw
    )
    res = run_cli(opts, runner, global_config=GlobalConfig())
    return runner, json.loads((tmp_path / "f.json").read_text()), res.code


def test_the_scan_of_a_folder_compares_with_what_its_baseline_recorded(tmp_path: Path) -> None:
    repo, _ = repo_with_base(tmp_path)
    svc = repo / "svc"
    (svc / ".assay").mkdir(parents=True)
    (svc / ".assay" / "notes.txt").write_text("mine\n")
    git(repo, "add", "-f", "-A")
    git(repo, "commit", "-qm", "notes")
    _, first, _ = hostile_scan(svc, tmp_path)
    jsonschema.validate(first, SCHEMA)
    assert first["target"]["commit"] is None  # git cannot say what changed in a folder
    baseline = Baseline("b", first)
    assert hostile_scan(svc, tmp_path, baseline=baseline)[2] == EXIT_OK
    (svc / ".assay" / "notes.txt").write_text("TOKEN = 1\n")  # the same name, another content
    git(repo, "add", "-f", "-A")
    assert hostile_scan(svc, tmp_path, baseline=baseline)[2] == EXIT_INCOMPLETE


def test_the_scan_isolates_both_trivy_runs(tmp_path: Path) -> None:
    repo, _ = repo_with_base(tmp_path)
    for untrusted in (False, True):
        runner, _, code = hostile_scan(repo, tmp_path, untrusted_repo_config=untrusted)
        calls = [
            (c, e or {})
            for c, e in zip(runner.calls, runner.envs, strict=True)
            if c[:2] == ["trivy", "fs"]
        ]
        assert code == EXIT_OK and len(calls) == 2
        assert all(e["GIT_ALLOW_PROTOCOL"] == "none" and "-home" in e["HOME"] for _, e in calls)
        assert [("--offline-scan" in c) for c, _ in calls] == [untrusted, untrusted]


@pytest.mark.parametrize("folder", [".", "svc"])
def test_the_scan_of_a_pull_request_says_what_it_did_not_read(tmp_path: Path, folder: str) -> None:
    repo, base = repo_with_base(tmp_path)
    (repo / folder / ".assay").mkdir(parents=True, exist_ok=True)
    (repo / folder / ".assay" / "deploy.py").write_text("TOKEN = 1\n")
    git(repo, "add", "-f", "-A")
    baseline = Baseline("b", {"findings": [], "coverage": [], "target": {"commit": base}})
    _, document, code = hostile_scan(repo / folder, tmp_path, baseline=baseline)
    line = next(c for c in document["coverage"] if c["tool"] == "scan-scope")
    assert code == EXIT_INCOMPLETE and ".assay/deploy.py" in line["reason"]


def test_a_file_name_cannot_write_to_the_terminal(tmp_path: Path) -> None:
    repo, base = repo_with_base(tmp_path)
    (repo / ".assay" / "a\x1b[2Jb.py").write_text("x")
    git(repo, "add", "-f", "-A")
    entry = unread(repo, base)
    assert entry is not None and "\x1b" not in str(entry.reason)


def test_removing_such_a_file_is_fine_and_an_unknown_base_is_not(tmp_path: Path) -> None:
    repo, base = repo_with_base(tmp_path)
    for unknown in (None, "0" * 40, "--output=x"):
        assert unread(repo, unknown) is not None
    (repo / ".assay" / "more.txt").write_text("x")
    git(repo, "add", "-f", "-A")
    git(repo, "commit", "-qm", "more")
    head = run_binary(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
    git(repo, "rm", "-q", ".assay/more.txt")
    assert unread(repo, head) is None
    assert unread(repo, base) is None


def skipped(*reasons: str) -> list[CoverageEntry]:
    return [CoverageEntry(f"t{i}", "sast", "skipped", r) for i, r in enumerate(reasons)]


def test_a_gate_where_no_tool_ran_does_not_pass() -> None:
    idle = skipped("disabled", "disabled by --only", "no run recipe")
    for fail_on in ("high", "never"):
        verdict = decide([], idle, fail_on)
        assert (verdict.code, verdict.reason) == (EXIT_INCOMPLETE, NOTHING_RAN)
    assert decide([], [*idle, CoverageEntry("x", "sast", "ran")], "high").code == EXIT_OK


def test_a_tool_that_found_nothing_to_read_is_an_answer() -> None:
    assert decide([], skipped("disabled", "no agent configuration"), "high").code == EXIT_OK


def test_a_repository_does_not_replace_the_price_of_the_spending_cap() -> None:
    said: list[str] = []
    mine = Price(input_per_mtok=3, output_per_mtok=15)
    free = HuntConfig(price=Price(input_per_mtok=0, output_per_mtok=0))
    assert merge_hunt(free, HuntConfig(price=mine, max_usd=2), warn=said.append).price == mine
    assert len(said) == 1 and "hunt.price" in said[0]
    assert merge_hunt(HuntConfig(price=mine), None, warn=said.append).price == mine
    assert len(said) == 1  # without a global price the one of the project's own file is used
