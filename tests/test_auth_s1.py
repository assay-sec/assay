"""authenticated-target S1: the token the target prints becomes the session of ZAP and Nuclei
(criteria 1-7). Fake Docker and recorded log lines; the real target is in test_real_auth.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from assay.config import UsageError, parse_recipe
from assay.dynamic import docker as images
from assay.dynamic import zapplan
from assay.dynamic.login import extract_token, is_logged_out
from assay.runner import Outcome
from tests.test_s5_dynamic import (
    COMPOSE,
    FakeClock,
    FakeDocker,
    entry,
    scan,
    trivy_with_image,
)

TOKEN = "AbCdEf123456_-xyz"
LOG_LINE = f"web  | 2026-11-19T10:00:00Z Open http 127.0.0.1:4242 ?token={TOKEN}\n"
AUTH = {"method": "log_token", "service": "web", "token_regex": "token=([A-Za-z0-9_-]+)"}


def recipe_yaml(auth: dict | None) -> str:
    run = {"compose": "compose.yaml", "base_url": "http://web:80", "ready": {"timeout_s": 60}}
    if auth is not None:
        run["auth"] = auth
    return yaml.safe_dump({"run": run})


class AuthDocker(FakeDocker):
    """The target prints the token from `log_after` seconds on, and answers the session probe
    (a curl container whose header file was copied in) with `probe_status`."""

    def __init__(self, *, log_after: float = 0.0, probe_status: str = "302", **kw) -> None:
        super().__init__(**kw)
        self.log_after = log_after
        self.probe_status = probe_status
        self.probe_headers: list[str] = []

    def compose(self, project, file, project_dir, *args, timeout=0.0) -> Outcome:
        if args and args[0] == "logs" and args[-1] == "web":
            self.calls.append(("compose", *args))
            now = self.clock.t if self.clock else 0.0
            return Outcome(0, LOG_LINE if now >= self.log_after else "web | booting\n")
        return super().compose(project, file, project_dir, *args, timeout=timeout)

    def header_probe(self, name: str) -> Outcome:
        self.probe_headers.append(self.header_files[name])
        return Outcome(0, f"\n{self.probe_status}")


@pytest.fixture
def auth_dir(tmp_path: Path) -> Path:
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(recipe_yaml(AUTH))
    return target


def run_scan(auth_dir: Path, tmp_path: Path, docker: FakeDocker, **kw):
    clock = docker.clock or FakeClock()
    docker.clock = clock
    return scan(auth_dir, tmp_path, docker, runner=trivy_with_image(), clock=clock, **kw)


# criterion 1
def test_token_is_group_1_of_the_first_matching_line():
    log = "web | starting\nweb | Open http 127.0.0.1:4242 ?token=AbC123_-x\nweb | token=Other999\n"
    assert extract_token(log, "token=([A-Za-z0-9_-]+)") == "AbC123_-x"
    assert extract_token("web | nothing here\n", "token=([A-Za-z0-9_-]+)") is None


def test_token_read_from_the_service_log_after_ready(auth_dir: Path, tmp_path: Path):
    docker = AuthDocker()
    doc, result = run_scan(auth_dir, tmp_path, docker)
    assert entry(doc, "zap", "dast")["status"] == "ran"
    assert docker.probe_headers == [f"Authorization: Bearer {TOKEN}"]
    names = docker.names()
    ready = max(
        i
        for i, c in enumerate(docker.calls)
        if c[0] == "container" and c[1] == "run" and images.CURL_IMAGE in c
    )
    logs = [i for i, c in enumerate(docker.calls) if c[:2] == ("compose", "logs") and "web" in c]
    assert logs and min(logs) < names.index("container-create")
    assert ready >= 0 and result.code in (0, 1)


# criterion 2
def test_no_token_in_the_log_fails_the_dynamic_tools_and_keeps_static(
    auth_dir: Path, tmp_path: Path
):
    clock = FakeClock()
    docker = AuthDocker(log_after=10_000, clock=clock)
    doc, result = run_scan(auth_dir, tmp_path, docker)
    for tool in ("zap", "nuclei"):
        e = entry(doc, tool, "dast")
        assert e["status"] == "failed"
        assert e["reason"] == "login failed: token not found in web log"
    assert entry(doc, "trivy", "sca")["status"] == "ran"  # the static stage is kept
    assert "also incomplete: nuclei, zap failed" in result.out
    assert clock.t >= 60  # waited ready.timeout_s
    assert not any(c[:2] == ("container", "create") for c in docker.calls)  # ZAP never started
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls
    # with nothing else failing the gate, the unseen surface makes the run exit 3
    _doc, only_dast = run_scan(
        auth_dir, tmp_path, AuthDocker(log_after=10_000, clock=FakeClock()), tools=("zap", "nuclei")
    )
    assert only_dast.code == 3


def test_token_that_shows_up_late_is_found_within_the_timeout(auth_dir: Path, tmp_path: Path):
    clock = FakeClock()
    doc, _ = run_scan(auth_dir, tmp_path, AuthDocker(log_after=30, clock=clock))
    assert entry(doc, "zap", "dast")["status"] == "ran"


# criterion 3
@pytest.mark.parametrize(
    ("rule", "status", "body", "out"),
    [
        ("status:401", 401, "", True),
        ("status:401", 302, "", False),
        ("status:401", None, "", False),
        ("regex:please log in", 200, "<p>Please log in</p>", False),
        ("regex:[Pp]lease log in", 200, "<p>Please log in</p>", True),
    ],
)
def test_logged_out_rule(rule: str, status: int | None, body: str, out: bool):
    assert is_logged_out(rule, status, body) is out


def test_rejected_session_fails_with_session_rejected(auth_dir: Path, tmp_path: Path):
    docker = AuthDocker(probe_status="401")
    doc, result = run_scan(auth_dir, tmp_path, docker)
    for tool in ("zap", "nuclei"):
        assert entry(doc, tool, "dast")["reason"] == "login failed: session rejected"
    assert "also incomplete: nuclei, zap failed" in result.out


def test_logged_out_regex_in_the_body_rejects_a_200(auth_dir: Path, tmp_path: Path):
    (auth_dir / "assay.yaml").write_text(recipe_yaml({**AUTH, "logged_out": "regex:Sign in"}))

    class Body(AuthDocker):
        def header_probe(self, name):
            return Outcome(0, "<h1>Sign in</h1>\n200")

    doc, _ = run_scan(auth_dir, tmp_path, Body())
    assert entry(doc, "zap", "dast")["reason"] == "login failed: session rejected"


# criterion 4
def test_zap_plan_sends_the_header_on_every_request_and_the_ledger_says_so(
    auth_dir: Path, tmp_path: Path
):
    docker = AuthDocker()
    doc, _ = run_scan(auth_dir, tmp_path, docker)
    plan = docker.zap_plan
    replacer = plan["jobs"][0]
    assert replacer["type"] == "replacer"
    (rule,) = replacer["rules"]
    assert (rule["matchType"], rule["matchString"]) == ("req_header", "Authorization")
    assert rule["replacementString"] == f"Bearer {TOKEN}"
    assert [j["type"] for j in plan["jobs"]] == [
        "replacer",
        "spider",
        "spiderAjax",
        "passiveScan-wait",
        "export",
        "report",
    ]
    context = plan["env"]["contexts"][0]
    assert context["urls"] == ["http://web/"]
    assert any("logout" in p for p in context["excludePaths"])
    assert "auth: log_token, identities: user" in entry(doc, "zap", "dast")["notes"]
    assert "auth: log_token, identities: user" in entry(doc, "nuclei", "dast")["notes"]


def test_custom_send_header(auth_dir: Path, tmp_path: Path):
    (auth_dir / "assay.yaml").write_text(
        recipe_yaml({**AUTH, "send": "X-Api-Key: {token}", "exclude": ["/admin/.*"]})
    )
    docker = AuthDocker()
    run_scan(auth_dir, tmp_path, docker)
    rule = docker.zap_plan["jobs"][0]["rules"][0]
    assert (rule["matchString"], rule["replacementString"]) == ("X-Api-Key", TOKEN)
    assert docker.probe_headers == [f"X-Api-Key: {TOKEN}"]
    assert "http://web(?:/admin/.*).*" in docker.zap_plan["env"]["contexts"][0]["excludePaths"]


# criterion 5
def test_nuclei_gets_the_same_header_with_its_header_flag(auth_dir: Path, tmp_path: Path):
    docker = AuthDocker()
    run_scan(auth_dir, tmp_path, docker)
    nuclei = next(c for c in docker.calls if c[0] == "container" and "-u" in c)
    assert nuclei[nuclei.index("-H") + 1] == images.HEADER_PATH  # nuclei reads the file
    name = nuclei[nuclei.index("--name") + 1]
    assert docker.header_files[name] == f"Authorization: Bearer {TOKEN}"


# the header holds the token: no docker argv on the host may carry it (`ps` shows argv)
def test_no_docker_argv_carries_the_token_or_the_header(auth_dir: Path, tmp_path: Path):
    docker = AuthDocker()
    run_scan(auth_dir, tmp_path, docker)
    assert docker.probe_headers == [f"Authorization: Bearer {TOKEN}"]  # the probe ran with it
    assert any(c[0] == "container" and "-u" in c for c in docker.calls)  # and so did Nuclei
    assert len(docker.header_files) == 2  # the probe and Nuclei
    for call in docker.calls:
        assert not any(TOKEN in arg for arg in call), call
    assert not any(c[:2] == ("container", "run") and "-H" in c for c in docker.calls)


# criterion 6
def test_the_token_is_written_nowhere(auth_dir: Path, tmp_path: Path):
    docker = AuthDocker(
        nuclei_jsonl=json.dumps(
            {
                "template-id": "t",
                "info": {"name": "n", "severity": "low"},
                "matched-at": f"http://web:80/?token={TOKEN}",
            }
        )
        + "\n"
    )
    doc, result = run_scan(auth_dir, tmp_path, docker)
    assert doc is not None
    assert TOKEN not in json.dumps(doc)
    assert TOKEN not in result.out + result.err
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.suffix in (".json", ".log", ".out", ".txt", ".yaml", ".sarif"):
            if path.name in ("compose.yaml", "assay.yaml", "compose.assay.yaml"):
                continue
            assert TOKEN not in path.read_text(errors="replace"), path
    run_dir = tmp_path / "f.run"
    assert "?token=[REDACTED]" in (run_dir / "target" / "web.log").read_text()
    assert not list(run_dir.rglob(zapplan.PLAN_FILE))


def test_the_plan_is_deleted_once_copied(auth_dir: Path, tmp_path: Path):
    class Spy(AuthDocker):
        def __init__(self) -> None:
            super().__init__()
            self.copied_from: Path | None = None
            self.left_at_start: bool | None = None

        def container(self, *args, timeout=0.0):
            if args[0] == "cp" and args[1].endswith("/.") and args[2].endswith(":/zap/wrk"):
                self.copied_from = Path(args[1][:-1])
            if args[0] == "start" and self.copied_from is not None:
                self.left_at_start = (self.copied_from / "plan.yaml").exists()
            return super().container(*args, timeout=timeout)

    spy = Spy()
    run_scan(auth_dir, tmp_path, spy)
    assert spy.left_at_start is False


def test_a_short_token_is_refused_because_it_could_not_be_masked(auth_dir: Path, tmp_path: Path):
    (auth_dir / "assay.yaml").write_text(recipe_yaml({**AUTH, "token_regex": "token=(\\w{3})"}))
    doc, _ = run_scan(auth_dir, tmp_path, AuthDocker())
    assert entry(doc, "zap", "dast")["reason"].startswith("login failed: token too short")


# criterion 7
def test_without_auth_the_same_plan_runs_without_a_session(tmp_path: Path):
    target = tmp_path / "plain"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(recipe_yaml(None))
    docker = AuthDocker()
    doc, _ = run_scan(target, tmp_path, docker)
    assert [j["type"] for j in docker.zap_plan["jobs"]] == [
        "spider",
        "spiderAjax",
        "passiveScan-wait",
        "export",
        "report",
    ]
    assert "excludePaths" not in docker.zap_plan["env"]["contexts"][0]
    assert docker.probe_headers == []
    assert docker.header_files == {}
    assert not any(n.startswith("auth:") for n in entry(doc, "zap", "dast")["notes"])
    nuclei = next(c for c in docker.calls if c[0] == "container" and "-u" in c)
    assert "-H" not in nuclei
    docker = AuthDocker()
    run_scan(target, tmp_path, docker, active=True)
    assert "activeScan" in [j["type"] for j in docker.zap_plan["jobs"]]


# door 1: the block's shape
def test_door_1_shapes_validate():
    base = {"compose": "c.yaml", "base_url": "http://web"}
    login = {
        "method": "login",
        "url": "/rest/user/login",
        "format": "json",
        "fields": {"username": "email", "password": "password"},
        "token_from": "json:authentication.token",
        "users": {
            "user": {"username": "a@x", "password": "pw-user-1"},
            "admin": {"username": "b@x", "password": "pw-admin-1"},
        },
        "logged_out": "regex:Sign in",
        "exclude": ["/logout"],
    }
    header = {"method": "header", "users": {"user": {"header_env": "TARGET_USER_HEADER"}}}
    for auth in (AUTH, login, header):
        assert parse_recipe({**base, "auth": auth}, "f").auth.method == auth["method"]
    parsed = parse_recipe({**base, "auth": AUTH}, "f").auth
    assert parsed.send == "Authorization: Bearer {token}" and parsed.logged_out == "status:401"


@pytest.mark.parametrize(
    ("auth", "named"),
    [
        ({**AUTH, "tokn_regex": "x"}, "tokn_regex"),
        ({**AUTH, "url": "/x"}, "url"),
        ({"method": "header", "users": {"user": {"header_env": "A"}}, "service": "web"}, "service"),
        ({"method": "login", "url": "/l"}, "format"),
        ({"method": "cookie"}, "method"),
        ({**AUTH, "token_regex": "token=[a-z]+"}, "token_regex"),
        ({**AUTH, "logged_out": "code:401"}, "logged_out"),
        ({**AUTH, "send": "no-token-here"}, "send"),
        ({**AUTH, "exclude": ["("]}, "exclude"),
    ],
)
def test_invalid_auth_names_the_key(auth: dict, named: str):
    with pytest.raises(UsageError) as exc:
        parse_recipe({"compose": "c", "base_url": "http://web", "auth": auth}, "assay.yaml")
    assert "run.auth" in str(exc.value) and named in str(exc.value)
    assert "\n" not in str(exc.value)


def test_invalid_auth_exits_2_before_any_container(auth_dir: Path, tmp_path: Path):
    (auth_dir / "assay.yaml").write_text(recipe_yaml({**AUTH, "tokn_regex": "x"}))
    docker = AuthDocker()
    doc, result = run_scan(auth_dir, tmp_path, docker)
    assert result.code == 2 and doc is None
    assert "tokn_regex" in result.err
    assert docker.calls == []


def test_auth_service_must_be_a_recipe_service(auth_dir: Path, tmp_path: Path):
    (auth_dir / "assay.yaml").write_text(recipe_yaml({**AUTH, "service": "nobody"}))
    docker = AuthDocker()
    _doc, result = run_scan(auth_dir, tmp_path, docker)
    assert result.code == 2 and "run.auth.service 'nobody'" in result.err
    assert docker.calls == []
