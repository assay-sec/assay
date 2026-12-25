"""authenticated-target fix pass: F1 (hunt validates run.auth, a login never drops an identity),
F2 (the hunter ledger note), F6 (the brief names `_USERNAME` only for `login`) and the tests that
kill the surviving mutations of review.md. Fake Docker, no model, no network."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from assay.config import HeaderAuth, LoginAuth, LogTokenAuth, UsageError, parse_recipe
from assay.dynamic import zapplan
from assay.dynamic.login import log_in
from assay.dynamic.target import Reply
from assay.hunt.auth import brief_note
from assay.hunt.external import HuntManager
from assay.hunt.run import HuntDeps
from assay.mcp_server import build_server
from assay.redact import Redactor
from tests.conftest import FakeRunner
from tests.test_auth_s1 import recipe_yaml
from tests.test_auth_s2 import LOGIN, LoginDocker, login_dir, set_auth
from tests.test_auth_s4 import run_scan
from tests.test_auth_s5_hunter import AuthDocker, Logins, scan
from tests.test_h1_hunt_session import deps_for, hunt, ledger
from tests.test_h5_hunt_external import Ticks, call, manager
from tests.test_s5_dynamic import FakeClock

__all__ = ["login_dir", "scan"]

HEADER_RECIPE = {
    "method": "header",
    "users": {"user": {"header_env": "FP_USER"}, "admin": {"header_env": "FP_ADMIN"}},
}
USER_HDR = "Authorization: Bearer fp-user-token-Zq9Lm3"
ADMIN_HDR = "X-Api-Key: fp-admin-token-Zq9Lm3"


def set_recipe_auth(scan_path: Path, auth: dict[str, Any] | None) -> None:
    target = Path(json.loads(scan_path.read_text())["target"]["source"])
    data = yaml.safe_load((target / "assay.yaml").read_text())
    if auth is None:
        data["run"].pop("auth", None)
    else:
        data["run"]["auth"] = auth
    (target / "assay.yaml").write_text(yaml.safe_dump(data))


def mcp_server(docker: AuthDocker, login: Any = None) -> Any:
    deps = HuntDeps(
        runner=FakeRunner(), docker=docker, clock=FakeClock(), env={}, login=login or Logins()
    )
    hunts = HuntManager(deps, trust_repo_recipe=True, clock=Ticks(), watch_s=None)
    return build_server(hunts=hunts)


# -- F1: `assay hunt` embedded ---------------------------------------------------------------


@pytest.mark.parametrize("missing", ["FP_USER", "FP_ADMIN"])
def test_f1_hunt_with_an_unset_header_variable_exits_2_naming_it_before_any_container(
    scan: Path, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    set_recipe_auth(scan, HEADER_RECIPE)
    monkeypatch.setenv("FP_USER", USER_HDR)
    monkeypatch.setenv("FP_ADMIN", ADMIN_HDR)
    monkeypatch.delenv(missing)
    docker = AuthDocker()
    deps, made = deps_for(docker)
    code, _, err = hunt(scan, deps)
    assert code == 2 and missing in err, err
    assert docker.calls == [] and made == []


def test_f1_hunt_with_the_header_method_logs_in_with_the_variables(
    scan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_recipe_auth(scan, HEADER_RECIPE)
    monkeypatch.setenv("FP_USER", USER_HDR)
    monkeypatch.setenv("FP_ADMIN", ADMIN_HDR)
    docker = AuthDocker()
    deps, made = deps_for(docker, lambda t: t.box_exec("id"), login=Logins())
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    got = ledger(scan)
    assert got["status"] == "ran"
    assert "auth: header, identities: user, admin" in got["notes"]  # F2
    assert "_USERNAME" not in made[0].brief  # F6: no credentials with `header`


# -- F1: the MCP session ---------------------------------------------------------------------


def test_f1_mcp_hunt_start_with_an_unset_header_variable_is_invalid_and_starts_nothing(
    scan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_recipe_auth(scan, HEADER_RECIPE)
    monkeypatch.setenv("FP_USER", USER_HDR)
    monkeypatch.delenv("FP_ADMIN", raising=False)
    docker = AuthDocker()
    server = build_server(hunts=manager(docker))
    err, text = call(server, "hunt_start", {"findings_path": str(scan)})
    assert err and text.startswith("invalid:") and "FP_ADMIN" in text
    assert docker.calls == []


def test_f1_mcp_session_with_run_auth_logs_in_and_the_ledger_carries_the_note(
    scan: Path,
) -> None:
    logins, docker = Logins(), AuthDocker()
    server = mcp_server(docker, logins)
    err, started = call(server, "hunt_start", {"findings_path": str(scan)})
    assert not err, started
    assert logins.calls == 1 and len(docker.box_env) == 1
    assert "identities are: user, admin" in started["brief"]
    assert "_USERNAME" not in started["brief"]
    assert "Bearer" not in started["brief"]
    err, done = call(server, "hunt_finish", {"session_id": started["session_id"]})
    assert not err, done
    assert "auth: log_token, identities: user" in ledger(scan)["notes"]


def test_f1_mcp_failed_login_is_a_failed_ledger_entry_with_the_note(scan: Path) -> None:
    server = mcp_server(AuthDocker(), Logins(fail="session rejected"))
    err, text = call(server, "hunt_start", {"findings_path": str(scan)})
    assert err and "login failed: session rejected" in text
    got = ledger(scan)
    assert got["status"] == "failed" and got["reason"] == "login failed: session rejected"
    assert "auth: log_token, identities: user" in got["notes"]


# -- F2 --------------------------------------------------------------------------------------


def test_f2_the_embedded_hunter_entry_carries_method_and_identities(scan: Path) -> None:
    deps, _ = deps_for(AuthDocker(), lambda t: t.box_exec("id"), login=Logins())
    hunt(scan, deps)
    assert "auth: log_token, identities: user" in ledger(scan)["notes"]


def test_f2_a_failed_login_entry_still_says_which_auth_was_declared(scan: Path) -> None:
    deps, _ = deps_for(AuthDocker(), login=Logins(fail="session rejected"))
    hunt(scan, deps)
    assert "auth: log_token, identities: user" in ledger(scan)["notes"]


def test_f2_no_auth_means_no_note(scan: Path) -> None:
    set_recipe_auth(scan, None)
    deps, _ = deps_for(AuthDocker(), lambda t: t.box_exec("id"))
    hunt(scan, deps)
    assert not any(n.startswith("auth:") for n in ledger(scan).get("notes", []))


# -- F1: log_in never ok with a dropped identity ---------------------------------------------


class HeaderStack:
    """Just what the `header` method needs: a probe that answers `status`."""

    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.headers: list[str] = []

    def request(self, header: str) -> tuple[int, str]:
        self.headers.append(header)
        return self.status, ""


def header_auth() -> HeaderAuth:
    parsed = parse_recipe(
        {"compose": "c", "base_url": "http://web", "auth": HEADER_RECIPE}, "assay.yaml"
    ).auth
    assert isinstance(parsed, HeaderAuth)
    return parsed


def test_f1_header_login_with_no_variable_set_fails_instead_of_ok_with_zero_sessions() -> None:
    outcome = log_in(HeaderStack(), header_auth(), Redactor(), {})
    assert not outcome.ok
    assert "FP_USER" in (outcome.failure or "")
    assert outcome.sessions == {}


def test_f1_a_declared_admin_without_its_variable_fails_naming_it() -> None:
    stack = HeaderStack()
    outcome = log_in(stack, header_auth(), Redactor(), {"FP_USER": USER_HDR})
    assert not outcome.ok
    assert "admin" in (outcome.failure or "") and "FP_ADMIN" in (outcome.failure or "")
    assert stack.headers == []  # nothing was sent before the declaration was whole


def test_f1_both_variables_set_gives_both_sessions() -> None:
    env = {"FP_USER": USER_HDR, "FP_ADMIN": ADMIN_HDR}
    outcome = log_in(HeaderStack(), header_auth(), Redactor(), env)
    assert outcome.ok and sorted(outcome.sessions) == ["admin", "user"]


# -- F6 --------------------------------------------------------------------------------------


def test_f6_username_and_password_variables_are_named_only_for_login() -> None:
    assert "_USERNAME" in brief_note(["user"], "login")
    assert "_PASSWORD" in brief_note(["user"], "login")
    for method in ("log_token", "header", None):
        note = brief_note(["user", "admin"], method)
        assert "$ASSAY_AUTH_USER_HEADER" in note and "$ASSAY_AUTH_ADMIN_HEADER" in note
        assert "_USERNAME" not in note and "_PASSWORD" not in note


# -- surviving mutations of review.md --------------------------------------------------------


def test_the_spiders_run_as_the_user_with_login(login_dir: Path, tmp_path: Path) -> None:
    set_auth(login_dir, LOGIN)
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker, active=True)
    jobs = {j["type"]: j["parameters"] for j in docker.zap_plan["jobs"]}
    for kind in ("spider", "spiderAjax", "activeScan"):
        assert jobs[kind]["user"] == zapplan.USER_NAME, kind


def test_without_auth_no_job_runs_as_a_user(login_dir: Path, tmp_path: Path) -> None:
    (login_dir / "assay.yaml").write_text(recipe_yaml(None))
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    assert not any("user" in j["parameters"] for j in docker.zap_plan["jobs"])


def test_unique_urls_keeps_each_url_once_sorted() -> None:
    text = "http://web/b\nhttp://web/a\n\nhttp://web/b\n  http://web/a  \n"
    assert zapplan.unique_urls(text) == "http://web/a\nhttp://web/b\n"


TOKEN = "Zq9Lm3Xv7T-plain-token"


class TokenStack:
    """A stack whose service log prints the token in a form no `?token=` rule masks."""

    def __init__(self) -> None:
        self.recipe = SimpleNamespace(ready=SimpleNamespace(timeout_s=1))
        self.clock = SimpleNamespace(now=lambda: 0.0, sleep=lambda s: None)

    def service_log(self, service: str) -> str:
        return f'web | {{"session": "{TOKEN}"}}\n'

    def request(self, header: str) -> tuple[int, str]:
        return 200, ""

    def post(self, url: str, form: str, body: str) -> Reply:
        return Reply(200, [], json.dumps({"authentication": {"token": TOKEN}}))


def test_log_token_registers_the_token_with_the_redactor() -> None:
    auth = LogTokenAuth(method="log_token", service="web", token_regex='"session": "([\\w-]+)"')
    redactor = Redactor()
    outcome = log_in(TokenStack(), auth, redactor)
    assert outcome.ok
    assert redactor.text(f"seen {TOKEN} here") == "seen [REDACTED] here"


def test_login_registers_the_token_and_the_passwords_with_the_redactor() -> None:
    parsed = parse_recipe({"compose": "c", "base_url": "http://web", "auth": LOGIN}, "a.yaml").auth
    assert isinstance(parsed, LoginAuth)
    parsed = parsed.model_copy(update={"token_from": "json:authentication.token"})
    redactor = Redactor()
    outcome = log_in(TokenStack(), parsed, redactor)
    assert outcome.ok, outcome.failure
    assert redactor.text(f"x {TOKEN} y") == "x [REDACTED] y"
    for creds in (parsed.users.user, parsed.users.admin):
        if creds is not None:
            assert redactor.text(f"pw {creds.password}") == "pw [REDACTED]"


@pytest.mark.parametrize("rule", ["regex:(", "regex:", "regex:[a-"])
def test_an_invalid_logged_out_regex_is_refused_naming_the_key(rule: str) -> None:
    auth = {"method": "log_token", "service": "web", "token_regex": "t=(\\w+)", "logged_out": rule}
    with pytest.raises(UsageError) as exc:
        parse_recipe({"compose": "c", "base_url": "http://web", "auth": auth}, "assay.yaml")
    assert "run.auth" in str(exc.value) and "logged_out" in str(exc.value)


def test_an_invalid_logged_out_regex_exits_2_before_any_container(
    login_dir: Path, tmp_path: Path
) -> None:
    set_auth(login_dir, {**LOGIN, "logged_out": "regex:("})
    docker = LoginDocker()
    _doc, result = run_scan(login_dir, tmp_path, docker)
    assert result.code == 2 and "logged_out" in result.err
    assert docker.calls == []


# -- F3: `run.auth.visit` (logged-in endpoints a single-page app never links to) -------------


def test_visit_paths_are_requested_once_as_user_before_the_spiders(
    login_dir: Path, tmp_path: Path
) -> None:
    set_auth(login_dir, {**LOGIN, "visit": ["/rest/user/whoami", "/rest/basket/1"]})
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    types = [j["type"] for j in docker.zap_plan["jobs"]]
    assert types.index("requestor") < types.index("spider")
    job = docker.zap_plan["jobs"][types.index("requestor")]
    assert job["parameters"] == {"user": "user"}
    assert job["requests"] == [
        {"url": "http://web/rest/user/whoami", "method": "GET", "responseCode": 200},
        {"url": "http://web/rest/basket/1", "method": "GET", "responseCode": 200},
    ]


def test_without_visit_there_is_no_requestor_job(login_dir: Path, tmp_path: Path) -> None:
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    assert "requestor" not in [j["type"] for j in docker.zap_plan["jobs"]]


@pytest.mark.parametrize("bad", ["rest/x", "/a b", ""])
def test_a_visit_entry_must_be_a_path_without_spaces(bad: str) -> None:
    auth = {"method": "log_token", "service": "web", "token_regex": "t=(\\w+)", "visit": [bad]}
    with pytest.raises(UsageError) as exc:
        parse_recipe({"compose": "c", "base_url": "http://web", "auth": auth}, "assay.yaml")
    assert "run.auth" in str(exc.value) and "visit" in str(exc.value)
