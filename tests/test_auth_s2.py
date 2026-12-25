"""authenticated-target S2: login by request with a user and an admin (criteria 8-14). Fake Docker;
the real target is in test_real_auth_login.py."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import pytest

from assay.config import UsageError, parse_recipe
from assay.dynamic import docker as images
from assay.dynamic import zapplan
from assay.dynamic.login import default_send, json_path, token_from_reply
from assay.dynamic.target import parse_reply
from assay.runner import Outcome
from tests.test_auth_s1 import recipe_yaml, run_scan
from tests.test_s5_dynamic import COMPOSE, FakeDocker, entry

USER_TOKEN = "tok-user-Aa11Bb22Cc"
ADMIN_TOKEN = "tok-admin-Dd33Ee44Ff"
USER_PW = "user-pw-secret-1"
ADMIN_PW = "admin-pw-secret-2"
LOGIN = {
    "method": "login",
    "url": "/rest/user/login",
    "format": "json",
    "fields": {"username": "email", "password": "password"},
    "token_from": "json:authentication.token",
    "users": {
        "user": {"username": "jim@x.io", "password": USER_PW},
        "admin": {"username": "root@x.io", "password": ADMIN_PW},
    },
}
TOKENS = {"jim@x.io": USER_TOKEN, "root@x.io": ADMIN_TOKEN}


class LoginDocker(FakeDocker):
    """A target with a login: answers each POST by the account in the body, and a session probe
    by the token in the header file."""

    def __init__(self, *, status: int = 200, body: str | None = None, **kw) -> None:
        super().__init__(**kw)
        self.status = status
        self.body = body
        self.posted: list[tuple[str, str]] = []  # (content-type, body) of each login
        self.probe_headers: list[str] = []
        self.valid = {USER_TOKEN, ADMIN_TOKEN}

    def login_reply(self, name: str) -> Outcome:
        create = self.created[name]
        ctype = create[create.index("-H") + 1]
        body = self.body_files[name]
        self.posted.append((ctype, body))
        who = json.loads(body)["email"] if "json" in ctype else parse_qs(body)["email"][0]
        if self.body is not None:
            payload = self.body
        else:
            payload = json.dumps({"authentication": {"token": TOKENS[who]}})
        head = f"HTTP/1.1 {self.status} X\r\nSet-Cookie: sid={TOKENS[who]}; Path=/\r\n\r\n"
        return Outcome(0, f"{head}{payload}\n{self.status}")

    def header_probe(self, name: str) -> Outcome:
        header = self.header_files[name]
        self.probe_headers.append(header)
        ok = any(token in header for token in self.valid)
        return Outcome(0, f"\n{200 if ok else 401}")


@pytest.fixture
def login_dir(tmp_path: Path) -> Path:
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(recipe_yaml(LOGIN))
    return target


def set_auth(target: Path, auth: dict) -> None:
    (target / "assay.yaml").write_text(recipe_yaml(auth))


def all_text(root: Path) -> str:
    skip = ("compose.yaml", "assay.yaml", "compose.assay.yaml")
    return "\n".join(
        p.read_text(errors="replace") for p in root.rglob("*") if p.is_file() and p.name not in skip
    )


# criterion 8
def test_json_login_posts_the_fields_from_a_file_inside_the_network(
    login_dir: Path, tmp_path: Path
):
    docker = LoginDocker()
    doc, _ = run_scan(login_dir, tmp_path, docker)
    assert entry(doc, "zap", "dast")["status"] == "ran"
    ctype, body = docker.posted[0]
    assert ctype == "Content-Type: application/json"
    assert json.loads(body) == {"email": "jim@x.io", "password": USER_PW}
    create = next(c for c in docker.calls if c[:2] == ("container", "create") and "--data" in c)
    assert create[create.index("--data") + 1] == f"@{images.BODY_PATH}"  # a file, not the body
    assert "--network" in create and images.CURL_IMAGE in create
    assert "http://web:80/rest/user/login" in create


def test_form_login_posts_urlencoded_and_the_cookie_is_the_token(login_dir: Path, tmp_path: Path):
    auth = {
        **LOGIN,
        "format": "form",
        "token_from": "cookie:sid",
        "users": {"user": {"username": "jim@x.io", "password": USER_PW}},
    }
    set_auth(login_dir, auth)
    docker = LoginDocker()
    doc, _ = run_scan(login_dir, tmp_path, docker)
    ctype, body = docker.posted[0]
    assert ctype == "Content-Type: application/x-www-form-urlencoded"
    assert parse_qs(body) == {"email": ["jim@x.io"], "password": [USER_PW]}
    assert docker.probe_headers[0] == f"Cookie: sid={USER_TOKEN}"  # a cookie token goes back as one
    assert entry(doc, "zap", "dast")["status"] == "ran"


def test_token_extraction_from_json_cookie_and_header():
    reply = parse_reply(
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\n"
        "Set-Cookie: _app_session=abc123XYZ; HttpOnly\r\nX-Auth: hdr-token-1\r\n\r\n"
        '{"authentication": {"token": "jt-1", "list": [{"t": "x"}]}}\n200'
    )
    assert reply.status == 200
    assert token_from_reply("json:authentication.token", reply) == "jt-1"
    assert token_from_reply("json:authentication.list.0.t", reply) == "x"
    assert token_from_reply("json:authentication.nope", reply) is None
    assert token_from_reply("cookie:_app_session", reply) == "abc123XYZ"
    assert token_from_reply("cookie:missing", reply) is None
    assert token_from_reply("header:x-auth", reply) == "hdr-token-1"
    assert json_path({"a": {"b": True}}, "a.b") is None  # only strings and numbers are tokens
    assert default_send("cookie:sid") == "Cookie: sid={token}"
    assert default_send("json:a.b") == "Authorization: Bearer {token}"


# criterion 9
@pytest.mark.parametrize(
    ("status", "body", "reason"),
    [
        (401, "{}", "login failed: user: status 401"),
        (500, "{}", "login failed: user: status 500"),
        (200, '{"other": 1}', "login failed: user: missing json:authentication.token"),
        (200, "not json", "login failed: user: missing json:authentication.token"),
    ],
)
def test_a_failed_login_fails_the_dynamic_tools(
    login_dir: Path, tmp_path: Path, status: int, body: str, reason: str
):
    docker = LoginDocker(status=status, body=body)
    doc, result = run_scan(login_dir, tmp_path, docker)
    for tool in ("zap", "nuclei"):
        assert entry(doc, tool, "dast")["status"] == "failed"
        assert entry(doc, tool, "dast")["reason"] == reason
    assert not any(c[:2] == ("container", "create") and "sh" in c for c in docker.calls)
    assert "incomplete" in result.out


def test_a_redirect_is_a_successful_login(login_dir: Path, tmp_path: Path):
    class Redirect(LoginDocker):
        def login_reply(self, name):
            super().login_reply(name)
            return Outcome(0, f"HTTP/1.1 302 Found\r\nSet-Cookie: sid={USER_TOKEN}\r\n\r\n\n302")

    auth = {**LOGIN, "token_from": "cookie:sid"}
    set_auth(login_dir, auth)
    doc, _ = run_scan(login_dir, tmp_path, Redirect())
    assert entry(doc, "zap", "dast")["status"] == "ran"


def test_the_admin_login_failing_fails_the_run_naming_admin(login_dir: Path, tmp_path: Path):
    class AdminDenied(LoginDocker):
        def login_reply(self, name):
            out = super().login_reply(name)
            if ADMIN_PW in self.body_files[name]:
                return Outcome(0, "HTTP/1.1 403 Forbidden\r\n\r\nno\n403")
            return out

    doc, _ = run_scan(login_dir, tmp_path, AdminDenied())
    assert entry(doc, "zap", "dast")["reason"] == "login failed: admin: status 403"


def test_a_session_the_target_rejects_is_a_failed_login(login_dir: Path, tmp_path: Path):
    docker = LoginDocker()
    docker.valid = {USER_TOKEN}  # the admin token is refused by the verification request
    doc, _ = run_scan(login_dir, tmp_path, docker)
    assert entry(doc, "zap", "dast")["reason"] == "login failed: admin: session rejected"


# criterion 10
def test_both_sessions_are_obtained_and_the_dast_runs_as_user(login_dir: Path, tmp_path: Path):
    docker = LoginDocker()
    doc, _ = run_scan(login_dir, tmp_path, docker)
    assert [json.loads(b).get("email") for _, b in docker.posted] == ["jim@x.io", "root@x.io"]
    assert sorted(docker.probe_headers[:2]) == sorted(
        [f"Authorization: Bearer {USER_TOKEN}", f"Authorization: Bearer {ADMIN_TOKEN}"]
    )
    for tool in ("zap", "nuclei"):
        assert "auth: login, identities: user, admin" in entry(doc, tool, "dast")["notes"]
    nuclei = next(c for c in docker.calls if c[0] == "container" and "-u" in c)
    name = nuclei[nuclei.index("--name") + 1]
    assert docker.header_files[name] == f"Authorization: Bearer {USER_TOKEN}"
    ctx = docker.zap_plan["env"]["contexts"][0]
    assert [u["name"] for u in ctx["users"]] == ["user", "admin"]
    jobs = [j for j in docker.zap_plan["jobs"] if j["type"] == "spider"]
    assert [j["parameters"]["user"] for j in jobs] == ["user"]


def test_only_user_declared_means_one_identity(login_dir: Path, tmp_path: Path):
    set_auth(login_dir, {**LOGIN, "users": {"user": LOGIN["users"]["user"]}})
    docker = LoginDocker()
    doc, _ = run_scan(login_dir, tmp_path, docker)
    assert "auth: login, identities: user" in entry(doc, "zap", "dast")["notes"]
    assert len(docker.posted) == 1


# criterion 11
def test_logout_and_custom_paths_are_excluded(login_dir: Path, tmp_path: Path):
    set_auth(login_dir, {**LOGIN, "exclude": ["/admin/.*"]})
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    excludes = docker.zap_plan["env"]["contexts"][0]["excludePaths"]
    assert any("logout|signout|sign_out|log_out" in p for p in excludes)
    assert "http://web(?:/admin/.*).*" in excludes
    spider = next(j for j in docker.zap_plan["jobs"] if j["type"] == "spider")
    assert spider["parameters"]["logoutAvoidance"] is True


# criterion 12
def test_zap_logs_in_by_itself_and_again_when_a_response_says_logged_out(
    login_dir: Path, tmp_path: Path
):
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    plan = docker.zap_plan
    ctx = plan["env"]["contexts"][0]
    auth = ctx["authentication"]
    assert auth["method"] == "json"
    assert auth["parameters"]["loginRequestUrl"] == "http://web/rest/user/login"
    assert json.loads(auth["parameters"]["loginRequestBody"]) == {
        "email": "{%username%}",
        "password": "{%password%}",
    }
    assert auth["verification"] == {"method": "response", "loggedOutRegex": r"^HTTP/\S+ 401\b"}
    assert ctx["sessionManagement"] == {
        "method": "headers",
        "parameters": {"Authorization": "Bearer {%json:authentication.token%}"},
    }
    assert ctx["users"][0] == {
        "name": "user",
        "credentials": {"username": "jim@x.io", "password": USER_PW},
    }
    assert "replacer" not in [j["type"] for j in plan["jobs"]]  # ZAP owns the session


def test_form_login_plan_uses_form_auth_and_cookie_session_and_a_regex_rule(
    login_dir: Path, tmp_path: Path
):
    auth = {**LOGIN, "format": "form", "token_from": "cookie:sid", "logged_out": "regex:Sign in"}
    set_auth(login_dir, auth)
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    ctx = docker.zap_plan["env"]["contexts"][0]
    assert ctx["authentication"]["method"] == "form"
    assert ctx["authentication"]["parameters"]["loginRequestBody"] == (
        "email={%username%}&password={%password%}"
    )
    assert ctx["authentication"]["verification"]["loggedOutRegex"] == "Sign in"
    assert ctx["sessionManagement"] == {"method": "cookie"}


def test_logged_out_rule_to_zap_regex():
    assert zapplan.logged_out_regex("status:403") == r"^HTTP/\S+ 403\b"
    assert zapplan.logged_out_regex("regex:please log in") == "please log in"


# criterion 13
def test_passwords_and_tokens_are_registered_and_written_nowhere(login_dir: Path, tmp_path: Path):
    logs = {"web": f"web | login failed for {USER_PW} and {ADMIN_PW}\n"}
    docker = LoginDocker(logs=logs)
    doc, result = run_scan(login_dir, tmp_path, docker)
    secrets = (USER_PW, ADMIN_PW, USER_TOKEN, ADMIN_TOKEN)
    text = json.dumps(doc) + result.out + result.err + all_text(tmp_path)
    for secret in secrets:
        assert secret not in text, secret
    assert (
        "login failed for [REDACTED] and [REDACTED]"
        in (tmp_path / "f.run/target/web.log").read_text()
    )
    for call in docker.calls:  # no host argv carries a password or token
        for secret in secrets:
            assert not any(secret in arg for arg in call), call


def test_a_password_too_short_to_be_masked_is_refused(login_dir: Path, tmp_path: Path):
    users = {"user": {"username": "jim@x.io", "password": "short"}}
    set_auth(login_dir, {**LOGIN, "users": users})
    docker = LoginDocker()
    doc, _ = run_scan(login_dir, tmp_path, docker)
    assert entry(doc, "zap", "dast")["reason"].startswith("login failed: user: password too short")
    assert docker.posted == []


# criterion 14
def test_active_scan_runs_logged_in(login_dir: Path, tmp_path: Path):
    docker = LoginDocker()
    doc, _ = run_scan(login_dir, tmp_path, docker, active=True)
    active = next(j for j in docker.zap_plan["jobs"] if j["type"] == "activeScan")
    assert active["parameters"]["user"] == "user"
    assert "zap: active" in entry(doc, "zap", "dast")["notes"]
    assert entry(doc, "zap", "dast")["status"] == "ran"


# door 1: login block validation
@pytest.mark.parametrize(
    ("patch", "named"),
    [
        ({"token_from": "body:x"}, "token_from"),
        ({"format": "xml"}, "format"),
        ({"url": "rest/login"}, "url"),
        ({"users": {"admin": {"username": "a", "password": "b"}}}, "user"),
        ({"fields": {"username": "u"}}, "password"),
    ],
)
def test_invalid_login_block_names_the_key(patch: dict, named: str):
    with pytest.raises(UsageError) as exc:
        parse_recipe({"compose": "c", "base_url": "http://web", "auth": {**LOGIN, **patch}}, "f")
    assert "run.auth" in str(exc.value) and named in str(exc.value)
