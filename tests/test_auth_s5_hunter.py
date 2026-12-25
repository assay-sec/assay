"""authenticated-target S5: the hunter logs in (criteria 21-27). Fake Docker, fake driver, a fake
`log_in`; no model, no network. The plan's values: variables `ASSAY_AUTH_USER_HEADER` and
`ASSAY_AUTH_ADMIN_HEADER`, `reason: login failed: <reason>`."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from assay.dynamic.login import LoginOutcome, Session
from assay.hunt import auth as auth_mod
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from assay.runner import Outcome
from tests.fixtures.hunt_hardening.frames import unframe
from tests.test_h1_hunt_session import HuntDocker, deps_for, document, hunt, ledger
from tests.test_s5_dynamic import COMPOSE

RECIPE = {
    "run": {
        "compose": "compose.yaml",
        "base_url": "http://web:80",
        "ready": {"path": "/health", "status": 200, "timeout_s": 60},
        "auth": {"method": "log_token", "service": "web", "token_regex": "token=(\\S+)"},
    },
    "hunt": {
        "driver": "claude-code",
        "model": "sonnet",
        "max_minutes": 5,
        "max_steps": 20,
        "max_usd": 1,
    },
}
LOC = {"method": "GET", "url": "http://web:80/w/home/", "param": ""}
POC = 'curl -s -H "$ASSAY_AUTH_USER_HEADER" $TARGET_URL/w/home/ | grep -q Welcome'


def token(who: str, n: int) -> str:
    return f"tok-{who}-{n}-Zq9Lm3Xv7T"


class Logins:
    """A fake `log_in`: a new pair of sessions on every call."""

    def __init__(self, fail: str | None = None) -> None:
        self.calls = 0
        self.fail = fail

    def __call__(self, stack: Any, auth: Any, redactor: Any) -> LoginOutcome:
        self.calls += 1
        if self.fail:
            return LoginOutcome(failure=self.fail)
        sessions = {
            who: Session(
                who, f"Authorization: Bearer {token(who, self.calls)}", token(who, self.calls)
            )
            for who in ("user", "admin")
        }
        for s in sessions.values():
            redactor.add(s.header, s.token)
        return LoginOutcome(sessions=sessions)


def all_secrets() -> list[str]:
    return [token(who, n) for who in ("user", "admin") for n in (1, 2, 3)]


class AuthDocker(HuntDocker):
    """HuntDocker that also records what reached the box: the env file copied in, the `--env-file`
    of each PoC box, and answers PoC runs."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.box_env: list[str] = []  # contents of every /var/tmp/assay-auth.env copied in
        self.env_files: list[str] = []  # contents of every --env-file at `create`
        self.env_paths: list[Path] = []
        self.pocs_started = 0

    def container(self, *a: str, timeout: float = 0.0) -> Outcome:
        if a[0] == "cp" and a[2].endswith(f":{auth_mod.BOX_ENV_DIR}"):
            src = Path(a[1][:-1]) / auth_mod.BOX_ENV_FILE
            assert oct(src.stat().st_mode & 0o777) == "0o644"  # the box user must read it
            assert oct(src.parent.stat().st_mode & 0o777) == "0o700"
            self.box_env.append(src.read_text())
            self.env_paths.append(src)
        if a[0] == "create" and "--env-file" in a:
            path = Path(a[a.index("--env-file") + 1])
            assert oct(path.stat().st_mode & 0o777) == "0o600"
            self.env_files.append(path.read_text())
            self.env_paths.append(path)
        if a[0] == "start" and "-poc-" in a[-1]:
            self.calls.append(("container", *a))
            self.pocs_started += 1
            return Outcome(1 if a[-1].endswith("-off") else 0, "Welcome\n")
        return super().container(*a, timeout=timeout)


@pytest.fixture
def scan(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "compose.yaml").write_text(COMPOSE.replace('ports: ["8080:80"]', ""))
    (target / "assay.yaml").write_text(yaml.safe_dump(RECIPE))
    (target / "app.js").write_text("console.log(1)\n")
    out = tmp_path / "out" / ".assay" / "runs" / "r1" / "findings.json"
    out.parent.mkdir(parents=True)
    out.write_text(json.dumps(document(str(target))))
    (run_dir_for(out) / "tools").mkdir(parents=True)
    return out


def everything_written(scan: Path) -> str:
    return "\n".join(p.read_text() for p in [scan, *run_dir_for(scan).rglob("*")] if p.is_file())


def no_secret_in_argv(docker: AuthDocker) -> None:
    flat = " ".join(" ".join(call) for call in docker.calls)
    for value in all_secrets():
        assert value not in flat


def finding(poc: str = POC, description: str = "user reads admin data") -> dict[str, Any]:
    return {
        "title": "IDOR on home",
        "kind": "dast",
        "severity": "high",
        "cwe": "CWE-639",
        "location": dict(LOC),
        "description": description,
        "poc": poc,
    }


# -- criteria 21, 23 -----------------------------------------------------------------------


def test_c21_login_before_the_model_and_the_box_gets_both_headers(scan: Path) -> None:
    logins, docker = Logins(), AuthDocker()
    seen: list[int] = []

    def script(t: HuntTools) -> None:
        seen.append(logins.calls)
        t.box_exec('curl -s -H "$ASSAY_AUTH_USER_HEADER" $TARGET_URL/w/home/')

    deps, made = deps_for(docker, script, login=logins)
    code, out, _ = hunt(scan, deps)
    assert code == 0, out
    assert seen == [1]  # one login, done before the driver ran
    assert len(docker.box_env) == 1
    env = docker.box_env[0]
    assert f"export ASSAY_AUTH_USER_HEADER='Authorization: Bearer {token('user', 1)}'" in env
    assert f"export ASSAY_AUTH_ADMIN_HEADER='Authorization: Bearer {token('admin', 1)}'" in env
    assert "_USERNAME" not in env  # method log_token: no credentials
    names = docker.names()
    assert names.index("compose") < names.index("container-cp")  # the box after the target
    # box_exec sources the file; the command itself follows the prefix untouched
    exec_cmd = next(e[-1] for e in docker.execs if "sh" in e)
    assert exec_cmd.startswith(auth_mod.source_prefix())
    assert exec_cmd.endswith('curl -s -H "$ASSAY_AUTH_USER_HEADER" $TARGET_URL/w/home/')
    assert ledger(scan)["status"] == "ran"
    assert made[0].started
    no_secret_in_argv(docker)


def test_c23_brief_names_identities_and_variables_never_values(scan: Path) -> None:
    deps, made = deps_for(AuthDocker(), login=Logins())
    hunt(scan, deps)
    brief = made[0].brief
    assert "identities are: user, admin" in brief
    assert "$ASSAY_AUTH_USER_HEADER" in brief and "$ASSAY_AUTH_ADMIN_HEADER" in brief
    assert "Bearer" not in brief and not any(v in brief for v in all_secrets())


def test_no_auth_means_no_login_no_variables_and_the_plain_brief(scan: Path) -> None:
    target = Path(json.loads(scan.read_text())["target"]["source"])
    plain = {**RECIPE, "run": {k: v for k, v in RECIPE["run"].items() if k != "auth"}}
    (target / "assay.yaml").write_text(yaml.safe_dump(plain))
    logins, docker = Logins(), AuthDocker()
    deps, made = deps_for(docker, lambda t: t.box_exec("id"), login=logins)
    hunt(scan, deps)
    assert logins.calls == 0 and docker.box_env == []
    assert "identities" not in made[0].brief
    assert not docker.execs[0][-1].startswith("set -a")


# -- criterion 22 --------------------------------------------------------------------------


def test_c22_login_method_adds_username_and_password_per_identity() -> None:
    users = SimpleNamespace(
        user=SimpleNamespace(username="alice", password="alice-pw-1234"),
        admin=SimpleNamespace(username="root", password="root-pw-5678"),
    )
    auth = SimpleNamespace(method="login", users=users)
    sessions = {
        "user": Session("user", "Cookie: sid=aaaaaaaa", "aaaaaaaa"),
        "admin": Session("admin", "Cookie: sid=bbbbbbbb", "bbbbbbbb"),
    }
    env = auth_mod.auth_env(auth, LoginOutcome(sessions=sessions))
    assert env == {
        "ASSAY_AUTH_USER_HEADER": "Cookie: sid=aaaaaaaa",
        "ASSAY_AUTH_USER_USERNAME": "alice",
        "ASSAY_AUTH_USER_PASSWORD": "alice-pw-1234",
        "ASSAY_AUTH_ADMIN_HEADER": "Cookie: sid=bbbbbbbb",
        "ASSAY_AUTH_ADMIN_USERNAME": "root",
        "ASSAY_AUTH_ADMIN_PASSWORD": "root-pw-5678",
    }
    assert "alice-pw-1234" in auth_mod.secret_values(auth, LoginOutcome(sessions=sessions))


def test_c22_a_user_only_login_has_no_admin_variables() -> None:
    auth = SimpleNamespace(
        method="login", users={"user": {"username": "alice", "password": "alice-pw-1234"}}
    )
    outcome = LoginOutcome(sessions={"user": Session("user", "Cookie: sid=aaaaaaaa", "aaaaaaaa")})
    assert not any("ADMIN" in k for k in auth_mod.auth_env(auth, outcome))


def test_env_text_quotes_single_quotes_and_refuses_a_second_line() -> None:
    assert auth_mod.box_env_text({"A": "it's"}) == "export A='it'\"'\"'s'\n"
    assert auth_mod.check({"A": "x\ny"}) is not None and auth_mod.check({"A": "x"}) is None


# -- criterion 24 --------------------------------------------------------------------------


def test_c24_target_restart_logs_in_again_and_refreshes_the_box_file(scan: Path) -> None:
    logins, docker = Logins(), AuthDocker()
    answers: list[dict[str, Any]] = []

    def script(t: HuntTools) -> None:
        t.box_exec("echo before")
        answers.append(t.target_restart())
        t.box_exec("echo after")

    deps, _ = deps_for(docker, script, login=logins)
    hunt(scan, deps)
    assert answers == [{"status": "ready"}]
    assert logins.calls == 2
    assert len(docker.box_env) == 2  # replaced inside the box; the next box_exec sources it
    assert token("user", 1) in docker.box_env[0] and token("user", 2) in docker.box_env[1]
    assert token("user", 1) not in docker.box_env[1]


def test_c24_a_failed_relogin_after_restart_is_not_ready_with_the_reason(scan: Path) -> None:
    class Flaky(Logins):
        def __call__(self, stack: Any, auth: Any, redactor: Any) -> LoginOutcome:
            self.fail = "session rejected" if self.calls >= 1 else None
            return super().__call__(stack, auth, redactor)

    answers: list[dict[str, Any]] = []
    deps, _ = deps_for(AuthDocker(), lambda t: answers.append(t.target_restart()), login=Flaky())
    hunt(scan, deps)
    assert [(a["status"], unframe(a["reason"])) for a in answers] == [
        ("not_ready", "not_ready: login failed: session rejected")
    ]


# -- criterion 26 --------------------------------------------------------------------------


def test_c26_replay_boxes_get_the_variables_of_a_fresh_login(scan: Path) -> None:
    logins, docker = Logins(), AuthDocker()

    def script(t: HuntTools) -> None:
        t.box_exec("id")
        t.report_finding(**finding())

    deps, _ = deps_for(docker, script, login=logins)
    _code, out, _ = hunt(scan, deps, replay_runs=1)  # one control, one run (criterion 19)
    assert docker.pocs_started == 2  # target stopped, then the recreated clean target
    assert logins.calls == 2  # the hunt's login and the one against the recreated target
    # two PoC boxes, each created with an --env-file holding the sessions; the last one is fresh
    assert len(docker.env_files) == 2
    assert f"ASSAY_AUTH_USER_HEADER=Authorization: Bearer {token('user', 2)}" in docker.env_files[1]
    assert (
        f"ASSAY_AUTH_ADMIN_HEADER=Authorization: Bearer {token('admin', 2)}" in docker.env_files[1]
    )
    assert not any(p.exists() for p in docker.env_paths)  # deleted right after
    no_secret_in_argv(docker)
    assert ledger(scan)["reproduced"] == 1, out


# -- criterion 25 --------------------------------------------------------------------------


def test_c25_nothing_written_carries_a_header_or_token(scan: Path) -> None:
    header = f"Authorization: Bearer {token('user', 1)}"
    leak = Outcome(0, f"{header}\n{token('admin', 1)}\n")
    docker = AuthDocker(exec_handler=lambda argv: leak)

    def script(t: HuntTools) -> None:
        got = t.box_exec(f"echo {header}")
        assert "tok-" not in json.dumps(got)  # the tool's answer is masked too
        t.report_finding(
            **finding(
                poc=f"{POC}; test -n {token('admin', 1)}",
                description=f"the page echoes {header}",
            )
        )

    deps, _ = deps_for(docker, script, login=Logins())
    _, out, _ = hunt(scan, deps)
    written = everything_written(scan) + out
    for value in [header, *all_secrets()]:
        assert value not in written
    assert "[REDACTED]" in written
    hunt_dir = run_dir_for(scan) / "hunt"
    for sub in ("commands.log", "transcript.jsonl", "pocs", "replays"):
        assert (hunt_dir / sub).exists()


# -- criterion 27 --------------------------------------------------------------------------


def test_c27_login_failure_marks_the_hunter_failed_and_never_calls_the_model(
    scan: Path,
) -> None:
    docker = AuthDocker()
    deps, made = deps_for(docker, lambda t: t.box_exec("id"), login=Logins(fail="session rejected"))
    _, out, _ = hunt(scan, deps)
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("failed", "login failed: session rejected")
    assert made == []  # no driver, so no model call
    assert docker.execs == [] and docker.box_env == []
    assert not any(c[:3] == ("container", "run", "-d") for c in docker.calls)  # no box
    assert "network-rm" in docker.names()  # everything torn down
    assert "failed (login failed: session rejected)" in out
