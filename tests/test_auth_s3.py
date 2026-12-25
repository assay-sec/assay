"""authenticated-target S3: a ready header from an environment variable (criteria 15-17). Fake
Docker; the header values are test strings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.config import UsageError, parse_recipe
from tests.test_auth_s1 import run_scan
from tests.test_auth_s2 import ADMIN_TOKEN, USER_TOKEN, LoginDocker, all_text, login_dir, set_auth
from tests.test_s5_dynamic import entry

__all__ = ["login_dir"]

# S3: criteria 15-17
HEADER_AUTH = {
    "method": "header",
    "users": {"user": {"header_env": "ASSAY_T_USER"}, "admin": {"header_env": "ASSAY_T_ADMIN"}},
}


@pytest.fixture
def header_dir(login_dir: Path) -> Path:
    set_auth(login_dir, HEADER_AUTH)
    return login_dir


def test_header_is_read_from_the_variables_and_used_as_the_session(
    header_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ASSAY_T_USER", f"Authorization: Bearer {USER_TOKEN}")
    monkeypatch.setenv("ASSAY_T_ADMIN", f"X-Api-Key: {ADMIN_TOKEN}")
    docker = LoginDocker()
    doc, result = run_scan(header_dir, tmp_path, docker)
    assert entry(doc, "zap", "dast")["status"] == "ran"
    assert sorted(docker.probe_headers[:2]) == sorted(
        [f"Authorization: Bearer {USER_TOKEN}", f"X-Api-Key: {ADMIN_TOKEN}"]
    )
    rule = docker.zap_plan["jobs"][0]["rules"][0]  # ZAP and Nuclei run as user
    assert (rule["matchString"], rule["replacementString"]) == (
        "Authorization",
        f"Bearer {USER_TOKEN}",
    )
    nuclei = next(c for c in docker.calls if c[0] == "container" and "-u" in c)
    assert docker.header_files[nuclei[nuclei.index("--name") + 1]] == (
        f"Authorization: Bearer {USER_TOKEN}"
    )
    assert "auth: header, identities: user, admin" in entry(doc, "nuclei", "dast")["notes"]
    assert USER_TOKEN not in json.dumps(doc) + result.out + all_text(tmp_path)
    assert not any(USER_TOKEN in arg for call in docker.calls for arg in call)


@pytest.mark.parametrize("value", [None, "", "   ", "not-a-header"])
def test_missing_or_empty_variable_exits_2_naming_it_before_any_container(
    header_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
):
    monkeypatch.delenv("ASSAY_T_ADMIN", raising=False)
    monkeypatch.setenv("ASSAY_T_USER", f"Authorization: Bearer {USER_TOKEN}")
    if value is not None:
        monkeypatch.setenv("ASSAY_T_ADMIN", value)
    docker = LoginDocker()
    _doc, result = run_scan(header_dir, tmp_path, docker)
    assert result.code == 2
    assert "ASSAY_T_ADMIN" in result.err and "ASSAY_T_USER" not in result.err
    assert docker.calls == []


def test_a_rejected_header_is_a_failed_login(
    header_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ASSAY_T_USER", "Authorization: Bearer nope-nope-nope")
    monkeypatch.setenv("ASSAY_T_ADMIN", f"Authorization: Bearer {ADMIN_TOKEN}")
    doc, _ = run_scan(header_dir, tmp_path, LoginDocker())
    assert entry(doc, "zap", "dast")["reason"] == "login failed: user: session rejected"


def test_the_header_value_is_never_read_from_assay_yaml():
    users = {"user": {"header_env": "ASSAY_T_USER", "header": "Authorization: Bearer x"}}
    with pytest.raises(UsageError) as exc:
        parse_recipe(
            {"compose": "c", "base_url": "http://web", "auth": {**HEADER_AUTH, "users": users}}, "f"
        )
    assert "header" in str(exc.value)
    with pytest.raises(UsageError):
        parse_recipe(
            {
                "compose": "c",
                "base_url": "http://web",
                "auth": {"method": "header", "users": {"user": {"value": "Bearer x"}}},
            },
            "f",
        )


def test_a_variable_name_must_be_a_name():
    users = {"user": {"header_env": "Bearer abc"}}
    with pytest.raises(UsageError):
        parse_recipe(
            {
                "compose": "c",
                "base_url": "http://web",
                "auth": {"method": "header", "users": users},
            },
            "f",
        )
