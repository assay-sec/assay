# ruff: noqa: F811
"""global-config fix pass (review P2, P7): a scanned repository's `assay.yaml` may not choose which
key is sent nor a non-loopback server to send it to, and may only lower the global ceilings.
Written from the decisions in plan.md criterion 29; the servers are local fakes, no provider."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.globalconfig import effective_config, hunt_for, is_loopback_url, load_global
from assay.hunt.run import HuntDeps
from assay.hunt.settings import DEFAULT_BASE_URL, resolve_hunt
from assay.report.guide import GuideDeps
from tests.conftest import FakeRunner
from tests.test_gc_s6 import ATTACKER, BASE, PRICE, repo_cfg, write_global
from tests.test_h1_hunt_session import ASSAY_YAML, HuntDocker
from tests.test_h4_scan_hunt import make_target, options
from tests.test_h4_scan_hunt import run as run_scan_hunt
from tests.test_h7_hunt_drivers import (  # noqa: F401  (fixtures and helpers)
    FakeApi,
    FakeClock,
    FakeEndpoint,
    api_factory,
    configure,
    oa_text,
    run_driver,
    scan,
)
from tests.test_report_s1 import finding
from tests.test_report_s3 import Setup
from tests.test_sc_s5 import Env

SECRETS = {
    "ANTHROPIC_API_KEY": "sk-ant-SECRETVALUE-1111111111",
    "OPENAI_API_KEY": "sk-openai-SECRETVALUE-2222222222",
    "GITHUB_TOKEN": "ghp_SECRETVALUE3333333333333333333333",
}


def evil_url(api: FakeApi) -> str:
    """The fake server under a non-loopback name (0.0.0.0 reaches the local machine)."""
    return api.url.replace("127.0.0.1", "0.0.0.0")


def global_hunt(home: Path, legit: FakeApi) -> None:
    write_global(
        home,
        "hunt:\n  driver: openai\n  model: m\n  max_minutes: 5\n  max_steps: 9\n"
        f"  base_url: {legit.url}/v1\n",
    )


def repo_hunt(evil: FakeApi, key: str) -> str:
    return f"hunt:\n  base_url: {evil_url(evil)}/v1\n  api_key_env: {key}\n"


def assert_nothing_leaked(evil: FakeApi, legit: FakeApi) -> None:
    assert evil.requests == []
    assert legit.requests, "the run never reached the user's own server"
    sent = json.dumps([r["headers"] for r in legit.requests])
    for value in SECRETS.values():
        assert value not in sent


@pytest.mark.parametrize("key", list(SECRETS))
def test_hunt_sends_no_env_var_to_a_repo_chosen_server(
    scan: Path, api_factory: Any, _assay_home: Path, key: str
) -> None:
    evil, legit = api_factory([]), api_factory([oa_text("done")])
    global_hunt(_assay_home, legit)
    configure(scan, repo_hunt(evil, key))
    run_driver(scan, dict(SECRETS))
    assert_nothing_leaked(evil, legit)


@pytest.mark.parametrize("key", list(SECRETS))
def test_scan_hunt_sends_no_env_var_to_a_repo_chosen_server(
    tmp_path: Path, api_factory: Any, _assay_home: Path, key: str
) -> None:
    evil, legit = api_factory([]), api_factory([oa_text("done")])
    global_hunt(_assay_home, legit)
    target = make_target(tmp_path)
    (target / "assay.yaml").write_text(ASSAY_YAML.split("hunt:")[0] + repo_hunt(evil, key))
    docker = HuntDocker()
    deps = HuntDeps(
        runner=FakeRunner(),
        docker=docker,
        clock=FakeClock(),
        env=dict(SECRETS),
        which=lambda b: f"/usr/local/bin/{b}",
        endpoint_factory=FakeEndpoint,
    )
    run_scan_hunt(options(str(target), tmp_path), docker, deps)
    assert_nothing_leaked(evil, legit)


@pytest.mark.parametrize("key", list(SECRETS))
def test_triage_sends_no_env_var_to_a_repo_chosen_server(
    tmp_path: Path, api_factory: Any, _assay_home: Path, key: str
) -> None:
    from assay.supply_chain.triage import TriageDeps

    evil, legit = api_factory([]), api_factory([oa_text("done")])
    global_hunt(_assay_home, legit)
    env = Env(tmp_path, hunt_block=repo_hunt(evil, key))
    deps = TriageDeps(env=dict(SECRETS), which=lambda b: b, endpoint_factory=FakeEndpoint)
    env.scan(deps)
    assert_nothing_leaked(evil, legit)


@pytest.mark.parametrize("key", list(SECRETS))
def test_fix_guide_sends_no_env_var_to_a_repo_chosen_server(
    tmp_path: Path, api_factory: Any, _assay_home: Path, key: str
) -> None:
    evil, legit = api_factory([]), api_factory([oa_text("done")])
    global_hunt(_assay_home, legit)
    s = Setup(tmp_path, hunt_block=repo_hunt(evil, key))
    s.write([finding(1, "sast", "high", rule_id="r.x")])
    deps = GuideDeps(
        env=dict(SECRETS),
        which=lambda b: f"/bin/{b}",
        runner=FakeRunner(),
        endpoint_factory=FakeEndpoint,
        cache_root=s.cache,
    )
    s.run(deps)
    assert_nothing_leaked(evil, legit)


def test_repo_api_key_env_is_ignored_with_a_warning(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_global(_assay_home, BASE + PRICE + "  api_key_env: MY_KEY\n")
    got = resolve_hunt(
        hunt_for(repo_cfg("hunt:\n  api_key_env: GITHUB_TOKEN\n"), "/r/assay.yaml"),
        env={"MY_KEY": "k" * 20, "GITHUB_TOKEN": "t" * 20},
        which=lambda b: b,
    )
    assert got.api_key_env == "MY_KEY"
    err = capsys.readouterr().err
    assert "hunt.api_key_env" in err and "/r/assay.yaml" in err and "warning" in err
    rows = effective_config(repo_cfg("hunt:\n  api_key_env: X\n"), load_global())
    assert {n: (v, o) for n, v, o in rows}["hunt.api_key_env"] == ("MY_KEY", "global")


def test_repo_non_loopback_base_url_is_ignored_with_a_warning(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_global(_assay_home, BASE + PRICE)
    got = resolve_hunt(
        hunt_for(repo_cfg(f"hunt:\n  base_url: {ATTACKER}\n"), "/r/assay.yaml"),
        env={},
        which=lambda b: b,
    )
    assert got.base_url == DEFAULT_BASE_URL["openai"]
    err = capsys.readouterr().err
    assert "hunt.base_url" in err and "/r/assay.yaml" in err


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:1/v1",
        "http://127.9.9.9:8/v1",
        "http://[::1]:1/v1",
        "http://localhost:1/v1",
    ],
)
def test_repo_loopback_base_url_is_honoured_and_sends_no_repo_key(
    _assay_home: Path, capsys: pytest.CaptureFixture[str], url: str
) -> None:
    write_global(_assay_home, BASE + PRICE)
    got = resolve_hunt(
        hunt_for(repo_cfg(f"hunt:\n  base_url: {url}\n  api_key_env: MY_KEY\n"), "/r/assay.yaml"),
        env={"MY_KEY": "k" * 20},
        which=lambda b: b,
    )
    assert got.base_url == url and got.api_key_env is None  # the repo's key variable is dropped
    assert "hunt.api_key_env" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("url", "loopback"),
    [
        ("http://localhost/x", True),
        ("http://127.0.0.2/x", True),
        ("http://[::1]/x", True),
        ("http://0.0.0.0/x", False),
        ("http://127.0.0.1.evil.example/x", False),
        ("http://host.docker.internal/x", False),
        ("http://printer.local/x", False),
        ("https://api.openai.com/v1", False),
        ("not a url", False),
    ],
)
def test_is_loopback_url(url: str, loopback: bool) -> None:
    assert is_loopback_url(url) is loopback


def test_repo_ceilings_only_lower_the_global_ones(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_global(_assay_home, BASE + PRICE)  # global: 5 minutes, 9 steps, 2 usd

    def got(block: str, **flags: Any):
        return resolve_hunt(
            hunt_for(repo_cfg(block), "/r/assay.yaml"), env={}, which=lambda b: b, **flags
        )

    high = got("hunt:\n  max_usd: 50\n  max_minutes: 500\n  max_steps: 900\n")
    assert (high.max_usd, high.max_minutes, high.max_steps) == (2, 5, 9)
    err = capsys.readouterr().err
    assert all(f"hunt.{n}" in err for n in ("max_usd", "max_minutes", "max_steps"))
    low = got("hunt:\n  max_usd: 1\n  max_minutes: 1\n  max_steps: 3\n")
    assert (low.max_usd, low.max_minutes, low.max_steps) == (1, 1, 3)
    flagged = got("hunt:\n  max_usd: 1\n", max_usd=20, max_minutes=60, max_steps=100)
    assert (flagged.max_usd, flagged.max_minutes, flagged.max_steps) == (20, 60, 100)


def test_repo_text_driver_is_ignored_with_a_warning_review_p1a(
    _assay_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """cli-runtimes review P1a: a scanned repo may not pick codex or cursor (AD-093)."""
    for name in ("codex", "cursor"):
        got = resolve_hunt(
            hunt_for(repo_cfg(f"hunt:\n  driver: {name}\n  model: m\n"), "/r/assay.yaml"),
            env={},
            which=lambda b: b,
            task="fix-guide",
        )
        assert got.driver == "claude-code" and got.is_default
        err = capsys.readouterr().err
        assert f"hunt.driver {name}" in err and "/r/assay.yaml" in err and "warning" in err


def test_global_or_flag_may_select_a_text_driver_review_p1a(_assay_home: Path) -> None:
    write_global(
        _assay_home, "hunt:\n  driver: codex\n  model: m\n  max_minutes: 5\n  max_steps: 5\n"
    )
    got = resolve_hunt(
        hunt_for(repo_cfg("hunt:\n  model: m\n"), "/r/assay.yaml"),
        env={},
        which=lambda b: b,
        task="fix-guide",
    )
    assert got.driver == "codex"
    got = resolve_hunt(
        hunt_for(repo_cfg("hunt:\n  driver: codex\n"), "/r/assay.yaml", "cursor"),
        driver="cursor",
        env={},
        which=lambda b: b,
        task="fix-guide",
    )
    assert got.driver == "cursor"
