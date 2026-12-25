"""The fix pass of dependency-policy (AD-229..AD-234): a public registry is asked only about a
package the lockfile positively shows is public (P1), a hard deadline, a total budget and a circuit
breaker (P2, P3), the rules that must fail a test when they break (P4), the answer fields (P5),
text cleaning and cache names (P8), the repository cap (P10)."""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from assay.supply_chain.http import HttpError, Response, request_with_deadline
from assay.supply_chain.model import GO, NPM, PYPI, RUBYGEMS, Dependency
from assay.supply_chain.policy import cache, check, origin, registry, stage
from assay.supply_chain.policy.guard import Guard
from assay.supply_chain.policy.registry import Facts
from assay.supply_chain.policy.settings import PolicySettings
from tests.dp_support import NOW, Registry, npm_doc, policy_findings, sc_entry, scan, stamp
from tests.test_dp_s1 import home_config
from tests.test_sc_s1 import lock

D = timedelta
FRESH = stamp(D(days=2))


def project(tmp_path: Path, files: dict[str, str]) -> Path:
    target = tmp_path / "proj"
    for name, text in files.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return target


def asked(net: Registry) -> list[str]:
    return [u.split("/", 3)[3] for u in net.registry_calls]


def private_note(doc: dict) -> list[str]:
    return [n for n in sc_entry(doc)["notes"] if "private or unknown source" in n]


# -- P1: only a positively public package is asked about -----------------------------------------


def test_p1_rubygems_private_remote_and_git_gems_are_not_queried(tmp_path: Path) -> None:
    text = (
        "GEM\n  remote: https://gems.company.example/\n  specs:\n    corpgem (1.0.0)\n\n"
        "GIT\n  remote: https://github.com/x/y.git\n  revision: abc\n  specs:\n"
        "    gitgem (2.0.0)\n\n"
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.6)\n\n"
        "DEPENDENCIES\n  corpgem\n  gitgem!\n  rake\n"
    )
    net = Registry()
    _res, doc = scan(tmp_path, net, text, lock_name="Gemfile.lock")
    assert asked(net) == ["api/v1/versions/rake.json"]  # only the public gem is asked about
    assert any(n.startswith("dependency policy not checked: 2 packages") for n in private_note(doc))


@pytest.mark.parametrize(
    "lock_name, text",
    [
        (
            "poetry.lock",
            '[[package]]\nname = "secretpkg"\nversion = "1.0.0"\n'
            '[package.source]\ntype = "legacy"\n'
            'url = "https://pypi.company.example/simple"\nreference = "corp"\n',
        ),
        (
            "poetry.lock",
            '[[package]]\nname = "secretpkg"\nversion = "1.0.0"\n[package.source]\ntype = "git"\n'
            'url = "https://github.com/x/y.git"\n',
        ),
        ("requirements.txt", "--index-url https://pypi.company.example/simple\nsecretpkg==1.0.0\n"),
        (
            "requirements.txt",
            "--extra-index-url https://pypi.company.example/s\nsecretpkg==1.0.0\n",
        ),
        (
            "uv.lock",
            'version = 1\n[[package]]\nname = "secretpkg"\nversion = "1.0.0"\n'
            'source = { registry = "https://pypi.company.example/simple" }\n',
        ),
        (
            "Pipfile.lock",
            json.dumps(
                {
                    "_meta": {
                        "sources": [{"name": "corp", "url": "https://pypi.company.example/s"}]
                    },
                    "default": {"secretpkg": {"version": "==1.0.0", "index": "corp"}},
                }
            ),
        ),
    ],
)
def test_p1_pypi_private_index_or_source_is_not_queried(
    tmp_path: Path, lock_name: str, text: str
) -> None:
    net = Registry()
    _res, doc = scan(tmp_path, net, text, lock_name=lock_name)
    assert net.registry_calls == []
    assert private_note(doc)


def test_p1_pypi_requirements_include_with_a_private_index(tmp_path: Path) -> None:
    target = project(
        tmp_path,
        {
            "requirements.txt": "-r base.txt\nsecretpkg==1.0.0\n",
            "base.txt": "--index-url https://pypi.company.example/simple\n",
        },
    )
    net = Registry()
    _res, doc = scan(tmp_path, net)
    assert target.exists() and net.registry_calls == [] and private_note(doc)


def test_p1_pypi_public_sources_are_still_asked(tmp_path: Path) -> None:
    net = Registry()
    scan(tmp_path, net, "idna==3.7\n", lock_name="requirements.txt")
    assert asked(net) == ["pypi/idna/3.7/json"]
    net2 = Registry()
    scan(
        tmp_path / "b",
        net2,
        '[[package]]\nname = "idna"\nversion = "3.7"\n',
        lock_name="poetry.lock",
    )
    assert asked(net2) == ["pypi/idna/3.7/json"]


GO_SUM = (
    "corp.example/internal/mod v1.0.0 h1:aaa=\ncorp.example/internal/mod v1.0.0/go.mod h1:bbb=\n"
    "internalmod v1.0.0 h1:aaa=\ninternalmod v1.0.0/go.mod h1:bbb=\n"
    "replaced.example/x v1.0.0 h1:aaa=\nreplaced.example/x v1.0.0/go.mod h1:bbb=\n"
    "github.com/pub/lib v1.2.0 h1:aaa=\ngithub.com/pub/lib v1.2.0/go.mod h1:bbb=\n"
)


def test_p1_go_private_patterns_dotless_paths_and_replace_targets(tmp_path: Path) -> None:
    home_config("dependency_policy:\n  private_modules:\n    - corp.example/*\n")
    project(
        tmp_path,
        {"go.sum": GO_SUM, "go.mod": "module app\n\nreplace replaced.example/x => ../x\n"},
    )
    net = Registry()
    _res, doc = scan(tmp_path, net)
    assert asked(net) == ["github.com/pub/@v/v1.2.0.info".replace("pub/", "pub/lib/")]
    assert private_note(doc)


def test_p1_go_replace_block_and_goprivate_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("GOPRIVATE", "corp.example")
    project(
        tmp_path,
        {
            "go.sum": GO_SUM,
            "go.mod": "module app\n\nreplace (\n"
            "\treplaced.example/x v1.0.0 => other.example/y v2.0.0\n)\n",
        },
    )
    net = Registry()
    scan(tmp_path, net)
    assert asked(net) == ["github.com/pub/lib/@v/v1.2.0.info"]


PNPM = (
    "lockfileVersion: '9.0'\npackages:\n"
    "  '@company/pnpmpriv@1.0.0':\n    resolution: {integrity: sha512-aaa}\n"
    "  left-pad@1.3.0:\n    resolution: {integrity: sha512-bbb}\n"
    "snapshots:\n  '@company/pnpmpriv@1.0.0': {}\n  left-pad@1.3.0: {}\n"
)


def test_p1_npm_integrity_only_entries_follow_the_repository_registry_config(
    tmp_path: Path,
) -> None:
    project(
        tmp_path / "a",
        {"pnpm-lock.yaml": PNPM, ".npmrc": "@company:registry=https://npm.company.example/\n"},
    )
    net = Registry()
    _res, doc = scan(tmp_path / "a", net)
    assert asked(net) == ["left-pad"] and private_note(doc)
    project(tmp_path / "b", {"pnpm-lock.yaml": PNPM, ".npmrc": "registry=https://npm.corp/\n"})
    net = Registry()
    scan(tmp_path / "b", net)
    assert net.registry_calls == []
    project(tmp_path / "c", {"pnpm-lock.yaml": PNPM})
    net = Registry()
    scan(tmp_path / "c", net)
    assert (
        sorted(asked(net)) == ["%40company%2Fpnpmpriv".replace("%40", "@"), "left-pad"]
        or len(net.registry_calls) == 2
    )


def test_p1_npm_resolved_decides_over_a_missing_value(tmp_path: Path) -> None:
    pkgs = {
        "": {"name": "app", "dependencies": {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0"}},
        "node_modules/a": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
        },
        "node_modules/b": {
            "version": "1.0.0",
            "resolved": "https://npm.company.example/b-1.0.0.tgz",
        },
        "node_modules/c": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/c.git#abc"},
    }
    text = json.dumps({"name": "app", "lockfileVersion": 3, "packages": pkgs})
    project(tmp_path, {"package-lock.json": text, ".npmrc": "registry=https://npm.corp/\n"})
    net = Registry()
    _res, doc = scan(tmp_path, net)
    assert asked(net) == ["a"]  # a public `resolved` is positive evidence; the others are not
    assert private_note(doc)


def test_p1_the_note_names_the_count_and_the_reason(tmp_path: Path) -> None:
    project(tmp_path, {"requirements.txt": "-i https://pypi.corp/s\na==1\nb==2\n"})
    _res, doc = scan(tmp_path, Registry())
    (note,) = private_note(doc)
    assert note.startswith("dependency policy not checked: 2 packages (private or unknown source")


def test_p1_queryable_unit_cases() -> None:
    npm = origin.NpmConfig(None)
    dep = Dependency(NPM, "x", "1", "package-lock.json")
    assert not origin.queryable(dep, npm, [])  # unknown source, config unreadable: not public
    dep.public_registry = True
    assert origin.queryable(dep, npm, [])
    gem = Dependency(RUBYGEMS, "g", "1", "Gemfile.lock")
    assert not origin.queryable(gem, npm, [])
    assert origin.go_private("corp.example/a/b", ["corp.example/*"])
    assert not origin.go_private("corp.example", ["corp.example/*"])
    assert origin.go_private("corp.example", ["corp.*"])


# -- P2: a hard deadline and a total budget --------------------------------------------------------


def _drip_server(delay: float) -> tuple[socket.socket, int]:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)

    def serve() -> None:
        try:
            conn, _ = server.accept()
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(1000):
                time.sleep(delay)
                conn.sendall(b"x")
        except OSError:
            return

    threading.Thread(target=serve, daemon=True).start()
    return server, server.getsockname()[1]


def test_p2_a_slow_drip_server_cannot_outlive_the_request_deadline() -> None:
    server, port = _drip_server(0.3)
    started = time.monotonic()
    try:
        with pytest.raises(HttpError, match="deadline"):
            request_with_deadline("GET", f"http://127.0.0.1:{port}/x", None, {}, started + 1.0)
    finally:
        server.close()
    assert time.monotonic() - started < 3.0


def test_p2_a_server_that_never_answers_is_cut_at_the_deadline() -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)  # accepts nothing, answers nothing
    started = time.monotonic()
    try:
        with pytest.raises(HttpError):
            request_with_deadline(
                "GET", f"http://127.0.0.1:{server.getsockname()[1]}/x", None, {}, started + 0.8
            )
    finally:
        server.close()
    assert time.monotonic() - started < 3.0


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []
        self.lock = threading.Lock()

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def advance(self, seconds: float) -> None:
        with self.lock:
            self.now += seconds


def npm_deps(count: int) -> list[Dependency]:
    return [
        Dependency(NPM, f"pkg{i:02d}", "1.0.0", "package-lock.json", public_registry=True)
        for i in range(count)
    ]


def run_stage(tmp_path: Path, deps, http, guard: Guard, settings=None):
    return stage.run(
        deps, settings or PolicySettings(), http, tmp_path / "cache", NOW, set(), guard=guard
    )


def test_p2_the_total_budget_stops_the_run_and_the_ledger_counts_what_is_left(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(stage, "POOL", 1)
    clock = Clock()
    guard = Guard(120, clock=clock, sleep=clock.sleep)
    calls: list[str] = []

    def slow(method: str, url: str, body, headers: Mapping[str, str]) -> Response:
        calls.append(url)
        clock.advance(30.0)  # every answer takes 30 s on the fake clock
        return Response(200, json.dumps(npm_doc({"1.0.0": stamp(D(days=100))})).encode())

    out = run_stage(tmp_path, npm_deps(10), slow, guard)
    assert len(calls) == 4
    assert (
        "dependency policy not checked: 6 packages (the time budget of this run was used up)"
        in (out.notes)
    )


def test_p2_a_blackholed_network_is_one_ledger_line_not_a_pass(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(stage, "POOL", 1)
    clock = Clock()
    guard = Guard(120, clock=clock, sleep=clock.sleep)

    def blackhole(method: str, url: str, body, headers: Mapping[str, str]) -> Response:
        clock.advance(20.0)
        raise HttpError("timed out")

    out = run_stage(tmp_path, npm_deps(20), blackhole, guard)
    assert out.findings == []
    stopped = [n for n in out.notes if "stopped for this run" in n]
    assert stopped and "17 packages" in stopped[0]  # 3 timeouts, then the host is stopped


# -- P3: the circuit breaker --------------------------------------------------------------------


def test_p3_a_429_with_a_long_retry_after_stops_the_host(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(stage, "POOL", 1)
    clock = Clock()
    calls: list[str] = []

    def limited(method: str, url: str, body, headers: Mapping[str, str]) -> Response:
        calls.append(url)
        return Response(429, b"slow down", {"retry-after": "3600"})

    out = run_stage(tmp_path, npm_deps(10), limited, Guard(120, clock=clock, sleep=clock.sleep))
    assert len(calls) == 1
    assert any(
        "9 packages (registry.npmjs.org stopped for this run: rate limited (HTTP 429, "
        "Retry-After 3600 s))" in n
        for n in out.notes
    )
    assert clock.slept == []  # a long Retry-After is not waited out


def test_p3_a_short_retry_after_is_waited_once_then_a_second_429_stops(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(stage, "POOL", 1)
    clock = Clock()
    calls: list[str] = []

    def limited(method: str, url: str, body, headers: Mapping[str, str]) -> Response:
        calls.append(url)
        return Response(429, b"", {"retry-after": "2"})

    out = run_stage(tmp_path, npm_deps(10), limited, Guard(120, clock=clock, sleep=clock.sleep))
    assert len(calls) == 2 and clock.slept == [2.0]
    assert any("stopped for this run" in n for n in out.notes)


def test_p3_three_failures_in_a_row_stop_the_host_and_a_success_resets(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(stage, "POOL", 1)
    clock = Clock()
    calls: list[str] = []

    def flaky(method: str, url: str, body, headers: Mapping[str, str]) -> Response:
        calls.append(url)
        return Response(503, b"down")

    out = run_stage(tmp_path, npm_deps(10), flaky, Guard(120, clock=clock, sleep=clock.sleep))
    assert len(calls) == 3
    assert any(
        "7 packages (registry.npmjs.org stopped for this run: 3 failures in a row)" in n
        for n in out.notes
    )
    guard = Guard(120)
    guard.failed("h")
    guard.failed("h")
    guard.ok("h")
    guard.failed("h")
    guard.before("h")  # still allowed: the run was not consecutive


def test_p3_failure_notes_are_aggregated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(stage, "POOL", 1)
    clock = Clock()

    def garbage(method: str, url: str, body, headers: Mapping[str, str]) -> Response:
        return Response(200, b"<html>")

    out = run_stage(tmp_path, npm_deps(30), garbage, Guard(120, clock=clock, sleep=clock.sleep))
    lines = [n for n in out.notes if n.startswith("dependency policy not checked")]
    assert len(lines) == stage.MAX_FAILURE_NOTES + 1
    assert "20 more packages" in lines[-1]


# -- P4: rules that must fail a test when they break ----------------------------------------------


def test_p4_the_noise_layer_blocks_likely_noise_for_a_policy_finding_in_a_test_path() -> None:
    from assay.noise.engine import classify_findings

    def finding(rule: str) -> dict[str, Any]:
        return {
            "id": "0" * 16,
            "kind": "supply-chain",
            "severity": "low",
            "state": "needs_validation",
            "rule_id": rule,
            "location": {
                "file": "tests/fixtures/helper.js",
                "path": "package-lock.json",
                "scope": "development",
                "direct": False,
                "version": "1.0.0",
            },
            "sources": [{"tool": "supply-chain", "rule_id": rule}],
        }

    # control: the same shape under another rule id collapses, so the block below is the cause
    (control,) = classify_findings([finding("removed-version")])
    assert control["hint"] == "likely_noise"
    for rule in (
        "dependency-recent-release",
        "dependency-deprecated",
        "dependency-yanked",
        "dependency-stale",
    ):
        (block,) = classify_findings([finding(rule)])
        assert block["hint"] == "needs_review", rule


def test_p4_the_host_allow_lists_are_exactly_the_documented_ones() -> None:
    assert frozenset({"registry.npmjs.org"}) == registry.NPM_HOSTS
    assert frozenset({"pypi.org"}) == registry.PYPI_HOSTS
    assert frozenset({"proxy.golang.org"}) == registry.GO_HOSTS
    assert frozenset({"rubygems.org", "index.rubygems.org"}) == registry.RUBYGEMS_HOSTS


@pytest.mark.parametrize(
    "name", ["@scope/pkg", "a#b", "a?b", "a@b", "..", "a/../b", "ünï", "@sc/../x", "a b"]
)
def test_p4_a_name_never_changes_the_host_of_a_request(name: str) -> None:
    urls: list[str] = []

    def record(method: str, url: str, body, headers) -> Response:
        urls.append(url)
        return Response(404, b"")

    for eco in (NPM, PYPI, RUBYGEMS, GO):
        registry.fetch(eco, name, ["1.0.0"], record)
    allowed = {
        "registry.npmjs.org",
        "pypi.org",
        "rubygems.org",
        "proxy.golang.org",
    }
    assert all(u.split("/")[2] in allowed and u.startswith("https://") for u in urls)
    assert all("#" not in u and "?" not in u and "/../" not in u for u in urls)


def test_p4_a_redirect_to_another_host_is_refused() -> None:
    from assay.supply_chain.http import ALLOWED_HOSTS, _HttpsOnlyRedirect

    token = ALLOWED_HOSTS.set(registry.NPM_HOSTS)
    try:
        with pytest.raises(HttpError):
            _HttpsOnlyRedirect().redirect_request(None, None, 302, "", {}, "https://evil.example/x")
    finally:
        ALLOWED_HOSTS.reset(token)


def test_p4_the_operator_off_switch_wins_over_a_repository_that_raises_the_cooldown(
    tmp_path: Path,
) -> None:
    from assay.config import DependencyPolicyConfig
    from assay.supply_chain.policy.settings import resolve

    settings, warnings = resolve(DependencyPolicyConfig(enabled=False), {"cooldown_days": 30})
    assert settings.enabled is False and settings.cooldown_days == 7
    assert warnings == ["ignored: dependency_policy.cooldown_days in the repository config"]
    # in a real scan: the repository raises, the operator disabled: no request, no finding
    home_config("dependency_policy:\n  enabled: false\n")
    target = project(
        tmp_path,
        {
            "package-lock.json": lock({"left-pad": "1.3.0"}),
            "assay.yaml": "dependency_policy:\n  cooldown_days: 30\n",
        },
    )
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=10))}))
    _res, doc = scan(tmp_path, net)
    assert target.exists() and net.registry_calls == [] and policy_findings(doc) == []


# -- P5: not_found, lookup_failed and the checks field ---------------------------------------------

S = PolicySettings()


def test_p5_a_missing_package_is_not_found_and_a_failure_is_lookup_failed(tmp_path: Path) -> None:
    net = Registry()
    ans = check.check("npm", "no-such-pkg-xyz", "1.0.0", net, S, tmp_path, NOW)
    assert ans["registry"] == {"status": "not_found"} and ans["answer"] == "unknown"
    assert any("not a clean result" in n and "mistyped or invented" in n for n in ans["notes"])
    net = Registry()
    net.npm("left-pad", (503, "unavailable"))
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path / "c2", NOW)
    assert ans["registry"] == {"status": "lookup_failed"} and ans["answer"] == "unknown"
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=100))}))
    ans = check.check("npm", "left-pad", "1.3.0", net, S, tmp_path / "c3", NOW)
    assert ans["registry"] == {"status": "found"}


def test_p5_an_unresolved_latest_for_a_missing_package_is_not_found(tmp_path: Path) -> None:
    ans = check.check("npm", "no-such-pkg-xyz", None, Registry(), S, tmp_path, NOW)
    assert ans["registry"]["status"] == "not_found" and ans["version_from"] == "unresolved"


def test_oq_a_pypi_and_go_can_say_no_signal_and_list_what_does_not_exist(tmp_path: Path) -> None:
    from tests.dp_support import pypi_doc

    net = Registry()
    net.pypi("idna", "3.7", pypi_doc(stamp(D(days=400))))
    ans = check.check("PyPI", "idna", "3.7", net, S, tmp_path, NOW)
    assert ans["answer"] == "no_signal"
    assert ans["checks"] == {"ran": ["malicious", "age", "withdrawn"], "not_available": ["stale"]}
    net = Registry()
    net.routes["https://proxy.golang.org/github.com/pub/lib/@v/v1.2.0.info"] = {
        "Version": "v1.2.0",
        "Time": stamp(D(days=400)),
    }
    ans = check.check("Go", "github.com/pub/lib", "1.2.0", net, S, tmp_path / "g", NOW)
    assert ans["answer"] == "no_signal"
    assert ans["checks"] == {"ran": ["malicious", "age"], "not_available": ["withdrawn", "stale"]}


def test_oq_a_a_failed_pypi_lookup_is_still_unknown(tmp_path: Path) -> None:
    net = Registry()
    net.pypi("idna", "3.7", (503, "down"))
    ans = check.check("PyPI", "idna", "3.7", net, S, tmp_path, NOW)
    assert ans["answer"] == "unknown" and ans["checks"]["ran"] == ["malicious"]


def test_oq_a_an_ecosystem_with_no_checker_stays_unknown(tmp_path: Path) -> None:
    ans = check.check("Maven", "org.x:y", "1.0", Registry(), S, tmp_path, NOW)
    assert ans["answer"] == "unknown"
    assert ans["checks"] == {"ran": ["malicious"], "not_available": ["age", "withdrawn", "stale"]}


# -- P6, P8, P10, open questions b, c, d -------------------------------------------------


def test_p6_a_deeply_nested_document_says_not_json_nested() -> None:
    body = b"[" * 100000 + b"]" * 100000

    def deep(method, url, data, headers) -> Response:
        return Response(200, body)

    facts = registry.fetch(NPM, "left-pad", ["1.3.0"], deep)["1.3.0"]
    assert facts.error == "registry answer is not JSON (nested too deeply)"


def test_p7_the_lookup_order_is_production_direct_then_alphabetical() -> None:
    def dep(name: str, scope: str, direct: bool) -> Dependency:
        return Dependency(NPM, name, "1", "l", scope=scope, direct=direct, public_registry=True)

    groups = {
        (NPM, "zdev", "1"): [dep("zdev", "development", True)],
        (NPM, "btrans", "1"): [dep("btrans", "production", False)],
        (NPM, "adirect", "1"): [dep("adirect", "production", True)],
        (NPM, "@babel/x", "1"): [dep("@babel/x", "production", False)],
    }
    assert [k[1] for k in stage._ordered(groups)] == ["adirect", "@babel/x", "btrans", "zdev"]


def test_p8_bidi_and_control_characters_are_escaped_everywhere() -> None:
    text = registry.clean_text("evil‮⁦txt​\x1b[31m")
    assert "‮" not in text and "⁦" not in text and "\x1b" not in text
    assert "\\u202e" in text and "\\u2066" in text and "\\x1b" in text


def test_p8_a_tampered_cache_file_is_cleaned_on_read(tmp_path: Path) -> None:
    facts = Facts(published=stamp(D(days=100)), deprecated="ok")
    cache.store(tmp_path, NPM, "left-pad", "1.3.0", facts, NOW)
    path = cache.entry_path(tmp_path, NPM, "left-pad", "1.3.0")
    doc = json.loads(path.read_text())
    doc["deprecated"] = "use v2‮"
    path.write_text(json.dumps(doc))
    got = cache.load(tmp_path, NPM, "left-pad", "1.3.0", NOW)
    assert got is not None and "‮" not in (got.deprecated or "")
    ans = check.check("npm", "left-pad", "1.3.0", Registry(), S, tmp_path, NOW)
    assert "‮" not in json.dumps(ans, ensure_ascii=False)


def test_p8_cache_names_differ_for_names_that_differ_only_in_case() -> None:
    root = Path("/c")
    a = cache.entry_path(root, GO, "github.com/Foo/Bar", "v1.0.0")
    b = cache.entry_path(root, GO, "github.com/foo/bar", "v1.0.0")
    assert str(a).lower() != str(b).lower()
    plain = cache.entry_path(root, NPM, "left-pad", "1.3.0")
    assert plain == root / "policy" / "npm" / "left-pad" / "1.3.0" / "facts.json"


def test_p10_a_repository_cannot_raise_the_cooldown_above_90() -> None:
    from assay.supply_chain.policy.settings import resolve

    settings, warnings = resolve(None, {"cooldown_days": 90})
    assert settings.cooldown_days == 90 and warnings == []
    settings, warnings = resolve(None, {"cooldown_days": 91})
    assert settings.cooldown_days == 7
    assert warnings == [
        "ignored: dependency_policy.cooldown_days (above the repository limit of 90) "
        "in the repository config"
    ]
    assert settings.ignored == (
        "dependency_policy.cooldown_days (above the repository limit of 90)",
    )


def test_oq_b_c_the_new_defaults() -> None:
    from assay.config import DependencyPolicyConfig

    block = DependencyPolicyConfig()
    assert (block.max_lookups, block.stale_days, block.total_seconds) == (1000, 1095, 120)
    DependencyPolicyConfig(max_lookups=2000)
    with pytest.raises(ValueError):
        DependencyPolicyConfig(max_lookups=2001)
    assert PolicySettings().stale_days == 1095 and PolicySettings().max_lookups == 1000


def test_oq_c_stale_is_production_only(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=3000))}))
    _res, doc = scan(tmp_path, net, lock({}, {"left-pad": "1.3.0"}))
    assert "dependency-stale" not in [f["rule_id"] for f in policy_findings(doc)]


def big_npm_document(extra: int) -> bytes:
    doc = npm_doc(
        {"1.0.0": stamp(D(days=900)), "1.1.0": stamp(D(days=500)), "1.2.0": stamp(D(days=300))}
    )
    doc["readme"] = "x" * extra
    return json.dumps(doc).encode()


def test_oq_d_the_npm_document_is_read_up_to_32_mib_and_every_version_is_cached(
    tmp_path: Path,
) -> None:
    net = Registry()
    net.routes["https://registry.npmjs.org/left-pad"] = (200, big_npm_document(9 * 1024 * 1024))
    _res, doc = scan(tmp_path, net, lock({"left-pad": "1.1.0"}))
    assert not any("not checked" in n for n in sc_entry(doc)["notes"])
    for version in ("1.0.0", "1.1.0", "1.2.0"):  # one document warmed the cache for all three
        got = cache.load(tmp_path / "cache", NPM, "left-pad", version, NOW)
        assert got is not None and got.published


def test_oq_d_over_the_cap_falls_back_to_the_version_endpoint(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(registry, "NPM_MAX_BODY", 1024)
    net = Registry()
    net.routes["https://registry.npmjs.org/left-pad"] = (200, big_npm_document(5000))
    net.routes["https://registry.npmjs.org/left-pad/1.1.0"] = {
        "name": "left-pad",
        "version": "1.1.0",
        "deprecated": "use something else",
    }
    _res, doc = scan(tmp_path, net, lock({"left-pad": "1.1.0"}))
    assert [f["rule_id"] for f in policy_findings(doc)] == ["dependency-deprecated"]
    notes = sc_entry(doc)["notes"]
    assert any(
        n.startswith(
            "dependency policy not checked: npm left-pad 1.1.0 (cooldown not checked: "
            "registry document over"
        )
        for n in notes
    )


def test_p1_a_lookalike_registry_host_is_an_override_not_the_public_registry() -> None:
    assert origin.npm_overrides("registry=https://registry.npmjs.org.evil.example/") == (
        True,
        set(),
    )
    assert origin.npm_overrides("registry=https://registry.npmjs.org/") == (False, set())
    assert origin.npm_overrides("@co:registry=http://registry.npmjs.org/")[1] == {"@co"}
