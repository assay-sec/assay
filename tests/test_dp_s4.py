"""dependency-policy S4 (criteria 29-38): the lookup bound, the cache, `--restrict-to`, the pinned
AST rules, escaping, and the readers that already show supply-chain findings."""

from __future__ import annotations

import ast
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.output import validate
from assay.supply_chain.http import HttpError
from tests.dp_support import (
    NOW,
    Registry,
    lock,
    npm_doc,
    policy_findings,
    sc_entry,
    scan,
    stamp,
)
from tests.test_dp_s1 import home_config

D = timedelta
SRC = Path(__file__).parent.parent / "src" / "assay"


# -- criterion 29: the cap ---


@pytest.mark.parametrize(("count", "left"), [(301, 1), (300, 0)])
def test_c29_the_lookup_cap(tmp_path: Path, count: int, left: int) -> None:
    home_config("dependency_policy:\n  max_lookups: 300\n")
    names = [f"pkg{i:03d}" for i in range(count)]
    net = Registry()
    for n in names:
        net.npm(n, npm_doc({"1.0.0": stamp(D(days=100))}))
    _res, doc = scan(tmp_path, net, lock({n: "1.0.0" for n in names}))
    assert len(net.registry_calls) == min(count, 300)
    notes = [n for n in sc_entry(doc)["notes"] if "over the limit" in n]
    assert notes == (
        [
            "dependency policy not checked: 1 packages over the limit of 300 "
            "(the first one skipped: npm pkg300 1.0.0)"
        ]
        if left
        else []
    )
    assert sc_entry(doc)["status"] == "ran"


def test_c29_direct_dependencies_are_looked_up_first(tmp_path: Path) -> None:
    home_config("dependency_policy:\n  max_lookups: 1\n")
    pkgs = {
        "": {"name": "app", "dependencies": {"zz-direct": "1.0.0"}},
        "node_modules/zz-direct": {"version": "1.0.0", "dependencies": {"aa-nested": "1.0.0"}},
        "node_modules/aa-nested": {"version": "1.0.0"},
    }
    text = json.dumps({"name": "app", "lockfileVersion": 3, "packages": pkgs})
    net = Registry()
    net.npm("zz-direct", npm_doc({"1.0.0": stamp(D(days=1))}))
    net.npm("aa-nested", npm_doc({"1.0.0": stamp(D(days=1))}))
    _res, doc = scan(tmp_path, net, text)
    assert net.registry_calls == ["https://registry.npmjs.org/zz-direct"]
    assert [f["location"]["package"] for f in policy_findings(doc)] == ["zz-direct"]


# -- criteria 31, 32: the cache and offline ---


def test_c31_cache_behaviour(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=2))}, {"1.3.0": "use v2"}))
    target_text = lock({"left-pad": "1.3.0"})

    def go(now: datetime, name: str):
        _res, doc = scan_in(tmp_path / name, target_text, net, now, cache)
        return doc

    first = go(NOW, "a")
    assert len(net.registry_calls) == 1
    assert {f["rule_id"] for f in policy_findings(first)} >= {
        "dependency-recent-release",
        "dependency-deprecated",
    }
    again = go(NOW + D(hours=1), "b")  # fresh: no request
    assert len(net.registry_calls) == 1
    assert {f["rule_id"] for f in policy_findings(again)} >= {"dependency-deprecated"}
    later = go(NOW + D(hours=25), "c")  # state older than 24 h: refetched
    assert len(net.registry_calls) == 2
    assert policy_findings(later)
    # the refresh fails: the cached state is not used, the cooldown still comes from the cache
    net.npm("left-pad", HttpError("offline"))
    stale = go(NOW + D(hours=50), "d")
    rules = {f["rule_id"] for f in policy_findings(stale)}
    assert "dependency-deprecated" not in rules
    assert any(
        n.startswith("dependency policy not checked: npm left-pad 1.3.0")
        for n in sc_entry(stale)["notes"]
    )


def scan_in(tmp: Path, text: str, net: Registry, now: datetime, cache: Path):
    from assay.config import ScanOptions
    from tests.conftest import FakeRunner, run_cli

    target = tmp / "proj"
    target.mkdir(parents=True)
    (target / "package-lock.json").write_text(text)
    out = tmp / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]),
        FakeRunner(),
        http=net,
        dependency_policy=True,
        cache_dir=cache,
        now=lambda: now,
    )
    return res, json.loads(out.read_text())


def test_c32_offline_finishes_with_a_note_per_uncached_package(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    warm = Registry()
    warm.npm("warm-pkg", npm_doc({"1.0.0": stamp(D(days=2))}))
    text = lock({"warm-pkg": "1.0.0", "cold-pkg": "1.0.0"})
    scan_in(tmp_path / "w", lock({"warm-pkg": "1.0.0"}), warm, NOW, cache)
    offline = Registry()
    offline.npm("warm-pkg", HttpError("offline"))
    offline.npm("cold-pkg", HttpError("offline"))
    res, doc = scan_in(tmp_path / "o", text, offline, NOW + D(hours=30), cache)
    assert res.code == 0
    found = policy_findings(doc)
    assert [f["location"]["package"] for f in found] == ["warm-pkg"]  # cached publish time
    notes = sc_entry(doc)["notes"]
    assert any("not checked: npm cold-pkg 1.0.0" in n for n in notes)
    assert "no signal" not in json.dumps(doc).lower()


# -- criterion 33: --restrict-to ---


def test_c33_restrict_to_reads_only_the_lockfiles_in_scope(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    for d, pkg in (("a", "pkg-a"), ("b", "pkg-b")):
        (target / d).mkdir(parents=True)
        (target / d / "package-lock.json").write_text(lock({pkg: "1.0.0"}))
    net = Registry()
    net.npm("pkg-a", npm_doc({"1.0.0": stamp(D(days=1))}))
    net.npm("pkg-b", npm_doc({"1.0.0": stamp(D(days=1))}))
    _res, doc = scan(tmp_path, net, extra_opts={"restrict_to": ["a/package-lock.json"]})
    assert net.registry_calls == ["https://registry.npmjs.org/pkg-a"]
    assert [f["location"]["package"] for f in policy_findings(doc)] == ["pkg-a"]
    # warm cache: zero requests and fast
    start = time.monotonic()
    before = len(net.registry_calls)
    scan(tmp_path, net, extra_opts={"restrict_to": ["a/package-lock.json"]})
    assert len(net.registry_calls) == before
    assert time.monotonic() - start < 2


# -- criterion 35: pinned AST rules ---

FORBIDDEN = {"subprocess", "socket", "ssl", "http.client", "urllib.request", "requests", "httpx"}
LLM = ("assay.hunt", "assay.triage", "assay.chat", "anthropic", "openai")


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{a.name}" for a in node.names)
    return found


def _bad(imports: set[str]) -> set[str]:
    return {i for i in imports if i in FORBIDDEN or i.startswith(LLM)}


def test_c35_the_policy_package_has_no_llm_subprocess_or_socket() -> None:
    files = sorted((SRC / "supply_chain" / "policy").glob("*.py"))
    assert len(files) >= 6
    for path in files:
        assert _bad(_imports(ast.parse(path.read_text()))) == set(), path.name
    cli = SRC / "cli_depcheck.py"
    assert _bad(_imports(ast.parse(cli.read_text()))) == set()


def test_c35_the_mcp_tool_imports_nothing_forbidden() -> None:
    tree = ast.parse((SRC / "mcp_server.py").read_text())
    top = {n for n in tree.body if isinstance(n, ast.Import | ast.ImportFrom)}
    assert _bad(_imports(ast.Module(body=list(top), type_ignores=[]))) == set()
    tool = next(
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "dependency_check"
    )
    assert _bad(_imports(tool)) == set()


def test_c35_nothing_reads_the_repository_value_in_the_request_path() -> None:
    for name in ("registry", "stage", "check", "rules", "cache"):
        text = (SRC / "supply_chain" / "policy" / f"{name}.py").read_text()
        assert "repo_dependency_policy" not in text, name
    assert (
        "repo_dependency_policy" not in (SRC / "supply_chain" / "policy" / "check.py").read_text()
    )


def test_c35_a_hostile_repository_value_never_reaches_a_request(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(lock({"left-pad": "1.3.0"}))
    (target / "assay.yaml").write_text(
        "dependency_policy:\n  registry: https://evil.example/x\n  cooldown_days: 30\n"
    )
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=1))}))
    scan(tmp_path, net)
    hosts = {u.split("/")[2] for _m, u, _h in net.calls}
    assert hosts <= {"registry.npmjs.org", "api.osv.dev"}


# -- criterion 36: registry text ---


def test_c36_registry_text_is_capped_escaped_masked_and_never_followed(tmp_path: Path) -> None:
    hostile = "see https://evil.example/pay \x1b[2J\x07 " + "y" * 400
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=900))}, {"1.3.0": hostile}))
    _res, doc = scan(tmp_path, net)
    blob = json.dumps(doc)
    assert "\\u001b" not in blob and "\\u0007" not in blob  # no raw control character kept
    assert all(c.startswith("https://registry.npmjs.org") or "osv" in c for c in net.registry_calls)
    assert not any("evil.example" in u for _m, u, _h in net.calls)
    (f,) = [f for f in policy_findings(doc) if f["rule_id"] == "dependency-deprecated"]
    assert f["evidence"].count("y") <= 200


def test_c36_a_hostile_note_reason_is_escaped(tmp_path: Path) -> None:
    net = Registry()
    net.npm("left-pad", (500, b"boom\x1b[31m\nsecret"))
    _res, doc = scan(tmp_path, net)
    for note in sc_entry(doc)["notes"]:
        assert "\x1b" not in note and "\n" not in note


def test_c36_the_mcp_answer_escapes_registry_text(tmp_path: Path) -> None:
    from assay.supply_chain.policy import check
    from assay.supply_chain.policy.settings import PolicySettings

    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=900))}, {"1.3.0": "bad\x1b[31m\x00"}))
    ans = check.check("npm", "left-pad", "1.3.0", net, PolicySettings(), tmp_path, NOW)
    assert ans["withdrawn"]["reason"] == "bad\\x1b[31m\\x00"


# -- criteria 37, 38: the readers ---


def one_run(tmp_path: Path):
    net = Registry()
    net.npm("left-pad", npm_doc({"1.3.0": stamp(D(days=1))}, {"1.3.0": "use v2"}))
    sarif = tmp_path / "out.sarif"
    res, doc = scan(tmp_path, net, extra_opts={"sarif": sarif})
    return res, doc, sarif


def test_c37_schema_and_sarif(tmp_path: Path) -> None:
    _res, doc, sarif = one_run(tmp_path)
    validate(doc)
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    mine = [r for r in results if r["ruleId"].startswith("dependency-")]
    assert sorted(r["ruleId"] for r in mine) == [
        "dependency-deprecated",
        "dependency-recent-release",
    ]
    assert {r["level"] for r in mine} == {"note"}


def test_c37_pr_comment_finding_and_overview_read_them(tmp_path: Path) -> None:
    _res, doc, _sarif = one_run(tmp_path)
    path = tmp_path / "f0.json"
    assert path.exists()
    runner = CliRunner()
    pr = runner.invoke(app, ["pr-comment", str(path)])
    assert pr.exit_code == 0, pr.output
    fid = policy_findings(doc)[0]["id"]
    one = runner.invoke(app, ["finding", fid, "--run", str(path), "--json"])
    assert one.exit_code == 0 and "dependency-" in one.output


def test_c38_the_noise_layer_never_collapses_a_policy_finding(tmp_path: Path) -> None:
    from assay.noise.engine import classify_findings

    for path, scope, direct in (
        ("test/package-lock.json", "development", False),
        ("docs/examples/package-lock.json", "production", False),
        ("package-lock.json", "development", True),
    ):
        for rule in (
            "dependency-recent-release",
            "dependency-deprecated",
            "dependency-yanked",
            "dependency-stale",
        ):
            finding = {
                "id": "0" * 16,
                "kind": "supply-chain",
                "severity": "low",
                "state": "needs_validation",
                "rule_id": rule,
                "location": {"path": path, "scope": scope, "direct": direct, "version": "1.0.0"},
                "sources": [{"tool": "supply-chain", "rule_id": rule}],
            }
            (block,) = classify_findings([finding])
            assert block["hint"] == "needs_review", (path, rule, block)


def test_c38_in_a_real_run_the_hint_is_needs_review(tmp_path: Path) -> None:
    _res, doc, _sarif = one_run(tmp_path)
    assert policy_findings(doc)
    assert {f["noise"]["hint"] for f in policy_findings(doc)} == {"needs_review"}


# -- criterion 34: the docs ---


def test_c34_the_docs_state_the_network_use_the_keys_and_the_never_no_signal_rule() -> None:
    root = SRC.parent.parent
    readme = (root / "README.md").read_text()
    assert (
        "the registry of each locked package (npm, PyPI, RubyGems, Go proxy) for publish dates "
        "and withdrawn state"
    ) in readme.replace("\n  ", " ")
    reference = (root / "docs" / "reference.md").read_text()
    for key in ("cooldown_days", "stale_days", "max_lookups", "enabled"):
        assert key in reference
    assert "never `no_signal` after a failed" in reference.replace("\n", " ")
    for doc in ("docs/integrations/reference.md", "docs/integrations/orchestrators.md"):
        text = (root / doc).read_text()
        assert "eleven tools" in text and "dependency_check" in text
