"""supply-chain S1: inventory and known-malicious versions (criteria 1-7).

OSV is a fake HTTP seam. `osv_MAL-2026-5348.json` is the real record (recorded from
api.osv.dev); the withdrawn and range records are built from the criteria's own values."""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from assay.config import ScanOptions
from assay.model import finding_id
from assay.output import validate
from assay.supply_chain import inventory
from assay.supply_chain.http import HttpError, Response
from assay.supply_chain.versions import in_github_range, in_range
from assay.tools import supply_chain
from assay.tools.base import ToolContext
from tests.conftest import FIXTURES as ROOT
from tests.conftest import FakeRunner, run_cli

FIX = ROOT / "supply_chain"
REAL_RECORD = json.loads((FIX / "osv_MAL-2026-5348.json").read_text())
TOKEN = "ghp_TESTTOKEN0123456789abcdef"


@dataclass
class FakeNet:
    """Stands in for api.osv.dev and api.github.com. `candidates` maps a package name to the
    ids querybatch returns; `records` maps an id to its record."""

    candidates: dict[str, list[str]] = field(default_factory=dict)
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    github: list[dict[str, Any]] = field(default_factory=list)
    down: str | None = None  # "refuse" | "500" | "garbage"
    calls: list[tuple[str, str, Mapping[str, str]]] = field(default_factory=list)
    batch_sizes: list[int] = field(default_factory=list)

    def __call__(
        self, method: str, url: str, body: bytes | None, headers: Mapping[str, str]
    ) -> Response:
        self.calls.append((method, url, headers))
        if self.down == "refuse":
            raise HttpError("connection refused")
        if self.down == "500":
            return Response(500, b"oops")
        if self.down == "garbage":
            return Response(200, b"<html>")
        if url.endswith("/querybatch"):
            queries = json.loads(body or b"{}")["queries"]
            self.batch_sizes.append(len(queries))
            results = []
            for q in queries:
                ids = self.candidates.get(q["package"]["name"], [])
                results.append(
                    {"vulns": [{"id": i, "modified": "2026-01-01T00:00:00Z"} for i in ids]}
                )
            return Response(200, json.dumps({"results": results}).encode())
        if "/v1/vulns/" in url:
            rec = self.records.get(url.rsplit("/", 1)[1])
            if rec is None:
                return Response(404, b"{}")
            return Response(200, json.dumps(rec).encode())
        if "api.github.com/advisories" in url:
            return Response(200, json.dumps(self.github).encode())
        return Response(404, b"{}")

    def osv_requests(self) -> list[str]:
        return [u for _, u, _ in self.calls if "osv.dev" in u]


def record(advisory: str, name: str, *, versions=None, events=None, withdrawn=None, eco="npm"):
    entry: dict[str, Any] = {"package": {"name": name, "ecosystem": eco}}
    if versions:
        entry["versions"] = versions
    if events:
        entry["ranges"] = [{"type": "SEMVER", "events": events}]
    out: dict[str, Any] = {
        "id": advisory,
        "summary": f"Malicious code in {name} ({eco})",
        "published": "2026-03-01T00:00:00Z",
        "affected": [entry],
    }
    if withdrawn:
        out["withdrawn"] = withdrawn
    return out


def lock(deps: dict[str, str], dev: dict[str, str] | None = None) -> str:
    pkgs: dict[str, Any] = {
        "": {"name": "app", "dependencies": dict(deps), "devDependencies": dict(dev or {})}
    }
    for name, version in {**deps, **(dev or {})}.items():
        pkgs[f"node_modules/{name}"] = {"version": version, "integrity": f"sha512-{name}"}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": pkgs})


def target_with(tmp_path: Path, text: str, name: str = "package-lock.json") -> Path:
    target = tmp_path / "proj"
    target.mkdir()
    (target / name).write_text(text)
    return target


def ctx(target: Path, net: FakeNet, tmp_path: Path, env: dict[str, str] | None = None):
    from assay.redact import Redactor

    return ToolContext(
        target=target,
        is_git=False,
        history=False,
        verification=False,
        active=False,
        runner=FakeRunner(),
        redactor=Redactor(),
        workdir=tmp_path,
        http=net,
        env=env or {},
    )


# ---- criterion 1: inventory with scope, direct and chain


def test_c1_package_lock_scope_direct_and_chain():
    inv = inventory.build(FIX / "npm")
    by = {d.name: d for d in inv.dependencies}
    assert by["lodash"].scope == "production" and by["lodash"].direct is True
    assert by["jest"].scope == "development"
    assert by["debug"].direct is False
    assert by["debug"].chain == ["express", "debug"]
    assert by["debug"].version == "2.6.9" and by["debug"].hash == "sha512-BBB"
    assert by["debug"].path == "package-lock.json" and by["debug"].ecosystem == "npm"


# (fixture directory, lockfile) -> {name: (version, scope, direct, chain)}
NPM_LIKE = {
    "debug": ("2.6.9", "production", False, ["express", "debug"]),
    "express": ("4.18.2", "production", True, ["express"]),
    "jest": ("29.7.0", "development", True, ["jest"]),
}
PY_LIKE = {
    "requests": ("2.31.0", "production", True, ["requests"]),
    "urllib3": ("2.0.7", "production", False, ["requests", "urllib3"]),
    "pytest": ("8.0.0", "development", True, ["pytest"]),
}
CASES = {
    "yarn/yarn.lock": NPM_LIKE,
    "yarn-berry/yarn.lock": NPM_LIKE,
    "pnpm/pnpm-lock.yaml": NPM_LIKE,
    "bun/bun.lock": NPM_LIKE,
    "poetry/poetry.lock": PY_LIKE,
    "uv/uv.lock": PY_LIKE,
    "cargo/Cargo.lock": {
        "serde": ("1.0.190", "production", True, ["serde"]),
        "serde_derive": ("1.0.190", "production", False, ["serde", "serde_derive"]),
        "tempfile": ("3.8.1", "development", True, ["tempfile"]),
    },
    "composer/composer.lock": {
        "monolog/monolog": ("3.5.0", "production", True, ["monolog/monolog"]),
        "psr/log": ("3.0.0", "production", False, ["monolog/monolog", "psr/log"]),
        "phpunit/phpunit": ("10.5.0", "development", True, ["phpunit/phpunit"]),
    },
    "ruby/Gemfile.lock": {
        "rails": ("7.1.0", "production", True, ["rails"]),
        "rack": ("3.0.8", "production", False, ["rails", "rack"]),
        "rspec": ("3.12.0", "development", True, ["rspec"]),
    },
    "nuget/packages.lock.json": {
        "Newtonsoft.Json": ("13.0.3", "production", True, ["Newtonsoft.Json"]),
        "Serilog": ("3.1.1", "production", True, ["Serilog"]),
        "Microsoft.Extensions.Logging": (
            "7.0.0",
            "production",
            False,
            ["Serilog", "Microsoft.Extensions.Logging"],
        ),
    },
    "pub/pubspec.lock": {
        "http": ("1.1.0", "production", True, ["http"]),
        "lints": ("3.0.0", "development", True, ["lints"]),
        "meta": ("1.9.1", "production", False, ["meta"]),
    },
    "go/go.sum": {
        "github.com/gin-gonic/gin": ("1.9.1", "production", True, ["github.com/gin-gonic/gin"]),
        "golang.org/x/net": ("0.17.0", "production", False, ["golang.org/x/net"]),
    },
    "pipenv/Pipfile.lock": {
        "requests": ("2.31.0", "production", True, ["requests"]),
        "urllib3": ("2.0.7", "production", False, ["urllib3"]),
        "pytest": ("8.0.0", "development", True, ["pytest"]),
    },
    "pypi/requirements.txt": {
        "requests": ("2.31.0", "production", True, ["requests"]),
        "urllib3": ("2.0.7", "production", False, ["requests", "urllib3"]),
    },
    "pypi/requirements-dev.txt": {"pytest": ("8.0.0", "development", True, ["pytest"])},
    # the lockfile cannot say direct: None, never a guess
    "gradle/gradle.lockfile": {
        "com.squareup.okhttp3:okhttp": ("4.12.0", "production", None, None),
        "junit:junit": ("4.13.2", "development", None, None),
    },
    "gradle/libs.versions.toml": {
        "org.jetbrains.kotlin:kotlin-stdlib": ("1.9.0", "production", True, None),
        "com.squareup.okio:okio": ("3.6.0", "production", True, None),
    },
    "maven/pom.xml": {
        "com.google.guava:guava": ("32.1.0-jre", "production", True, None),
        "junit:junit": ("4.13.2", "development", True, None),
    },
    "swift/Package.resolved": {
        "github.com/apple/swift-nio": ("2.60.0", "production", None, None),
    },
    "cocoapods/Podfile.lock": {
        "Alamofire": ("5.8.0", "production", True, ["Alamofire"]),
        "SDWebImage": ("5.18.0", "production", True, ["SDWebImage"]),
    },
}


@pytest.mark.parametrize("relpath", sorted(CASES))
def test_c2_every_door7_manager_is_inventoried(relpath: str):
    expected = CASES[relpath]
    inv = inventory.build(FIX / relpath.split("/")[0])
    got = {d.name: d for d in inv.dependencies if d.path == relpath.split("/", 1)[1]}
    assert set(got) == set(expected), relpath
    for name, (version, scope, direct, chain) in expected.items():
        d = got[name]
        assert (d.version, d.scope, d.direct) == (version, scope, direct), (relpath, name)
        if chain is not None:
            assert d.chain == chain, (relpath, name)


def test_c2_ecosystems_and_hashes():
    inv = inventory.build(FIX)
    eco = {(d.path, d.ecosystem) for d in inv.dependencies}
    for path, ecosystem in [
        ("yarn/yarn.lock", "npm"),
        ("uv/uv.lock", "PyPI"),
        ("go/go.sum", "Go"),
        ("ruby/Gemfile.lock", "RubyGems"),
        ("gradle/gradle.lockfile", "Maven"),
        ("swift/Package.resolved", "SwiftURL"),
        ("cocoapods/Podfile.lock", "CocoaPods"),
        ("pub/pubspec.lock", "Pub"),
        ("cargo/Cargo.lock", "crates.io"),
        ("composer/composer.lock", "Packagist"),
        ("nuget/packages.lock.json", "NuGet"),
    ]:
        assert (path, ecosystem) in eco
    by = {(d.path, d.name): d for d in inv.dependencies}
    assert by[("swift/Package.resolved", "github.com/apple/swift-nio")].hash == "abc123"
    assert by[("cargo/Cargo.lock", "serde")].hash == "serdechecksum"
    assert by[("go/go.sum", "golang.org/x/net")].hash == "h1:netzip="
    assert by[("uv/uv.lock", "requests")].hash == "sha256:uvreq"


def test_c1_inventory_json_is_written_by_the_tool(tmp_path: Path):
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}, {"jest": "29.7.0"}))
    run = supply_chain.run(ctx(target, FakeNet(), tmp_path))
    data = json.loads(run.artifacts["supply-chain/inventory.json"])
    deps = {d["name"]: d for d in data["dependencies"]}
    assert deps["lodash"]["scope"] == "production"
    assert deps["jest"]["scope"] == "development"
    assert set(deps["lodash"]) == {
        "ecosystem", "name", "version", "hash", "scope", "direct", "chain", "path",
    }  # fmt: skip


def test_c1_inventory_json_lands_in_the_run_dir(tmp_path: Path):
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}))
    out = tmp_path / "out" / "f.json"
    opts = ScanOptions(target=str(target), out=out, tools=["supply-chain"])
    res = run_cli(opts, FakeRunner(), http=FakeNet())
    assert res.code == 0
    inv = json.loads((tmp_path / "out" / "f.run" / "supply-chain" / "inventory.json").read_text())
    assert inv["dependencies"][0]["name"] == "lodash"


# ---- criterion 2: the ledger lists lockfiles found and not readable


def test_c2_ledger_lists_read_and_unreadable_lockfiles(tmp_path: Path):
    target = tmp_path / "proj"
    shutil.copytree(FIX / "unreadable", target)
    (target / "package-lock.json").write_text(lock({"lodash": "4.17.21"}))
    run = supply_chain.run(ctx(target, FakeNet(), tmp_path))
    notes = "\n".join(run.notes)
    assert "lockfile read: package-lock.json (1 packages)" in notes
    assert "lockfile not readable: conan.lock" in notes
    assert "lockfile not readable: broken/package-lock.json (not valid JSON" in notes
    assert run.status == "ran"


def test_c2_symlinked_lockfile_is_not_followed(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_text(lock({"lodash": "4.17.21"}))
    (target / "package-lock.json").symlink_to(outside)
    assert inventory.build(target).dependencies == []


# ---- criteria 3, 4, 5: matching


def test_c3_known_malicious_version_is_confirmed_critical(tmp_path: Path):
    target = target_with(tmp_path, lock({"os-ulid-void": "3.0.2"}))
    net = FakeNet({"os-ulid-void": ["MAL-2026-5348"]}, {"MAL-2026-5348": REAL_RECORD})
    run = supply_chain.run(ctx(target, net, tmp_path))
    assert run.status == "ran"
    (f,) = run.findings
    assert (f.kind, f.state, f.severity) == ("supply-chain", "confirmed", "critical")
    out = f.to_json()
    assert out["references"]["advisory"] == "MAL-2026-5348"
    assert out["references"]["advisory_published"] == "2026-06-09T09:47:44Z"
    loc = out["location"]
    assert loc["scope"] == "production" and loc["direct"] is True
    assert loc["chain"] == ["os-ulid-void"] and loc["package"] == "os-ulid-void"
    assert loc["version"] == "3.0.2" and loc["ecosystem"] == "npm"
    assert loc["path"] == "package-lock.json"
    # door 2: sha256("supply-chain\n" + ecosystem, package, version, advisory)[:16]
    assert f.id == finding_id("supply-chain", ["npm", "os-ulid-void", "3.0.2", "MAL-2026-5348"])


def test_c3_transitive_malicious_dependency_keeps_its_chain(tmp_path: Path):
    pkgs = {
        "": {"name": "app", "dependencies": {"express": "^4"}},
        "node_modules/express": {"version": "4.18.2", "dependencies": {"evil-pkg": "1.0.0"}},
        "node_modules/evil-pkg": {"version": "1.0.0"},
    }
    target = target_with(tmp_path, json.dumps({"lockfileVersion": 3, "packages": pkgs}))
    rec = record("MAL-2026-1", "evil-pkg", versions=["1.0.0"])
    net = FakeNet({"evil-pkg": ["MAL-2026-1"]}, {"MAL-2026-1": rec})
    (f,) = supply_chain.run(ctx(target, net, tmp_path)).findings
    assert f.location["chain"] == ["express", "evil-pkg"] and f.location["direct"] is False


def test_c3_finding_validates_against_the_schema_and_the_gate_fails(tmp_path: Path):
    target = target_with(tmp_path, lock({"os-ulid-void": "3.0.2"}))
    net = FakeNet({"os-ulid-void": ["MAL-2026-5348"]}, {"MAL-2026-5348": REAL_RECORD})
    out = tmp_path / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]), FakeRunner(), http=net
    )
    assert res.code == 1
    doc = json.loads(out.read_text())
    validate(doc)
    assert doc["findings"][0]["kind"] == "supply-chain"
    assert "supply-chain" in res.out and "critical 1" in res.out
    ran = [c for c in doc["coverage"] if c["status"] == "ran"]
    assert [(c["tool"], c["kind"]) for c in ran] == [("supply-chain", "supply-chain")]


def test_c3_sarif_maps_supply_chain(tmp_path: Path):
    from assay.sarif import to_sarif

    target = target_with(tmp_path, lock({"os-ulid-void": "3.0.2"}))
    net = FakeNet({"os-ulid-void": ["MAL-2026-5348"]}, {"MAL-2026-5348": REAL_RECORD})
    out = tmp_path / "f.json"
    run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]), FakeRunner(), http=net
    )
    result = to_sarif(json.loads(out.read_text()))["runs"][0]["results"][0]
    assert result["ruleId"] == "MAL-2026-5348" and result["level"] == "error"
    props = result["properties"]
    assert props["kind"] == "supply-chain" and props["scope"] == "production"
    assert props["chain"] == ["os-ulid-void"] and props["advisory"] == "MAL-2026-5348"


def test_c4_withdrawn_advisory_emits_nothing(tmp_path: Path):
    rec = record("MAL-2026-2", "evil", versions=["1.0.0"], withdrawn="2026-04-01T00:00:00Z")
    net = FakeNet({"evil": ["MAL-2026-2"]}, {"MAL-2026-2": rec})
    target = target_with(tmp_path, lock({"evil": "1.0.0"}))
    run = supply_chain.run(ctx(target, net, tmp_path))
    assert run.status == "ran" and run.findings == []


def test_c5_version_outside_the_affected_versions(tmp_path: Path):
    rec = record("MAL-2026-3", "evil", versions=["1.2.3"])
    net = FakeNet({"evil": ["MAL-2026-3"]}, {"MAL-2026-3": rec})  # OSV lists it, the record says no
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"evil": "1.2.4"})), net, tmp_path))
    # criterion 5 is about the match; S4 (criterion 20) adds a separate low warning for the
    # other, malicious versions, so "no finding for the advisory" means no confirmed one
    assert [f for f in run.findings if f.state == "confirmed"] == []


def test_c5_range_inside_is_a_finding_and_outside_is_not(tmp_path: Path):
    events = [{"introduced": "2.0.0"}, {"fixed": "2.0.3"}]
    rec = record("MAL-2026-4", "evil", events=events)
    for version, count in (("2.0.1", 1), ("2.0.3", 0), ("1.9.9", 0)):
        net = FakeNet({"evil": ["MAL-2026-4"]}, {"MAL-2026-4": rec})
        sub = tmp_path / version
        sub.mkdir()
        run = supply_chain.run(ctx(target_with(sub, lock({"evil": version})), net, sub))
        confirmed = [f for f in run.findings if f.state == "confirmed"]  # S4 adds a low warning
        assert len(confirmed) == count, version


def test_c5_range_arithmetic():
    ev = [{"introduced": "2.0.0"}, {"fixed": "2.0.3"}]
    assert in_range("2.0.1", ev) and not in_range("2.0.3", ev) and not in_range("1.9.9", ev)
    assert in_range("2.0.10", [{"introduced": "0"}]) and not in_range(
        "2.0.4", [{"introduced": "0"}, {"last_affected": "2.0.3"}]
    )
    assert in_range("1.0.0-rc1", [{"introduced": "0"}, {"fixed": "1.0.0"}])
    assert in_github_range("2.0.1", ">= 2.0.0, < 2.0.3") and not in_github_range(
        "2.0.3", ">= 2.0.0, < 2.0.3"
    )
    assert in_github_range("1.2.3", "= 1.2.3") and in_github_range("9.0.0", ">= 0")


def test_only_mal_records_are_fetched(tmp_path: Path):
    net = FakeNet({"lodash": ["GHSA-aaaa-bbbb-cccc"]}, {})
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"lodash": "4.17.21"})), net, tmp_path))
    assert run.findings == [] and not any("/v1/vulns/" in u for u in net.osv_requests())


# ---- criterion 6: OSV down is failed, never ran with no findings


@pytest.mark.parametrize("mode", ["refuse", "500", "garbage"])
def test_c6_osv_failure_fails_the_tool(tmp_path: Path, mode: str):
    net = FakeNet(down=mode)
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"lodash": "4.17.21"})), net, tmp_path))
    assert run.status == "failed" and run.reason and "OSV" in run.reason


def test_c6_failed_tool_makes_the_scan_incomplete(tmp_path: Path):
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}))
    out = tmp_path / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]),
        FakeRunner(),
        http=FakeNet(down="refuse"),
    )
    assert res.code == 3
    entry = next(c for c in json.loads(out.read_text())["coverage"] if c["tool"] == "supply-chain")
    assert entry["status"] == "failed" and "OSV" in entry["reason"]


# ---- criterion 7: one request per 1 000 dependencies


def test_c7_batches_of_at_most_1000(tmp_path: Path):
    deps = {f"pkg-{i}": "1.0.0" for i in range(2500)}
    net = FakeNet()
    supply_chain.run(ctx(target_with(tmp_path, lock(deps)), net, tmp_path))
    assert net.batch_sizes == [1000, 1000, 500]
    assert len([u for u in net.osv_requests() if u.endswith("/querybatch")]) == 3


def test_c7_exactly_1000_is_one_request_and_none_without_lockfiles(tmp_path: Path):
    deps = {f"pkg-{i}": "1.0.0" for i in range(1000)}
    net = FakeNet()
    supply_chain.run(ctx(target_with(tmp_path, lock(deps)), net, tmp_path))
    assert net.batch_sizes == [1000]
    empty = tmp_path / "empty"
    empty.mkdir()
    net2 = FakeNet()
    run = supply_chain.run(ctx(empty, net2, tmp_path))
    assert run.status == "ran" and net2.calls == []


def test_c7_the_same_version_in_two_lockfiles_is_queried_once(tmp_path: Path):
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}))
    (target / "sub").mkdir()
    (target / "sub" / "package-lock.json").write_text(lock({"lodash": "4.17.21"}))
    net = FakeNet()
    supply_chain.run(ctx(target, net, tmp_path))
    assert net.batch_sizes == [1]


# ---- GitHub malware advisories


def test_github_skipped_without_token(tmp_path: Path):
    net = FakeNet()
    run = supply_chain.run(ctx(target_with(tmp_path, lock({"lodash": "4.17.21"})), net, tmp_path))
    assert "github malware advisories skipped: no token" in run.notes
    assert not any("github.com" in u for _, u, _ in net.calls)


def test_github_malware_with_token(tmp_path: Path):
    advisory = {
        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
        "published_at": "2026-05-05T00:00:00Z",
        "withdrawn_at": None,
        "summary": "Malware in evil-gh (npm)",
        "identifiers": [{"type": "GHSA", "value": "GHSA-xxxx-yyyy-zzzz"}],
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "evil-gh"},
                "vulnerable_version_range": ">= 1.0.0, < 1.5.0",
            }
        ],
    }
    net = FakeNet(github=[advisory])
    target = target_with(tmp_path, lock({"evil-gh": "1.2.0", "lodash": "4.17.21"}))
    c = ctx(target, net, tmp_path, env={"GITHUB_TOKEN": TOKEN})
    run = supply_chain.run(c)
    (f,) = run.findings
    assert (
        f.rule_id == "GHSA-xxxx-yyyy-zzzz" and f.severity == "critical" and f.state == "confirmed"
    )
    assert f.to_json()["references"]["advisory_published"] == "2026-05-05T00:00:00Z"
    assert "github malware advisories skipped: no token" not in run.notes
    gh = [(u, h) for _, u, h in net.calls if "api.github.com" in u]
    assert gh and gh[0][1]["Authorization"] == f"Bearer {TOKEN}"
    assert all(TOKEN not in u for u, _ in gh)  # never in the URL
    blob = json.dumps([f.to_json(), run.notes, run.raw_out, run.artifacts, run.reason])
    assert TOKEN not in blob
    assert TOKEN in c.redactor.values  # masked everywhere the run writes


def test_github_advisory_already_found_by_osv_counts_once(tmp_path: Path):
    rec = record("MAL-2026-9", "evil", versions=["1.0.0"])
    rec["aliases"] = ["GHSA-dupe-dupe-dupe"]
    advisory = {
        "ghsa_id": "GHSA-dupe-dupe-dupe",
        "published_at": "2026-05-05T00:00:00Z",
        "identifiers": [],
        "vulnerabilities": [
            {"package": {"ecosystem": "npm", "name": "evil"}, "vulnerable_version_range": ">= 0"}
        ],
    }
    net = FakeNet({"evil": ["MAL-2026-9"]}, {"MAL-2026-9": rec}, [advisory])
    target = target_with(tmp_path, lock({"evil": "1.0.0"}))
    run = supply_chain.run(ctx(target, net, tmp_path, env={"GITHUB_TOKEN": TOKEN}))
    assert [f.rule_id for f in run.findings] == ["MAL-2026-9"]


def test_github_withdrawn_advisory_is_ignored(tmp_path: Path):
    advisory = {
        "ghsa_id": "GHSA-wdrw-wdrw-wdrw",
        "withdrawn_at": "2026-05-06T00:00:00Z",
        "vulnerabilities": [
            {"package": {"ecosystem": "npm", "name": "evil"}, "vulnerable_version_range": ">= 0"}
        ],
    }
    net = FakeNet(github=[advisory])
    run = supply_chain.run(
        ctx(
            target_with(tmp_path, lock({"evil": "1.0.0"})),
            net,
            tmp_path,
            env={"GITHUB_TOKEN": TOKEN},
        )
    )
    assert run.findings == []


def test_token_is_never_handed_to_a_tool_binary(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    target = target_with(tmp_path, lock({"lodash": "4.17.21"}))
    runner = FakeRunner()
    out = tmp_path / "f.json"
    run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]), runner, http=FakeNet()
    )
    assert all(TOKEN not in " ".join(c) for c in runner.calls)
    assert all(e is None or TOKEN not in json.dumps(dict(e)) for e in runner.envs)
    assert TOKEN not in out.read_text()
    assert TOKEN not in "".join(
        p.read_text() for p in (tmp_path / "f.run").rglob("*") if p.is_file()
    )


# ---- door 1: the tool is on by default and the schema accepts the kind


def test_tool_is_default_and_in_tools():
    from assay.config import TOOLS, default_tools
    from assay.scan import STATIC_TOOLS

    assert "supply-chain" in TOOLS and "supply-chain" in default_tools()
    assert any(n == "supply-chain" for n, _, _ in STATIC_TOOLS)


def test_cocoapods_is_inventoried_but_never_queried(tmp_path: Path):
    net = FakeNet()
    run = supply_chain.run(ctx(FIX / "cocoapods", net, tmp_path))
    assert net.calls == [] and any("CocoaPods" in n for n in run.notes)
    assert "Alamofire" in run.artifacts["supply-chain/inventory.json"]


def test_package_lock_v1_nested_tree(tmp_path: Path):
    v1 = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {"version": "4.18.2", "requires": {"debug": "2.6.9"}},
            "debug": {"version": "2.6.9"},
            "jest": {"version": "29.7.0", "dev": True},
        },
    }
    target = target_with(tmp_path, json.dumps(v1))
    inv = inventory.build(target)
    by = {d.name: d for d in inv.dependencies}
    assert by["jest"].scope == "development"
    assert by["debug"].chain == ["express", "debug"] and by["debug"].direct is False


def test_https_only_redirect_refuses_http_target():
    import urllib.request

    from assay.supply_chain.http import HttpError, _HttpsOnlyRedirect

    handler = _HttpsOnlyRedirect()
    req = urllib.request.Request("https://api.osv.dev/v1/querybatch")
    import pytest as _pytest

    with _pytest.raises(HttpError):
        handler.redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")
    assert (
        handler.redirect_request(req, None, 302, "Found", {}, "https://api.osv.dev/v2") is not None
    )
