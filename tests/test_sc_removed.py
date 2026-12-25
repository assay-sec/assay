"""A package the registry no longer serves (HTTP 404/410) is not a failure of the code analysis.

Malicious packages are routinely unpublished, so the advisory finding for a removed version must
reach `findings.json` and fail the gate (AD-088). The fake HTTP seam answers 404 for every
registry download, as npm does for `os-ulid-void 3.0.2`."""

from __future__ import annotations

import json
from pathlib import Path

from assay.config import ScanOptions
from assay.output import validate
from assay.supply_chain.http import HttpError, Response
from assay.tools import supply_chain
from tests.conftest import FakeRunner, run_cli
from tests.test_sc_s1 import REAL_RECORD, FakeNet, lock, target_with
from tests.test_sc_s3 import ctx as s3_ctx


class Registry(FakeNet):
    """FakeNet for OSV; npm tarball downloads answer `status` (a connection error when 0).
    Names in `broken` get a 200 that is not a tarball, a real analysis failure."""

    def __init__(self, *args, status: int = 404, broken: set[str] | None = None, **kw):
        super().__init__(*args, **kw)
        self.status = status
        self.broken = broken or set()

    def __call__(self, method, url, body, headers):
        if "registry.npmjs.org" not in url:
            return super().__call__(method, url, body, headers)
        name = url.rsplit("/", 1)[-1].rsplit("-", 1)[0]
        if name in self.broken:
            return Response(200, b"not a tarball")
        if self.status == 0:
            raise HttpError("connection refused")
        return Response(self.status, b"not found")


def scan(tmp_path: Path, net: Registry, packages: dict[str, str]):
    target = target_with(tmp_path, lock(packages))
    out = tmp_path / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]),
        FakeRunner(),
        http=net,
        code_analysis=True,
        cache_dir=tmp_path / "cache",
    )
    return res, json.loads(out.read_text())


def sc(doc) -> dict:
    """The supply-chain coverage entry."""
    return next(c for c in doc["coverage"] if c["tool"] == "supply-chain")


def mal_net(**kw) -> Registry:
    return Registry({"os-ulid-void": ["MAL-2026-5348"]}, {"MAL-2026-5348": REAL_RECORD}, **kw)


def test_os_ulid_void_removed_from_npm_still_fails_the_gate_with_the_critical_finding(
    tmp_path: Path,
):
    res, doc = scan(tmp_path, mal_net(), {"os-ulid-void": "3.0.2"})
    assert res.code == 1
    validate(doc)
    (f,) = doc["findings"]
    assert (f["kind"], f["state"], f["severity"]) == ("supply-chain", "confirmed", "critical")
    assert f["references"]["advisory"] == "MAL-2026-5348"
    cov = sc(doc)
    assert cov["status"] == "ran"
    assert any(
        "code analysis skipped: npm os-ulid-void 3.0.2: removed from registry (HTTP 404)" in n
        for n in cov["notes"]
    )


def test_410_counts_as_removed_too(tmp_path: Path):
    res, doc = scan(tmp_path, mal_net(status=410), {"os-ulid-void": "3.0.2"})
    assert res.code == 1 and len(doc["findings"]) == 1
    assert any("removed from registry (HTTP 410)" in n for n in sc(doc)["notes"])


def test_removed_package_is_skipped_in_the_analysis_and_noted_in_the_inventory(tmp_path: Path):
    target = target_with(tmp_path, lock({"os-ulid-void": "3.0.2"}))
    run = supply_chain.run(s3_ctx(target, mal_net(), tmp_path))
    assert run.status == "ran"
    (pkg,) = json.loads(run.artifacts["supply-chain/analysis.json"])["packages"]
    assert pkg["status"] == "skipped" and pkg["reason"] == "removed from registry (HTTP 404)"
    (dep,) = json.loads(run.artifacts["supply-chain/inventory.json"])["dependencies"]
    assert dep["removed"] == "removed from registry (HTTP 404)"


def test_removed_package_without_an_advisory_is_a_low_needs_validation_finding(tmp_path: Path):
    res, doc = scan(tmp_path, Registry(), {"gone-pkg": "1.0.0"})
    assert res.code == 0  # low is below the default gate
    (f,) = doc["findings"]
    assert (f["severity"], f["state"], f["rule_id"]) == (
        "low",
        "needs_validation",
        "assay-removed-from-registry",
    )
    assert "no longer available from the registry" in f["title"]
    assert sc(doc)["status"] == "ran"


def test_removed_package_with_an_advisory_gets_no_extra_finding(tmp_path: Path):
    _, doc = scan(tmp_path, mal_net(), {"os-ulid-void": "3.0.2"})
    assert [f["rule_id"] for f in doc["findings"]] == ["MAL-2026-5348"]


def test_removed_packages_are_not_counted_in_the_half_failed_rule(tmp_path: Path):
    # four removed packages are four skips, not "4 of 4 failed"
    res, doc = scan(tmp_path, Registry(), {f"r{i}": "1.0.0" for i in range(4)})
    assert sc(doc)["status"] == "ran"
    assert res.code == 0
    assert len(doc["findings"]) == 4  # each one is a removed-from-registry finding


def test_only_real_failures_count_when_removed_packages_are_mixed_in(tmp_path: Path):
    # two removed + one that downloads but cannot be extracted: 1 of 1 attempted failed
    net = Registry(broken={"bad"})
    _, doc = scan(tmp_path, net, {"bad": "1.0.0", "r1": "1.0.0", "r2": "1.0.0"})
    assert sc(doc)["status"] == "failed" and "1 of 1" in sc(doc)["reason"]


def test_network_errors_still_fail_the_tool_but_keep_the_advisory_finding(tmp_path: Path):
    res, doc = scan(tmp_path, mal_net(status=0), {"os-ulid-void": "3.0.2"})
    assert sc(doc)["status"] == "failed"
    assert res.code == 1  # the confirmed finding blocks and is in the report (AD-088)
    assert [f["rule_id"] for f in doc["findings"]] == ["MAL-2026-5348"]


def test_server_errors_still_count_as_failures(tmp_path: Path):
    res, doc = scan(tmp_path, Registry(status=503), {"a": "1.0.0", "b": "1.0.0"})
    assert sc(doc)["status"] == "failed" and res.code == 3
