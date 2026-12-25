"""supply-chain against the real OSV API. Opt-in: `uv run pytest -m real`.

`os-ulid-void` 3.0.2 (npm) is listed by OSV as MAL-2026-5348 (https://osv.dev/vulnerability/
MAL-2026-5348, imported from the OpenSSF malicious-packages repository). The test only needs
the record to stay published; it never installs or runs the package."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.config import ScanOptions
from tests.conftest import FakeRunner, run_cli

pytestmark = pytest.mark.real


def lock(name: str, version: str) -> str:
    return json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "dependencies": {name: version}},
                f"node_modules/{name}": {"version": version},
            },
        }
    )


def test_real_osv_flags_a_known_malicious_version(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(lock("os-ulid-void", "3.0.2"))
    out = tmp_path / "f.json"
    res = run_cli(ScanOptions(target=str(target), out=out, tools=["supply-chain"]), FakeRunner())
    doc = json.loads(out.read_text())
    findings = [f for f in doc["findings"] if f["kind"] == "supply-chain"]
    assert res.code == 1, res.out
    assert [f["references"]["advisory"] for f in findings] == ["MAL-2026-5348"]
    assert findings[0]["state"] == "confirmed" and findings[0]["severity"] == "critical"
    assert findings[0]["references"]["advisory_published"] == "2026-06-09T09:47:44Z"
    assert findings[0]["location"]["chain"] == ["os-ulid-void"]


def test_real_osv_leaves_a_clean_package_alone(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(lock("lodash", "4.17.21"))
    out = tmp_path / "f.json"
    res = run_cli(ScanOptions(target=str(target), out=out, tools=["supply-chain"]), FakeRunner())
    assert res.code == 0, res.out
    assert json.loads(out.read_text())["findings"] == []


# ---- S3: the real GuardDog and the real Go proxy


def test_real_guarddog_flags_the_postinstall_credential_stealer(tmp_path: Path):
    """The crafted package of criterion 14, scanned by the real `guarddog` 3.2.0 (skipped when
    it is not installed: `uv tool install guarddog==3.2.0`)."""
    import shutil

    from assay.runner import run_binary
    from assay.supply_chain.code import guarddog
    from assay.supply_chain.code.api import Job
    from assay.supply_chain.model import Dependency
    from tests.test_sc_s3 import PACKAGE_JSON, STEAL_JS

    if shutil.which("guarddog") is None:
        pytest.skip("guarddog is not installed")
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "package.json").write_text(PACKAGE_JSON)
    (pkg / "steal.js").write_text(STEAL_JS)
    gd = guarddog.GuardDog()
    assert gd.version(run_binary) == guarddog.GUARDDOG_VERSION
    job = Job(Dependency("npm", "evilpkg", "1.0.0", "l"), pkg, run_binary, False, ())
    signals = gd.analyze(job).signals
    assert ("guarddog-threat-filesystem-read", "steal.js", 4) in [
        (s.rule, s.file, s.line) for s in signals
    ]


def test_real_go_proxy_zip_matches_the_go_sum_hash(tmp_path: Path):
    """golang.org/x/text v0.3.0: `h1:g61tzt...` is its line in sum.golang.org."""
    from assay.supply_chain.code import stage
    from assay.supply_chain.http import urllib_http
    from assay.supply_chain.model import Dependency
    from tests.conftest import FakeRunner

    h1 = "h1:g61tztE5qeGQ89tm6NTjjM9VPIm088od1l6aSorWRWg="
    dep = Dependency("Go", "golang.org/x/text", "0.3.0", "go.sum", hash=h1)
    (res,) = stage.analyze([dep], urllib_http, FakeRunner(), tmp_path / "c", tmp_path)
    assert res.status == "analyzed" and res.verification.status == "match"


def test_real_osv_flags_a_compromised_action(tmp_path: Path):
    """tj-actions/changed-files was compromised in March 2025 (GHSA-mrrh-fwg8-r2c3, range
    introduced 0, fixed 46.0.1); `@v35` is inside it. OSV names the package `owner/repo` in the
    `GitHub Actions` ecosystem. Only a workflow file is read; no action runs."""
    target = tmp_path / "proj"
    (target / ".github" / "workflows").mkdir(parents=True)
    (target / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  a:\n    steps:\n      - uses: tj-actions/changed-files@v35\n"
    )
    out = tmp_path / "f.json"
    res = run_cli(ScanOptions(target=str(target), out=out, tools=["supply-chain"]), FakeRunner())
    findings = json.loads(out.read_text())["findings"]
    hit = [f for f in findings if f["state"] == "confirmed"]
    assert res.code == 1, res.out
    assert "GHSA-mrrh-fwg8-r2c3" in {f["references"]["advisory"] for f in hit}
    assert all(f["severity"] == "critical" and f["location"]["scope"] == "ci" for f in hit)
    assert any(f["rule_id"] == "unpinned-action" for f in findings)


def test_real_removed_package_keeps_its_critical_finding(tmp_path: Path):
    """npm removed os-ulid-void 3.0.2 (HTTP 404): the code stage skips it, the finding stays."""
    target = tmp_path / "app"
    target.mkdir()
    (target / "package-lock.json").write_text(lock("os-ulid-void", "3.0.2"))
    out = tmp_path / "f.json"
    res = run_cli(
        ScanOptions(target=str(target), out=out, tools=["supply-chain"]),
        FakeRunner(),
        code_analysis=True,
        cache_dir=tmp_path / "cache",
    )
    doc = json.loads(out.read_text())
    assert res.code == 1
    assert any(f["severity"] == "critical" for f in doc["findings"])
