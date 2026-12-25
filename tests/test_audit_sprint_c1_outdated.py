"""Regression and feature tests for Sprint C1:
- Regular OSV CVE/GHSA checking in `dependency-check` (within the single querybatch budget)
- `latest_version` capture in policy registry & cache + `_latest_npm` 32 MiB cap
- `assay outdated` (drift classification, libyear, direct-only, offline cache, CLI gates)
- Expanded EOL & product detection (Dockerfile, pinned manifests, lockfile frameworks, Java EOL)
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from assay import outdated
from assay.alerts import eol, products, snapshot
from assay.cli import app
from assay.intel.store import Store
from assay.supply_chain.policy import cache, check, registry
from assay.supply_chain.policy.settings import PolicySettings
from tests.dp_support import NOW, Registry, lock, npm_doc, pypi_doc, stamp

D = timedelta
OLD = stamp(D(days=900))
S = PolicySettings()


def _cve_record(
    advisory_id: str,
    eco: str,
    pkg: str,
    introduced: str,
    fixed: str,
    cve: str,
    severity: str = "HIGH",
) -> dict:
    return {
        "id": advisory_id,
        "aliases": [cve],
        "summary": f"Vulnerability in {pkg}",
        "database_specific": {"severity": severity},
        "affected": [
            {
                "package": {"ecosystem": eco, "name": pkg},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": introduced}, {"fixed": fixed}],
                    }
                ],
            }
        ],
    }


def test_depcheck_detects_regular_cves_in_single_querybatch(tmp_path: Path) -> None:
    rec = _cve_record("GHSA-aaaa-bbbb-cccc", "npm", "lodash", "0", "4.17.21", "CVE-2021-23337")
    net = Registry(
        candidates={"lodash": ["GHSA-aaaa-bbbb-cccc"]},
        records={"GHSA-aaaa-bbbb-cccc": rec},
    )
    net.npm("lodash", npm_doc({"4.17.15": stamp(D(days=60)), "4.17.21": stamp(D(days=30))}))

    ans = check.check("npm", "lodash", "4.17.15", net, S, tmp_path, NOW)
    assert ans["malicious"]["status"] == "none"
    assert ans["vulnerabilities"] == {
        "status": "found",
        "ids": ["CVE-2021-23337"],
        "fixed": ["4.17.21"],
        "max_severity": "high",
    }
    assert ans["answer"] == "caution"
    assert check.exit_code(ans) == 1
    assert sum(u.endswith("/querybatch") for u in net.osv_requests()) == 1
    rendered = check.render(ans)
    assert "vulnerabilities: found" in rendered
    assert "CVE-2021-23337" in rendered
    assert "4.17.21" in rendered


def test_depcheck_fixed_version_reports_vulnerabilities_none(tmp_path: Path) -> None:
    rec = _cve_record("GHSA-aaaa-bbbb-cccc", "npm", "lodash", "0", "4.17.21", "CVE-2021-23337")
    net = Registry(
        candidates={"lodash": ["GHSA-aaaa-bbbb-cccc"]},
        records={"GHSA-aaaa-bbbb-cccc": rec},
    )
    net.npm("lodash", npm_doc({"4.17.21": stamp(D(days=60))}))

    ans = check.check("npm", "lodash", "4.17.21", net, S, tmp_path, NOW)
    assert ans["vulnerabilities"]["status"] == "none"
    assert ans["answer"] == "no_signal"


def test_facts_capture_and_cache_latest_version(tmp_path: Path) -> None:
    doc = npm_doc({"1.0.0": stamp(D(days=400)), "2.1.0": stamp(D(days=10))})
    facts = registry.npm_from_document(doc, ["1.0.0"])["1.0.0"]
    assert facts.latest_version == "2.1.0"
    cache.store(tmp_path, "npm", "demo", "1.0.0", facts, NOW)
    loaded = cache.load(tmp_path, "npm", "demo", "1.0.0", NOW + D(hours=1))
    assert loaded is not None
    assert loaded.latest_version == "2.1.0"


def test_classify_drift_and_libyear() -> None:
    assert outdated.classify_drift("1.2.3", "2.0.0") == "major"
    assert outdated.classify_drift("1.2.3", "1.5.0") == "minor"
    assert outdated.classify_drift("1.2.3", "1.2.9") == "patch"
    assert outdated.classify_drift("2.0.0", "2.0.0") == "current"
    assert outdated.classify_drift("2.1.0", "2.0.0") == "current"
    assert outdated.classify_drift("1.0.0", None) == "unknown"

    ly = outdated.compute_libyear("2024-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
    assert ly is not None and 1.99 <= ly <= 2.01


def test_outdated_analyze_npm_pypi_and_offline_cache(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        lock({"alpha": "1.0.0", "beta": "1.2.0", "gamma": "2.0.0"})
    )
    (repo / "requirements.txt").write_text("idna==3.6\n")

    net = Registry()
    net.npm(
        "alpha",
        npm_doc(
            {"1.0.0": stamp(D(days=730)), "2.0.0": stamp(D(days=0))},
            deprecated={"1.0.0": "upgrade to v2"},
        ),
    )
    net.npm("beta", npm_doc({"1.2.0": stamp(D(days=100)), "1.3.0": stamp(D(days=10))}))
    net.npm("gamma", npm_doc({"2.0.0": stamp(D(days=50))}))
    py_doc = pypi_doc(stamp(D(days=20)))
    py_doc["info"]["version"] = "3.7"
    py_doc["releases"] = {
        "3.6": [{"upload_time_iso_8601": stamp(D(days=385)), "yanked": True, "yanked_reason": "x"}],
        "3.7": [{"upload_time_iso_8601": stamp(D(days=20)), "yanked": False}],
    }
    net.routes["https://pypi.org/pypi/idna/json"] = py_doc

    cache_dir = tmp_path / "cache"
    report = outdated.analyze(repo, http=net, cache_root=cache_dir, now=NOW)
    s = report["summary"]
    assert s["total"] == 4
    assert s["major"] == 1
    assert s["minor"] == 2  # beta 1.2->1.3 and idna 3.6->3.7
    assert s["current"] == 1
    assert s["deprecated"] == 1
    assert s["yanked"] == 1
    assert s["total_libyear"] >= 3.0

    by_name = {p["name"]: p for p in report["packages"]}
    assert by_name["alpha"]["drift"] == "major"
    assert by_name["alpha"]["deprecated"] == "upgrade to v2"
    assert by_name["beta"]["drift"] == "minor"
    assert by_name["gamma"]["drift"] == "current"
    assert by_name["idna"]["drift"] == "minor"
    assert by_name["idna"]["yanked"] is True

    text = outdated.render_text(report)
    assert "alpha" in text and "major" in text and "deprecated" in text
    assert "gamma" not in text  # current hidden unless all_packages=True
    assert "gamma" in outdated.render_text(report, all_packages=True)

    # Offline mode reads from cache with zero network requests
    offline_report = outdated.analyze(repo, http=None, cache_root=cache_dir, now=NOW, offline=True)
    assert offline_report["summary"]["major"] == 1
    assert offline_report["summary"]["minor"] == 2


def test_outdated_cli_fail_gates(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(lock({"alpha": "1.0.0"}))
    net = Registry()
    net.npm("alpha", npm_doc({"1.0.0": stamp(D(days=400)), "2.0.0": stamp(D(days=1))}))

    monkeypatch.setattr("assay.cli_outdated.urllib_http", net)
    monkeypatch.setattr("assay.cli_outdated.default_root", lambda: tmp_path / "cache")
    monkeypatch.setattr("assay.cli_outdated.assay_home", lambda: tmp_path / "home")

    runner = CliRunner()
    ok = runner.invoke(app, ["outdated", str(repo), "--json"])
    assert ok.exit_code == 0, ok.output
    data = json.loads(ok.output)
    assert data["summary"]["major"] == 1

    fail_major = runner.invoke(app, ["outdated", str(repo), "--fail-on-major"])
    assert fail_major.exit_code == 1

    fail_ly = runner.invoke(app, ["outdated", str(repo), "--max-libyear", "0.5"])
    assert fail_ly.exit_code == 1


def test_expanded_products_and_offline_eol_in_outdated(tmp_path: Path) -> None:
    assert eol.SLUGS["java"] == "oracle-jdk"

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM python:3.8-slim\nFROM eclipse-temurin:11-jre\n")
    (repo / "pyproject.toml").write_text('[project]\nrequires-python = "==3.9.*"\n')
    (repo / "package.json").write_text(json.dumps({"engines": {"node": "18.x"}}))
    (repo / "requirements.txt").write_text("Django==3.2.25\n")

    detected = products.from_repo(repo)
    assert ("python", "3.8") in detected
    assert ("java", "11") in detected
    assert ("python", "3.9") in detected
    assert ("node", "18") in detected

    # Open lower-bound ranges must NOT trigger pinned runtime versions
    open_repo = tmp_path / "open"
    open_repo.mkdir()
    (open_repo / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.9"\n')
    (open_repo / "package.json").write_text(json.dumps({"engines": {"node": ">=18"}}))
    assert products.from_repo(open_repo) == set()

    # Framework deps extracted and stored in snapshots
    snap = snapshot.build(
        {
            "dependencies": [
                {"ecosystem": "PyPI", "name": "Django", "version": "3.2.25", "scope": "production"},
                {"ecosystem": "npm", "name": "next", "version": "13.5.6", "scope": "production"},
            ]
        },
        {},
        key="k-0123456789ab",
        label="k",
        path="/p",
        run_id=None,
    )
    assert ["django", "3.2.25"] in snap["products"]
    assert ["nextjs", "13.5.6"] in snap["products"]

    # Cached EOL data surfaces in outdated.analyze()
    store = Store(tmp_path / "intel")
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    store.put_aux(
        eol.file_name("django"),
        json.dumps(
            {
                "v": 1,
                "slug": "django",
                "fetched": now.isoformat(timespec="seconds"),
                "cycles": [{"name": "3.2", "eol": "2024-04-01", "is_eol": True}],
            }
        ).encode(),
        now.date(),
    )
    store.put_aux(
        eol.file_name("python"),
        json.dumps(
            {
                "v": 1,
                "slug": "python",
                "fetched": now.isoformat(timespec="seconds"),
                "cycles": [{"name": "3.8", "eol": "2024-10-07", "is_eol": True}],
            }
        ).encode(),
        now.date(),
    )
    report = outdated.analyze(repo, http=None, offline=True, intel_store=store, now=now)
    assert report["summary"]["eol"] == 2
    eol_prods = {(e["product"], e["cycle"], e["status"]) for e in report["eol"]}
    assert ("django", "3.2", "eol") in eol_prods
    assert ("python", "3.8", "eol") in eol_prods
