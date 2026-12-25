"""`assay sbom` (sbom-licences S1, criteria 1-9): a deterministic package SBOM."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay import sbom
from assay.cli import app
from assay.supply_chain.model import Dependency

runner = CliRunner()

LOCK = {
    "name": "demo",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo", "dependencies": {"left-pad": "1.3.0"}},
        "node_modules/left-pad": {"version": "1.3.0"},
        "node_modules/@scope/pkg": {"version": "2.0.0"},
    },
}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "demo-repo"
    repo.mkdir(exist_ok=True)
    (repo / "package-lock.json").write_text(json.dumps(LOCK), encoding="utf-8")
    return repo


def test_c1_cyclonedx_has_left_pad(tmp_path: Path) -> None:
    res = runner.invoke(app, ["sbom", str(_repo(tmp_path))])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    comp = next(c for c in doc["components"] if c["name"] == "left-pad")
    assert comp["type"] == "library" and comp["version"] == "1.3.0"
    assert comp["purl"] == "pkg:npm/left-pad@1.3.0"


@pytest.mark.parametrize(
    ("eco", "name", "version", "purl"),
    [
        ("npm", "@scope/name", "1.0.0", "pkg:npm/%40scope/name@1.0.0"),
        ("PyPI", "My_Pkg.X", "2.1", "pkg:pypi/my-pkg-x@2.1"),
        ("Go", "github.com/a/b", "v1.2.3", "pkg:golang/github.com/a/b@v1.2.3"),
        ("RubyGems", "rack", "3.0.0", "pkg:gem/rack@3.0.0"),
        ("Maven", "org.x:lib", "1.0", "pkg:maven/org.x/lib@1.0"),
        ("crates.io", "serde", "1.0.1", "pkg:cargo/serde@1.0.1"),
        ("Packagist", "monolog/monolog", "3.0.0", "pkg:composer/monolog/monolog@3.0.0"),
        ("NuGet", "Newtonsoft.Json", "13.0.1", "pkg:nuget/Newtonsoft.Json@13.0.1"),
        ("Pub", "http", "1.2.0", "pkg:pub/http@1.2.0"),
        ("CocoaPods", "Alamofire", "5.0.0", "pkg:cocoapods/Alamofire@5.0.0"),
        ("GitHub Actions", "actions/checkout", "v4", "pkg:github/actions/checkout@v4"),
        ("Docker", "python", "3.12", "pkg:docker/python@3.12"),
    ],
)
def test_c2_purl_table(eco: str, name: str, version: str, purl: str) -> None:
    assert sbom.purl(Dependency(eco, name, version, "f")) == purl


def test_c2_unknown_ecosystem_has_no_purl_and_is_counted() -> None:
    deps = [Dependency("Weird", "x", "1", "f"), Dependency("npm", "a", "1", "f")]
    doc = sbom.cyclonedx(deps, project="p")
    assert [c["name"] for c in doc["components"]] == ["a"]
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert props["assay:skipped-no-purl"] == "1"


def test_c3_sorted_deduplicated_and_byte_identical() -> None:
    deps = [
        Dependency("npm", "b", "1", "x/package-lock.json"),
        Dependency("npm", "a", "1", "package-lock.json"),
        Dependency("npm", "a", "1", "y/package-lock.json"),
    ]
    one = json.dumps(sbom.cyclonedx(deps, project="p"))
    two = json.dumps(sbom.cyclonedx(list(reversed(deps)), project="p"))
    assert one == two
    doc = json.loads(one)
    assert [c["purl"] for c in doc["components"]] == ["pkg:npm/a@1", "pkg:npm/b@1"]
    assert doc["serialNumber"].startswith("urn:uuid:") and "timestamp" not in doc["metadata"]


def test_c4_no_absolute_path_and_relative_lockfile(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    res = runner.invoke(app, ["sbom", str(repo)])
    assert str(tmp_path) not in res.stdout and "/Users/" not in res.stdout
    doc = json.loads(res.stdout)
    # changed from "demo-repo" (F8, PR 115 review): the folder name no longer goes into the file
    assert doc["metadata"]["component"]["name"] == "project"
    comp = next(c for c in doc["components"] if c["name"] == "left-pad")
    assert {"name": "assay:lockfile", "value": "package-lock.json"} in comp["properties"]


def test_c5_spdx(tmp_path: Path) -> None:
    res = runner.invoke(app, ["sbom", str(_repo(tmp_path)), "--format", "spdx-json"])
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout)
    assert doc["spdxVersion"] == "SPDX-2.3"
    pkgs = doc["packages"]
    assert [p["SPDXID"] for p in pkgs] == ["SPDXRef-Package-1", "SPDXRef-Package-2"]
    assert pkgs[0]["externalRefs"][0]["referenceType"] == "purl"
    assert doc["documentNamespace"].startswith("https://assay.invalid/spdx/")


def test_c6_out_file_and_json(tmp_path: Path) -> None:
    out = tmp_path / "bom.json"
    res = runner.invoke(app, ["sbom", str(_repo(tmp_path)), "--out", str(out)])
    assert res.exit_code == 0 and res.stdout.strip() == f"sbom: 2 components -> {out}"
    assert json.loads(out.read_text(encoding="utf-8"))["specVersion"] == "1.6"
    res = runner.invoke(app, ["sbom", str(_repo(tmp_path)), "--out", str(out), "--json"])
    assert json.loads(res.stdout) == {
        "format": "cyclonedx-json",
        "components": 2,
        "skipped": 0,
        "out": str(out),
    }


def test_c7_run_folder_uses_recorded_inventory(tmp_path: Path) -> None:
    run = tmp_path / "run"
    (run / "supply-chain").mkdir(parents=True)
    (run / "findings.json").write_text("{}", encoding="utf-8")
    inv = {"dependencies": [{"ecosystem": "npm", "name": "a", "version": "1", "path": "l.json"}]}
    (run / "supply-chain" / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
    res = runner.invoke(app, ["sbom", str(run / "findings.json")])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["components"][0]["purl"] == "pkg:npm/a@1"
    res = runner.invoke(app, ["sbom", str(run)])
    assert res.exit_code == 0
    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "findings.json").write_text("{}", encoding="utf-8")
    res = runner.invoke(app, ["sbom", str(bare)])
    assert res.exit_code == 2 and "run has no supply-chain inventory" in res.output


def test_c8_usage_errors(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    assert runner.invoke(app, ["sbom", str(tmp_path / "missing")]).exit_code == 2
    res = runner.invoke(app, ["sbom", str(repo), "--format", "xml"])
    assert res.exit_code == 2 and "assay: error:" in res.output
    res = runner.invoke(app, ["sbom", str(repo), "--out", str(tmp_path / "no" / "x.json")])
    assert res.exit_code == 2


def test_c8_unreadable_lockfile_is_a_note_not_a_failure(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "yarn.lock").write_text("\x00not a lockfile", encoding="utf-8")
    res = runner.invoke(app, ["sbom", str(repo)])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["components"]


def test_c9_no_binary_no_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    def boom(*a: object, **k: object) -> None:
        raise AssertionError("sbom must not run a binary or open a socket")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(socket, "socket", boom)
    res = runner.invoke(app, ["sbom", str(_repo(tmp_path))])
    assert res.exit_code == 0, res.output


# F2 of the PR 115 review: a lockfile credential never reaches the SBOM or the inventory
FAKE_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
LEAKY = [
    f"git+https://user:{FAKE_TOKEN}@github.com/o/r.git#abc123",
    f"git+https://{FAKE_TOKEN}@github.com/o/r.git#abc123",
    "git+https://bob:hunter2hunter2@github.com/o/r.git#abc123",
    f"git+https://github.com/o/r.git?token={FAKE_TOKEN}#abc123",
]


@pytest.mark.parametrize("version", LEAKY)
@pytest.mark.parametrize("fmt", ["cyclonedx-json", "spdx-json"])
def test_f2_lockfile_credentials_never_reach_the_sbom(
    tmp_path: Path, version: str, fmt: str
) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    lock = {
        "lockfileVersion": 3,
        "packages": {"node_modules/leaky": {"version": version, "resolved": version}},
    }
    (repo / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    res = runner.invoke(app, ["sbom", str(repo), "--format", fmt])
    assert res.exit_code == 0, res.output
    for secret in (FAKE_TOKEN, "hunter2hunter2"):
        assert secret not in res.output
    assert "github.com/o/r.git" in res.output  # the package is still named


def test_f2_dependency_version_is_stripped_where_it_is_stored() -> None:
    dep = Dependency("npm", "x", f"git+https://u:{FAKE_TOKEN}@github.com/o/r.git#abc", "p.json")
    assert FAKE_TOKEN not in dep.version and dep.version.endswith("#abc")
    assert FAKE_TOKEN not in json.dumps(dep.to_json())


def test_f2_writer_masks_a_secret_that_got_past_the_stripping() -> None:
    dep = Dependency("npm", "x", "1.0.0", "p.json")
    dep.version = f"v-{FAKE_TOKEN}"  # set after construction: only the writer's guard is left
    for doc in (sbom.cyclonedx([dep]), sbom.spdx([dep])):
        assert FAKE_TOKEN not in json.dumps(doc)


@pytest.mark.parametrize(
    ("eco", "name", "purl"),
    [
        ("Go", "github.com/Azure/azure-sdk", "pkg:golang/github.com/azure/azure-sdk@v1.0.0"),
        ("Packagist", "Vendor/Pkg", "pkg:composer/vendor/pkg@v1.0.0"),
        ("GitHub Actions", "Actions/Checkout", "pkg:github/actions/checkout@v1.0.0"),
        ("npm", "@Scope/Pkg", "pkg:npm/%40Scope/Pkg@v1.0.0"),  # npm keeps the case
        ("NuGet", "Newtonsoft.Json", "pkg:nuget/Newtonsoft.Json@v1.0.0"),
        ("Maven", "Org.X:Lib", "pkg:maven/Org.X/Lib@v1.0.0"),
        ("crates.io", "Serde", "pkg:cargo/Serde@v1.0.0"),
    ],
)
def test_f3_purl_case_follows_the_purl_spec_type_table(eco: str, name: str, purl: str) -> None:
    assert sbom.purl(Dependency(eco, name, "v1.0.0", "x")) == purl
