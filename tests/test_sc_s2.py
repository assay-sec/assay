"""supply-chain S2: CI actions and base images (criteria 8-11).

OSV is the fake HTTP seam of S1. `osv_GHSA-mrrh-fwg8-r2c3.json` is the real record of the
tj-actions/changed-files compromise (recorded from api.osv.dev, ecosystem `GitHub Actions`,
package `tj-actions/changed-files`, range introduced 0, fixed 46.0.1)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from assay.model import finding_id
from assay.supply_chain import ci, inventory
from assay.tools import supply_chain
from tests.test_sc_s1 import FIX, FakeNet, ctx

REAL = json.loads((FIX / "osv_GHSA-mrrh-fwg8-r2c3.json").read_text())
ADV = "GHSA-mrrh-fwg8-r2c3"
CHANGED = "tj-actions/changed-files"


class SpyNet(FakeNet):
    """Also keeps the package queries OSV received."""

    def __call__(self, method, url, body, headers):
        if url.endswith("/querybatch"):
            self.queried = [q["package"] for q in json.loads(body)["queries"]]
            self.query_bodies = [json.loads(body)["queries"]]
        return super().__call__(method, url, body, headers)


def net() -> SpyNet:
    return SpyNet({CHANGED: [ADV]}, {ADV: REAL})


def sc_findings(run):
    return {(f.rule_id, f.location["package"]): f for f in run.findings}


# ---- criterion 8: uses -> inventory scope ci, OSV ecosystem GitHub Actions


def test_c8_uses_are_inventoried_with_scope_ci():
    inv = inventory.build(FIX / "ci")
    by = {d.name: d for d in inv.dependencies}
    assert by["actions/checkout"].scope == "ci" and by["actions/checkout"].version == "v4"
    assert by["actions/checkout"].ecosystem == "GitHub Actions"
    assert by["actions/checkout"].path == ".github/workflows/ci.yml"
    assert by["github/codeql-action/analyze"].version == "v3"
    assert "commented/out" not in by  # a commented line is not a reference
    assert by["actions/cache"].path == "actions/setup/action.yml"  # composite action.yml
    assert by["actions/cache"].version == "main"


def test_c8_advisory_match_is_confirmed_critical(tmp_path: Path):
    n = net()
    run = supply_chain.run(ctx(FIX / "ci", n, tmp_path))
    f = sc_findings(run)[(ADV, CHANGED)]
    assert (f.kind, f.state, f.severity) == ("supply-chain", "confirmed", "critical")
    assert f.location["scope"] == "ci" and f.location["version"] == "v35"
    assert f.location["ecosystem"] == "GitHub Actions"
    assert f.references["advisory"] == ADV
    assert f.references["advisory_published"] == "2025-03-15T06:30:34Z"
    assert f.id == finding_id("supply-chain", ["GitHub Actions", CHANGED, "v35", ADV])


def test_c8_osv_is_asked_for_owner_repo_without_a_version(tmp_path: Path):
    n = net()
    supply_chain.run(ctx(FIX / "ci", n, tmp_path))
    queries = n.query_bodies[0]
    assert all(q["package"]["ecosystem"] == "GitHub Actions" for q in queries)
    names = {q["package"]["name"] for q in queries}
    assert CHANGED in names and "github/codeql-action" in names  # sub-path stripped
    assert not any("version" in q for q in queries)  # OSV evaluates no ranges for actions
    assert not any(name.startswith(".") or "alpine" in name for name in names)


def test_c8_a_fixed_version_or_a_branch_or_a_sha_is_not_a_match(tmp_path: Path):
    for ref in ("v46.0.1", "46.0.1", "main", "1a4442cacd436585916779262731d5b162bc6ec7"):
        target = tmp_path / ref
        (target / ".github" / "workflows").mkdir(parents=True)
        (target / ".github" / "workflows" / "w.yml").write_text(f"- uses: {CHANGED}@{ref}\n")
        run = supply_chain.run(ctx(target, net(), tmp_path))
        assert not [f for f in run.findings if f.state == "confirmed"], ref


def test_c8_local_and_docker_refs_are_inventoried_not_queried(tmp_path: Path):
    inv = inventory.build(FIX / "ci")
    local = next(d for d in inv.dependencies if d.local)
    assert (local.name, local.scope, local.version) == ("./.github/actions/local", "ci", "local")
    alpine = next(d for d in inv.dependencies if d.name == "alpine")
    assert (alpine.ecosystem, alpine.version, alpine.scope) == ("Docker", "3.19", "ci")
    n = net()
    run = supply_chain.run(ctx(FIX / "ci", n, tmp_path))
    assert run.status == "ran"
    assert not any(f.location["package"].startswith("./") for f in run.findings)


# ---- criterion 9: tag or branch, not a 40-char SHA -> unpinned-action


def test_c9_unpinned_actions(tmp_path: Path):
    run = supply_chain.run(ctx(FIX / "ci", net(), tmp_path))
    got = {f.location["package"] for f in run.findings if f.rule_id == "unpinned-action"}
    assert got == {
        "actions/checkout",
        CHANGED,
        "github/codeql-action/analyze",
        "actions/cache",
    }  # setup-node is pinned by SHA, the local action is not a remote reference
    f = sc_findings(run)[("unpinned-action", "actions/checkout")]
    assert (f.kind, f.state, f.severity) == ("supply-chain", "needs_validation", "low")
    assert f.sources[0].rule_id == "unpinned-action"
    assert f.location["scope"] == "ci" and f.location["version"] == "v4"
    assert f.id == finding_id(
        "supply-chain", ["GitHub Actions", "actions/checkout", "v4", "unpinned-action"]
    )


def test_c9_the_same_reference_in_two_files_is_one_finding(tmp_path: Path):
    target = tmp_path / "proj"
    shutil.copytree(FIX / "ci", target)
    (target / ".github" / "workflows" / "b.yml").write_text("- uses: actions/checkout@v4\n")
    run = supply_chain.run(ctx(target, net(), tmp_path))
    mine = [f for f in run.findings if f.location["package"] == "actions/checkout"]
    assert len(mine) == 1 and mine[0].location["also_in"] == [".github/workflows/ci.yml"]


# ---- criterion 10: Dockerfile FROM, scope build, unpinned-image


def test_c10_dockerfile_images_are_inventoried_with_scope_build():
    inv = inventory.build(FIX / "docker")
    imgs = {(d.name, d.version): d for d in inv.dependencies}
    assert set(imgs) == {
        ("node", "20"),
        ("node", "20-slim"),
        ("registry.example.com:5000/team/app", "latest"),
    }  # scratch, a build stage and a build argument are not images
    assert all(d.scope == "build" and d.ecosystem == "Docker" for d in imgs.values())
    assert imgs[("node", "20-slim")].hash == "sha256:" + "0123456789abcdef" * 4
    assert imgs[("node", "20-slim")].pinned is True
    assert any("build argument" in n for e in inv.sources for n in e.notes)


def test_c10_unpinned_image_findings(tmp_path: Path):
    n = net()
    run = supply_chain.run(ctx(FIX / "docker", n, tmp_path))
    got = {(f.location["package"], f.location["version"]) for f in run.findings}
    assert got == {("node", "20"), ("registry.example.com:5000/team/app", "latest")}
    f = sc_findings(run)[("unpinned-image", "node")]
    assert (f.kind, f.state, f.severity) == ("supply-chain", "needs_validation", "low")
    assert f.location["scope"] == "build" and f.location["path"] == "Dockerfile"
    assert f.id == finding_id("supply-chain", ["Docker", "node", "20", "unpinned-image"])
    assert not hasattr(n, "queried")  # images are never sent to OSV


def test_c10_docker_uses_in_a_workflow_is_an_image(tmp_path: Path):
    run = supply_chain.run(ctx(FIX / "ci", net(), tmp_path))
    f = sc_findings(run)[("unpinned-image", "alpine")]
    assert f.location["scope"] == "ci" and f.location["version"] == "3.19"


# ---- criterion 11: no structured advisory source for images


def test_c11_inventory_note_when_images_are_present(tmp_path: Path):
    run = supply_chain.run(ctx(FIX / "docker", net(), tmp_path))
    assert "no structured advisory source for images" in run.notes
    data = json.loads(run.artifacts["supply-chain/inventory.json"])
    assert "no structured advisory source for images" in data["notes"]
    assert any(s["path"] == "Dockerfile" for s in data["sources"])


def test_c11_no_note_without_images(tmp_path: Path):
    target = tmp_path / "p"
    (target / ".github" / "workflows").mkdir(parents=True)
    (target / ".github" / "workflows" / "w.yml").write_text("- uses: actions/checkout@v4\n")
    run = supply_chain.run(ctx(target, net(), tmp_path))
    assert "no structured advisory source for images" not in run.notes


# ---- parsers


def test_parsers_split_images_and_refs():
    assert ci.split_image("registry:5000/a/b:1.2@sha256:ab") == (
        "registry:5000/a/b",
        "1.2",
        "sha256:ab",
    )
    assert ci.split_image("node") == ("node", None, None)
    assert ci.is_workflow(".github/workflows/x.yaml") and not ci.is_workflow("docs/x.yml")
    assert ci.is_dockerfile("Dockerfile.prod") and ci.is_dockerfile("app.dockerfile")
