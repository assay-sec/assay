"""alert-panel S6, criterion 55: the snapshot's `products` (public names only) and the project
matching of headlines (AD-264)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from assay.alerts import snapshot
from tests.test_alerts_registry import REQ, build, project, scan, the_snapshot


def inventory(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"dependencies": list(entries)}


def dep(eco: str, name: str, version: str, **extra: Any) -> dict[str, Any]:
    return {"ecosystem": eco, "name": name, "version": version, "scope": "production", **extra}


def test_images_become_name_and_version() -> None:
    snap = build(
        inventory(
            dep("Docker", "nginx", "1.27"),
            dep("Docker", "docker.io/library/postgres", "16.4-alpine"),
            dep("Docker", "ghcr.io/acme/billing-core", "7"),  # public registry, not a product
        )
    )
    assert snap["products"] == [["nginx", "1.27"], ["postgresql", "16.4"]]


def test_dependency_ecosystems_give_a_product_without_version() -> None:
    snap = build(inventory(dep("npm", "left-pad", "1.0.0"), dep("PyPI", "requests", "2.19.1")))
    assert snap["products"] == [["node", ""], ["python", ""]]


def test_runtime_files_are_added_and_only_closed_names_are_kept() -> None:
    snap = snapshot.build(
        inventory(),
        {},
        key="k-0123456789ab",
        label="k",
        path="/p",
        run_id=None,
        runtimes={("node", "20.11.1"), ("acme-internal-sdk", "9")},
    )
    assert snap["products"] == [["node", "20.11.1"]]


def test_the_snapshot_gains_only_the_products_field() -> None:
    snap = build(inventory())
    assert set(snap) == {
        "schema",
        "project",
        "deps",
        "private_count",
        "actions",
        "images",
        "known_ids",
        "products",
    }
    assert snap["products"] == []


def test_a_scan_reads_the_runtime_files_of_the_project(tmp_path: Path) -> None:
    repo = project(
        tmp_path,
        {
            **REQ,
            ".nvmrc": "v20.11.1\n",
            ".python-version": "3.12.4\n",
            "go.mod": "module x\n\ngo 1.22\n",
        },
    )
    assert scan(repo).code == 0
    products = the_snapshot()["products"]
    assert ["node", "20.11.1"] in products
    assert ["python", "3.12.4"] in products and ["python", ""] in products
    assert ["go", "1.22"] in products


# ---- compose-only images (F3) ----------------------------------------------------------------


def test_a_compose_file_without_a_dockerfile_tags_its_public_images(tmp_path: Path) -> None:
    from assay.alerts import products

    (tmp_path / "docker-compose.prod.yml").write_text(
        "services:\n  web:\n    image: nginx:1.27\n"
        "  db:\n    image: docker.io/library/postgres:16.4-alpine\n"
        "  cache:\n    image: redis:${REDIS_TAG}\n"
        "  priv:\n    image: registry.corp.example/team/nginx:9\n"
        "  mine:\n    image: acme/internal-api:3\n"
    )
    assert products.from_repo(tmp_path) == {
        ("nginx", "1.27"),
        ("postgresql", "16.4"),
        ("redis", ""),
    }


def test_compose_anchors_and_merge_keys_are_read(tmp_path: Path) -> None:
    from assay.alerts import products

    (tmp_path / "compose.yaml").write_text(
        "x-base: &base\n  image: nginx:1.25\n  restart: always\n"
        "services:\n  a:\n    <<: *base\n  b:\n    <<: *base\n    image: mysql:8.4\n"
    )
    assert products.from_repo(tmp_path) == {("nginx", "1.25"), ("mysql", "8.4")}


def test_the_recipe_compose_path_is_read_when_given(tmp_path: Path) -> None:
    from assay.alerts import products

    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "stack.yml").write_text("services:\n  a:\n    image: haproxy:3.0\n")
    assert products.from_repo(tmp_path) == set()
    assert products.from_repo(tmp_path, compose="deploy/stack.yml") == {("haproxy", "3.0")}
    assert products.from_repo(tmp_path, compose="../outside.yml") == set()


def test_a_very_deep_or_broken_compose_file_is_ignored_without_a_crash(tmp_path: Path) -> None:
    from assay.alerts import products

    (tmp_path / "compose.yml").write_text("services: " + "[" * 200_000)
    (tmp_path / "docker-compose.yml").write_text("services: [unclosed\n  - {")
    (tmp_path / "docker-compose.override.yml").write_text("- just\n- a list\n")
    (tmp_path / ".nvmrc").write_text("20.11.1\n")
    assert products.from_repo(tmp_path) == {("node", "20.11.1")}
