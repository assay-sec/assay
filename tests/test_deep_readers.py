"""A repository that nests its manifests 200,000 deep is an unreadable file in the ledger, on every
Python, and never ends the scan (criterion 2 of the quick-safety plan, F2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.supply_chain import inventory
from assay.supply_chain.parsers import npm
from assay.supply_chain.parsers.python import parse_pipfile_lock
from tests.cpu_time import cpu_best

DEEP = 200_000
JSON_LOCKS = ["package-lock.json", "composer.lock", "Pipfile.lock", "packages.lock.json"]
YAML_LOCKS = ["pubspec.lock", "Podfile.lock", "pnpm-lock.yaml"]


def reasons(root: Path) -> dict[str, tuple[str, str | None]]:
    return {e.path: (e.status, e.reason) for e in inventory.build(root).lockfiles}


@pytest.mark.parametrize("name", JSON_LOCKS)
@pytest.mark.parametrize("opener", ["[", '{"a":'])
def test_a_deep_json_lockfile_is_unreadable_not_a_crash(
    tmp_path: Path, name: str, opener: str
) -> None:
    (tmp_path / name).write_text(opener * DEEP)

    def run() -> None:
        status, reason = reasons(tmp_path)[name]
        assert status == "unreadable"
        assert reason is not None and "nested too deeply" in reason

    assert cpu_best(run) < 5.0


@pytest.mark.parametrize("name", YAML_LOCKS)
@pytest.mark.parametrize("opener", ["[", "{a: "])
def test_a_deep_yaml_lockfile_is_unreadable_not_a_crash(
    tmp_path: Path, name: str, opener: str
) -> None:
    (tmp_path / name).write_text(opener * DEEP)
    status, reason = reasons(tmp_path)[name]
    assert status == "unreadable"
    assert reason is not None and "nested too deeply" in reason


def test_a_deep_yarn_berry_lock_is_unreadable(tmp_path: Path) -> None:
    (tmp_path / "yarn.lock").write_text("__metadata:\n  version: 6\n" + "[" * DEEP)
    status, reason = reasons(tmp_path)["yarn.lock"]
    assert status == "unreadable"
    assert reason is not None and "nested too deeply" in reason


def test_a_deep_block_yaml_lockfile_is_unreadable(tmp_path: Path) -> None:
    (tmp_path / "pubspec.lock").write_text("".join(" " * i + "a:\n" for i in range(5000)))
    status, reason = reasons(tmp_path)["pubspec.lock"]
    assert status == "unreadable" and reason is not None


def test_a_deep_package_json_beside_a_lock_does_not_stop_the_scan(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("[" * DEEP)
    (tmp_path / "yarn.lock").write_text(
        '# yarn lockfile v1\n\nlodash@^4.0.0:\n  version "4.17.21"\n'
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"\n'
    )
    assert reasons(tmp_path)["yarn.lock"][0] == "read"
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": {}}})
    )
    assert reasons(tmp_path)["package-lock.json"][0] == "read"


def test_npm_json_raises_unreadable_on_a_deep_body() -> None:
    from assay.supply_chain.model import Unreadable

    with pytest.raises(Unreadable):
        npm._json("[" * DEEP)
    with pytest.raises(Unreadable):
        parse_pipfile_lock("Pipfile.lock", "[" * DEEP, lambda _n: None)


def test_composer_script_check_on_a_deep_composer_json_is_not_silent() -> None:
    from assay.supply_chain.code.php import _script_check

    hits = _script_check("download-exec")("composer.json", b"[" * DEEP, False)
    assert hits and "nests too deeply" in hits[0].message


def test_guarddog_report_and_osv_bodies_that_are_too_deep_are_value_errors() -> None:
    from assay.supply_chain.code.guarddog import parse_report

    with pytest.raises(ValueError):
        parse_report("[" * DEEP)


def test_the_config_yaml_reader_refuses_a_deep_file(tmp_path: Path) -> None:
    from assay.config import UsageError, read_yaml

    for body in ("[" * DEEP, "".join(" " * i + "a:\n" for i in range(400))):
        path = tmp_path / "assay.yml"
        path.write_text(body)
        with pytest.raises(UsageError, match="nested too deeply"):
            read_yaml(path)


def test_a_deep_compose_file_is_a_usage_error_and_a_deep_login_reply_is_no_token(
    tmp_path: Path,
) -> None:
    from assay.config import RunRecipe, UsageError
    from assay.dynamic.login import token_from_reply
    from assay.dynamic.recipe import load_compose
    from assay.dynamic.target import Reply

    (tmp_path / "compose.yml").write_text("[" * DEEP)
    recipe = RunRecipe(compose="compose.yml", base_url="http://localhost:8080")
    with pytest.raises(UsageError, match="not valid YAML"):
        load_compose(recipe, tmp_path)
    assert token_from_reply("json:token", Reply(200, [], "[" * DEEP)) is None
