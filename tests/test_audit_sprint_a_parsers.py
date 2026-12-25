"""Regression tests for Sprint A version, OSV matching/remedy, and lockfile parser fixes."""

from __future__ import annotations

import json

from assay.alerts import order as alert_order
from assay.osvscan import match as osv_match
from assay.osvscan import remedy
from assay.supply_chain import versions
from assay.supply_chain.parsers import mobile, native, npm, python


def _no_sibling(_name: str) -> str | None:
    return None


def test_versions_compare_handles_epochs_go_pseudo_semver_pre_and_maven_cr() -> None:
    assert versions.compare("1!2.0.0", "2.0.0") == 1
    assert versions.compare("1!2.0.0", "1.2.0") == 1
    assert versions.compare("1.2.3-0.20230101120000-abcdef123456", "1.2.3") == -1
    assert versions.compare("1.0.0-canary.1", "1.0.0") == -1
    assert versions.compare("1.0.0-1", "1.0.0") == -1
    assert versions.compare("1.0.0-0", "1.0.0") == -1
    assert versions.compare("1.0.0.dev0", "1.0.0a1") == -1
    assert versions.compare("1.0.0.CR1", "1.0.0") == -1


def test_in_range_handles_limit_and_unsorted_equal_bound_events() -> None:
    assert versions.in_range("3.0.0", [{"introduced": "1.0.0"}, {"limit": "2.0.0"}]) is False
    assert versions.in_range("1.5.0", [{"introduced": "1.0.0"}, {"limit": "2.0.0"}]) is True
    assert (
        versions.in_range("2.0.0", [{"last_affected": "1.0.0"}, {"introduced": "1.0.0"}]) is False
    )
    assert (
        alert_order._events_affect("npm", "3.0.0", [{"introduced": "1.0.0"}, {"limit": "2.0.0"}])
        is False
    )
    assert (
        alert_order._events_affect(
            "npm", "2.0.0", [{"last_affected": "1.0.0"}, {"introduced": "1.0.0"}]
        )
        is False
    )


def test_osv_match_skips_reintroduced_still_vulnerable_fix() -> None:
    record = {
        "id": "OSV-1",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "foo"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "1.0.0"},
                            {"fixed": "1.2.3"},
                            {"introduced": "1.2.3"},
                            {"fixed": "1.2.4"},
                        ],
                    }
                ],
            }
        ],
    }
    assert osv_match.fix_version(record, "npm", "foo", "1.1.0") == "1.2.4"


def test_remedy_skips_upper_bound_fixes_multi_branch_and_no_double_count() -> None:
    assert remedy.advisory_fix("1.5.0", ">= 1.0.0, < 2.0.0") is None
    findings = [
        {
            "id": "f1",
            "kind": "sca",
            "severity": "high",
            "rule_id": "CVE-A",
            "location": {
                "path": "requirements.txt",
                "package": "django",
                "installed_version": "4.2.0",
                "fixed_version": "4.2.15, 5.0.7",
            },
        },
        {
            "id": "f2",
            "kind": "sca",
            "severity": "high",
            "rule_id": "CVE-B",
            "location": {
                "path": "requirements.txt",
                "package": "django",
                "installed_version": "4.2.0",
                "fixed_version": "5.0.2",
            },
        },
        {
            "id": "f3",
            "kind": "sca",
            "severity": "high",
            "rule_id": "CVE-B",
            "location": {
                "path": "requirements.txt",
                "package": "django",
                "installed_version": "4.2.0",
                "fixed_version": None,
            },
        },
    ]
    items = remedy.build(findings)
    assert len(items) == 1
    assert items[0]["fix_version"] == "5.0.7"
    assert items[0]["unfixed"] == []
    assert items[0]["fixes"] == ["CVE-A", "CVE-B"]


def test_python_parsers_fix_multiline_via_uv_multiversion_and_poetry_main_group() -> None:
    reqs = (
        "requests==2.31.0\n"
        "    # via -r requirements.in\n"
        "urllib3==2.2.0\n"
        "    # via requests\n"
        "certifi==2024.2.2\n"
        "    # via\n"
        "    #   requests\n"
        "    #   urllib3\n"
    )
    parsed = python.parse_requirements("requirements.txt", reqs, _no_sibling)
    by_name = {d.name: d for d in parsed.dependencies}
    assert by_name["certifi"].direct is False
    assert "requests" in by_name["certifi"].chain

    uv_lock = (
        "version = 1\n"
        '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
        'dependencies = [{ name = "numpy" }]\n'
        '[[package]]\nname = "numpy"\nversion = "1.26.4"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        '[[package]]\nname = "numpy"\nversion = "2.1.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    uv_parsed = python.parse_uv_lock("uv.lock", uv_lock, _no_sibling)
    assert sorted(d.version for d in uv_parsed.dependencies if d.name == "numpy") == [
        "1.26.4",
        "2.1.0",
    ]

    poetry_lock = (
        '[[package]]\nname = "requests"\nversion = "2.31.0"\ngroups = ["main"]\n'
        '[[package]]\nname = "pytest"\nversion = "8.0.0"\ngroups = ["dev"]\n'
    )
    pyproject = (
        '[tool.poetry.group.main.dependencies]\nrequests = "^2.31"\n'
        '[tool.poetry.group.dev.dependencies]\npytest = "^8.0"\n'
    )
    po = python.parse_poetry_lock(
        "poetry.lock", poetry_lock, lambda n: pyproject if n == "pyproject.toml" else None
    )
    po_map = {d.name: d for d in po.dependencies}
    assert po_map["requests"].scope == "production"
    assert po_map["pytest"].scope == "development"


def test_npm_parsers_fix_workspaces_yarn_berry_patch_classic_alias_pnpm_and_bun() -> None:
    lock = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"devDependencies": {"eslint": "^9.0.0"}},
                "packages/app": {"dependencies": {"express": "^4.18.0"}},
                "node_modules/eslint": {"version": "9.0.0"},
                "node_modules/express": {"version": "4.18.2"},
            },
        }
    )
    res = npm.parse_package_lock("package-lock.json", lock, _no_sibling)
    by_name = {d.name: d for d in res.dependencies}
    assert by_name["express"].direct is True and by_name["express"].scope == "production"

    berry = (
        "__metadata:\n  version: 8\n"
        '"resolve@npm:^1.22.0":\n'
        "  version: 1.22.8\n"
        '  resolution: "resolve@patch:resolve@npm%3A1.22.8#optional!builtin<compat/resolve>"\n'
    )
    b_res = npm.parse_yarn_lock("yarn.lock", berry, _no_sibling)
    assert len(b_res.dependencies) == 1
    assert b_res.dependencies[0].name == "resolve"
    assert b_res.dependencies[0].source is None

    classic = (
        "# yarn lockfile v1\n\n"
        '"my-lodash@npm:lodash@^4.17.21":\n'
        '  version "4.17.21"\n'
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n'
    )
    c_res = npm.parse_yarn_lock("yarn.lock", classic, _no_sibling)
    assert c_res.dependencies[0].name == "lodash"

    pnpm_yaml = (
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      my-lodash:\n"
        "        specifier: npm:lodash@^4.17.21\n"
        "        version: lodash@4.17.21\n"
        "packages:\n"
        "  lodash@4.17.21:\n"
        "    resolution: {integrity: sha512-abc}\n"
        "snapshots:\n"
        "  lodash@4.17.21: {}\n"
    )
    p_res = npm.parse_pnpm_lock("pnpm-lock.yaml", pnpm_yaml, _no_sibling)
    assert p_res.dependencies[0].direct is True

    bun_text = (
        "// bun lockfile comment\n"
        '{\n  "lockfileVersion": 1,\n'
        '  "workspaces": { "packages/app": { "dependencies": { "foo": "^1.0.0" } } },\n'
        '  "packages": {\n'
        "    /* block comment */\n"
        '    "packages/app/foo": ["foo@1.2.3", "", {}, "sha512-x"],\n'
        "  },\n"
        "}\n"
    )
    bun_res = npm.parse_bun_lock("bun.lock", bun_text, _no_sibling)
    assert len(bun_res.dependencies) == 1
    assert bun_res.dependencies[0].direct is True and bun_res.dependencies[0].version == "1.2.3"


def test_native_and_mobile_parsers_fix_go_mvs_gemfile_cargo_and_gradle_toml() -> None:
    go_sum = (
        "github.com/active/mod v1.2.0 h1:abc=\n"
        "github.com/active/mod v1.2.0/go.mod h1:def=\n"
        "github.com/stale/old v0.1.0/go.mod h1:ghi=\n"
    )
    go_mod = 'module example.com/app\nrequire(\n  "github.com/active/mod" v1.2.0\n) // end\n'
    g_res = native.parse_go_sum("go.sum", go_sum, lambda n: go_mod if n == "go.mod" else None)
    assert [(d.name, d.direct) for d in g_res.dependencies] == [("github.com/active/mod", True)]

    gemfile = (
        "group :development, :test do\n"
        "  if ENV['DEBUG']\n"
        "    gem 'pry'\n"
        "  end\n"
        "  gem 'rspec'\n"
        "end\n"
    )
    assert native._gemfile_groups(gemfile)["rspec"] == "development"

    gem_lock = (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    nokogiri (1.16.0-x86_64-linux)\n\n"
        "DEPENDENCIES\n  nokogiri\n\n"
        "CHECKSUMS\n  nokogiri (1.16.0-x86_64-linux) sha256=deadbeef\n"
    )
    gem_res = native.parse_gemfile_lock("Gemfile.lock", gem_lock, _no_sibling)
    assert gem_res.dependencies[0].hash == "sha256=deadbeef"

    toml_cat = (
        '[versions]\nguava = { strictly = "[31.0, 33.0[", prefer = "32.1.3-jre" }\n'
        '[libraries]\nguava = { module = "com.google.guava:guava", version.ref = "guava" }\n'
    )
    m_res = mobile.parse_libs_versions_toml("gradle/libs.versions.toml", toml_cat, _no_sibling)
    assert len(m_res.dependencies) == 1 and m_res.dependencies[0].version == "32.1.3-jre"
