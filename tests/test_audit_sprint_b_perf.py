"""Regression tests for Sprint B1 performance optimizations."""

from __future__ import annotations

import gzip
from pathlib import Path

from assay.redact import Redactor, mask_secrets
from assay.report import data as report_data
from assay.report import render
from assay.supply_chain import github, http, inventory
from assay.supply_chain.code import rules as code_rules
from assay.supply_chain.model import NPM, Dependency
from assay.tools import iac_copy


def test_iac_copy_might_read_skips_non_iac_files_without_reading_bytes(
    tmp_path: Path, monkeypatch
) -> None:
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 100)
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    loaded: list[str] = []
    orig_load = iac_copy._load

    def spy_load(path: Path):
        loaded.append(path.name)
        return orig_load(path)

    monkeypatch.setattr(iac_copy, "_load", spy_load)
    found = iac_copy.candidates("checkov", tmp_path, ["app.py", "logo.png", "main.tf"])
    assert found == ["main.tf"]
    assert loaded == ["main.tf"]


def test_inventory_build_walks_repo_only_once(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {}}', encoding="utf-8"
    )
    calls = 0
    orig = inventory.find_files

    def spy(*a, **kw):
        nonlocal calls
        calls += 1
        return orig(*a, **kw)

    monkeypatch.setattr(inventory, "find_files", spy)
    inventory.build(tmp_path)
    assert calls == 1


def test_github_advisories_uses_indexed_lookup() -> None:
    deps = [Dependency(NPM, "evil-pkg", "1.0.0", "package-lock.json")]
    adv = {
        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
        "summary": "Malicious package",
        "published_at": "2026-01-01T00:00:00Z",
        "identifiers": [{"value": "GHSA-xxxx-yyyy-zzzz"}, {"value": "MAL-2026-1"}],
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "evil-pkg"},
                "vulnerable_version_range": "= 1.0.0",
            }
        ],
    }

    def fake_http(_m, _u, _b, _h):
        import json

        return http.Response(200, json.dumps([adv]).encode("utf-8"), {})

    found = github.find_matches(deps, fake_http, "tok")
    assert len(found) == 1 and found[0].advisory == "GHSA-xxxx-yyyy-zzzz"


def test_http_maybe_decompress_handles_gzip_and_bounds_output() -> None:
    payload = b'{"hello": "world"}' * 100
    gz = gzip.compress(payload)
    assert http._maybe_decompress(gz, {"content-encoding": "gzip"}, 10_000) == payload
    assert len(http._maybe_decompress(gz, {"content-encoding": "gzip"}, 50)) == 50


def test_code_rules_reads_only_header_for_non_code_binary_files(tmp_path: Path) -> None:
    blob = tmp_path / "font.woff2"
    blob.write_bytes(b"\x7fELF" + b"\x00" * 50_000)
    signals = code_rules.scan_files(str(tmp_path), ["font.woff2"], NPM, wheel=False)
    assert any(s[0] == "assay-executable-binary" for s in signals)


def test_redact_walk_and_mask_secrets_prefilter_preserve_behavior() -> None:
    r = Redactor(["SuperSecretToken12345"])
    out = r.walk({"a": "value SuperSecretToken12345", "nested": ["ok", "SuperSecretToken12345"]})
    assert out == {"a": "value [REDACTED]", "nested": ["ok", "[REDACTED]"]}
    assert "[REDACTED]" in mask_secrets("Authorization: Bearer abcdef1234567890")
    assert mask_secrets("plain safe text") == "plain safe text"


def test_report_data_mask_and_compact_embed_json() -> None:
    r = Redactor(["MySecret12345"])
    masked = report_data._mask(
        {"url": "https://a.test/p?token=abcd1234", "msg": "MySecret12345"}, r
    )
    assert "abcd1234" not in masked["url"] and "MySecret12345" not in masked["msg"]
    assert render.embed_json({"a": 1, "b": "<x>"}) == '{"a":1,"b":"\\u003cx\\u003e"}'
