"""global-config S2 (criteria 6-7, AD-090): caches live under ~/.assay/cache/."""

from __future__ import annotations

from pathlib import Path

import pytest

from assay.report.guide import cache_dir_for
from assay.supply_chain.code.cache import default_root
from tests.test_report_s1 import finding, sca
from tests.test_report_s3 import Setup


def test_supply_chain_cache_root(_assay_home: Path, tmp_path: Path, monkeypatch):
    assert default_root() == _assay_home / "cache" / "supply-chain"
    monkeypatch.setenv("ASSAY_CACHE_DIR", str(tmp_path / "elsewhere"))
    assert default_root() == tmp_path / "elsewhere" / "supply-chain"


def test_fix_guide_cache_location(_assay_home: Path, tmp_path: Path, monkeypatch):
    assert cache_dir_for(Path("/any/.assay/runs/x/findings.json")) == (
        _assay_home / "cache" / "fix-guides"
    )
    monkeypatch.setenv("ASSAY_CACHE_DIR", str(tmp_path / "elsewhere"))
    assert cache_dir_for() == tmp_path / "elsewhere" / "fix-guides"
    # a real run with no test override writes the guide there
    monkeypatch.delenv("ASSAY_CACHE_DIR")
    s = Setup(tmp_path / "r")
    s.write([finding(1, "sast", rule_id="r.one")])
    deps = s.deps()
    deps.cache_root = None
    s.run(deps)
    assert len(list((_assay_home / "cache" / "fix-guides").glob("*.json"))) == 1
    assert not (s.target / ".assay").exists()


def kinds() -> dict[str, list]:
    return {
        "sca": [sca(1, "2.0.0")],
        "image": [finding(1, "image", package="p", rule_id="CVE-1")],
        "supply-chain": [finding(1, "supply-chain", rule_id="sc.rule")],
        "sast": [finding(1, "sast", rule_id="r.s")],
        "iac": [finding(1, "iac", rule_id="r.i")],
    }


@pytest.mark.parametrize(
    ("kind", "shared"),
    [("sca", True), ("image", True), ("supply-chain", True), ("sast", False), ("iac", False)],
)
def test_fix_guide_cache_sharing_by_kind(tmp_path: Path, kind: str, shared: bool):
    first = Setup(tmp_path / "a")
    second = Setup(tmp_path / "b")
    second.cache = first.cache  # one global cache, two repositories
    first.write(kinds()[kind])
    second.write(kinds()[kind])
    first.run(first.deps())
    assert len(first.drivers) == 1
    code, out, _, _ = second.run(second.deps())
    assert code == 0
    if shared:
        assert len(second.drivers) == 0 and "0 generated, 1 cached" in out
    else:
        assert len(second.drivers) == 1 and "1 generated, 0 cached" in out
