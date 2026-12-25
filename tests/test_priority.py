"""priority-order S1 (criteria 1-10): the score, from the plan's concrete values."""

from __future__ import annotations

import copy
from typing import Any

from assay.insight import priority as prio


def finding(severity: str = "high", kind: str = "sast", **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "a" * 16,
        "kind": kind,
        "severity": severity,
        "state": "needs_validation",
        "title": "t",
        "location": {"path": "src/a.py"},
    }
    base.update(extra)
    return base


def intel(kev: bool = False, epss: float | None = None, fixed: str | None = None) -> dict:
    block: dict[str, Any] = {"v": 1, "status": "found", "canonical": "CVE-2021-23337"}
    if kev:
        block["kev"] = {"listed": True}
    if epss is not None:
        block["epss"] = {"score": epss, "percentile": 0.9}
    if fixed:
        block["fixed_in"] = [{"ecosystem": "npm", "package": "x", "versions": [fixed]}]
    return block


def dep(severity: str, **loc: Any) -> dict[str, Any]:
    location = {"path": "package-lock.json", "package": "x", **loc}
    return finding(severity, "sca", cve="CVE-2021-23337", location=location)


def factors(result: dict[str, Any]) -> dict[str, int]:
    return {w["factor"]: w["points"] for w in result["why"]}


def test_high_alone_is_60() -> None:  # criterion 1
    result = prio.priority(finding("high"), None, None)
    assert result["score"] == 60 and result["band"] == "high"
    assert factors(result) == {"severity": 60}
    assert set(result["why"][0]) >= {"factor", "points", "text"}


def test_kev_epss_fix_direct_is_88() -> None:  # criterion 2
    f = dep("medium", fixed_version="4.2.17", direct=True)
    f["intel"] = intel(kev=True, epss=0.61)
    result = prio.priority(f, f["intel"], None)
    assert result["score"] == 88 and result["band"] == "critical"
    assert factors(result) == {"severity": 40, "kev": 25, "epss": 15, "fix": 5, "direct": 3}


def test_epss_bands() -> None:  # criterion 3
    mid, low = dep("low"), dep("low")
    assert factors(prio.priority(mid, intel(epss=0.12), None))["epss"] == 8
    assert "epss" not in factors(prio.priority(low, intel(epss=0.05), None))


def test_development_dependency_is_demoted() -> None:  # criterion 4
    result = prio.priority(dep("high", fixed_version="1.2", scope="development"), None, None)
    assert result["score"] == 45 and result["band"] == "medium"
    assert factors(result)["development"] == -20


def test_likely_noise_gives_no_points_but_is_said() -> None:  # criterion 5
    f = finding("high", noise={"hint": "likely_noise", "signals": []})
    result = prio.priority(f, None, None)
    assert result["score"] == 60 and factors(result)["noise"] == 0


def test_replayed_poc_counts_and_trivy_confirmed_does_not() -> None:  # criterion 6
    proven = finding("high", state="confirmed", poc={"path": "p.sh", "replayed": True})
    assert prio.priority(proven, None, None)["score"] == 70
    trivy_like = dep("high", fixed_version=None)
    trivy_like["state"] = "confirmed"
    assert prio.priority(trivy_like, None, None)["score"] == 60
    unreplayed = finding("high", state="confirmed", poc={"path": "p.sh", "replayed": False})
    assert prio.priority(unreplayed, None, None)["score"] == 60


def test_image_without_fix_is_the_base_image_band() -> None:  # criterion 7
    f = finding("critical", "image", location={"image": "py:3", "package": "libc"})
    result = prio.priority(f, None, None)
    assert result["score"] == 30 and result["band"] == "base-image"
    fixed = finding("critical", "image", location={"image": "py:3", "fixed_version": "2.1"})
    assert prio.priority(fixed, None, None)["score"] == 85


def test_intel_not_loaded_entry() -> None:  # criterion 8
    why = prio.priority(dep("high"), None, None)["why"]
    zero = [w for w in why if w["points"] == 0 and w["factor"] == "intel"]
    assert [w["text"] for w in zero] == ["intel not loaded: KEV/EPSS unknown"]
    assert all(
        w["points"] != 0 or "intel" not in w["text"]
        for w in prio.priority(finding("high"), None, None)["why"]
    )
    loaded = prio.priority(dep("high"), intel(), None)["why"]
    assert not [w for w in loaded if "not loaded" in w["text"]]


def test_clamped() -> None:  # criterion 9
    f = dep("critical", fixed_version="1", direct=True)
    f["state"] = "confirmed"
    f["poc"] = {"path": "p", "replayed": True}
    assert prio.priority(f, intel(kev=True, epss=0.9), None)["score"] == 100
    gone = dep("info", scope="development")
    assert prio.priority(gone, None, None)["score"] == 0


def test_pure_and_equal() -> None:  # criterion 10
    f = dep("high", fixed_version="1.2")
    before = copy.deepcopy(f)
    assert prio.priority(f, None, None) == prio.priority(f, None, None)
    assert f == before


def test_suffix_names_kev_epss_and_fix() -> None:  # criterion 14
    f = dep("medium", fixed_version="4.2.17")
    result = prio.priority(f, intel(kev=True, epss=0.61), None)
    assert prio.suffix(result) == "(KEV, EPSS 0.61, fix 4.2.17)"
    assert prio.suffix(prio.priority(finding("high"), None, None)) == ""
