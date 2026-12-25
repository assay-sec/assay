"""The advisory priority of one finding (priority-order S1, AD-290): a fixed 0-100 score, a band
and the reasons. Pure. It orders and explains; it never feeds the gate, never changes a severity,
a state or an id, and never drops a finding. Documented in `docs/reference.md`.

    base: critical 80, high 60, medium 40, low 20, info 5
    + KEV member 25; + EPSS 0.5 or more 15, 0.1 or more 8
    + a replayed PoC (state confirmed) 10; + a fix is available 5
    - development scope 20; - hint likely_noise 0 (a tie-break only); + direct dependency 3
    an image finding without a fix is capped at 30 and has the band `base-image`, unless it is
    actively exploited (KEV member or EPSS 0.5 or more): then it is scored like any other
    clamped to 0..100; bands: 80 critical, 60 high, 40 medium, 20 low, else info"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import date
from typing import Any

from assay.intel import view as intel_view

BASE = {"critical": 80, "high": 60, "medium": 40, "low": 20, "info": 5}
KEV_POINTS = 25
EPSS_HIGH, EPSS_HIGH_POINTS = 0.5, 15
EPSS_MID, EPSS_MID_POINTS = 0.1, 8
POC_POINTS = 10
FIX_POINTS = 5
DEVELOPMENT_POINTS = -20
NOISE_POINTS = 0  # the hint only breaks ties (the old key); the comment never moves with noise
DIRECT_POINTS = 3
BASE_IMAGE_CAP = 30
BANDS = ((80, "critical"), (60, "high"), (40, "medium"), (20, "low"))
NOT_LOADED = "intel not loaded: KEV/EPSS unknown"
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+~_:-]{0,63}", re.ASCII)
_IMAGE_CLASS = {"os-pkgs": "os", "lang-pkgs": "lang"}
_DEPENDENCY_KINDS = ("sca", "image", "supply-chain")


def band_of(score: int) -> str:
    return next((name for floor, name in BANDS if score >= floor), "info")


def fixed_version(finding: Mapping[str, Any], block: Mapping[str, Any] | None = None) -> str | None:
    """The version that fixes the finding: Trivy's own (kept in `location`), else the first one
    the intel block lists. None when there is none (or it is not a plain version)."""
    loc = finding.get("location")
    own = loc.get("fixed_version") if isinstance(loc, Mapping) else None
    if isinstance(own, str) and _VERSION.fullmatch(own.split(",")[0].strip()):
        return own.split(",")[0].strip()
    for fix in (block or {}).get("fixed_in") or []:
        for version in fix.get("versions") or []:
            if _VERSION.fullmatch(version):
                return str(version)
    return None


def is_dependency(finding: Mapping[str, Any]) -> bool:
    """A finding about a package version (the only kinds that can have a fixed version): `sca`,
    `image`, and a `supply-chain` row about a locked package (not a file inside a package, not an
    agent-config component)."""
    kind = finding.get("kind")
    if kind in ("sca", "image"):
        return True
    loc = finding.get("location") if isinstance(finding.get("location"), Mapping) else {}
    return (
        kind == "supply-chain"
        and bool(loc.get("package"))
        and not (loc.get("file") or loc.get("component"))
    )


def has_fix(finding: Mapping[str, Any]) -> bool:
    return fixed_version(finding, intel_view.safe(finding.get("intel"))) is not None


def _epss(score: float) -> str:
    """Four significant digits, so 0.4999 never prints as the 0.50 that scores 15."""
    return f"{score:.4g}"


def _exploited(closed: Mapping[str, Any] | None) -> bool:
    if closed is None:
        return False
    epss = closed["epss"]["score"] if closed["epss"] else None
    return bool(closed["kev"]) or (epss is not None and epss >= EPSS_HIGH)


def is_exploited(finding: Mapping[str, Any]) -> bool:
    """KEV-listed or EPSS 0.5 or more: such a finding is never treated as base-image noise."""
    return _exploited(intel_view.safe(finding.get("intel")))


def _entry(factor: str, points: int, text: str, tag: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"factor": factor, "points": points, "text": text}
    if tag:
        out["tag"] = tag
    return out


def priority(
    finding: Mapping[str, Any], block: Any = None, now: date | None = None
) -> dict[str, Any]:
    """`{score, band, why}`; `block` is a `finding.intel` block (default: the finding's own)."""
    closed = intel_view.safe(block if block is not None else finding.get("intel"), now)
    sev = finding.get("severity")
    why = [_entry("severity", BASE.get(sev, BASE["medium"]), f"severity {sev}")]
    kind = finding.get("kind")
    loc = finding.get("location") if isinstance(finding.get("location"), Mapping) else {}
    dependency = kind in _DEPENDENCY_KINDS
    refs = finding.get("references") if isinstance(finding.get("references"), Mapping) else {}
    cve_id = finding.get("cve") or refs.get("cve")
    if closed is None:
        if dependency and cve_id:
            why.append(_entry("intel", 0, NOT_LOADED))
    else:
        if closed["kev"]:
            why.append(_entry("kev", KEV_POINTS, "in the CISA KEV catalog (exploited)", "KEV"))
        epss = closed["epss"]["score"] if closed["epss"] else None
        if epss is not None and epss >= EPSS_HIGH:
            why.append(
                _entry(
                    "epss",
                    EPSS_HIGH_POINTS,
                    f"EPSS {_epss(epss)} (0.5 or more)",
                    f"EPSS {_epss(epss)}",
                )
            )
        elif epss is not None and epss >= EPSS_MID:
            why.append(
                _entry(
                    "epss",
                    EPSS_MID_POINTS,
                    f"EPSS {_epss(epss)} (0.1 or more)",
                    f"EPSS {_epss(epss)}",
                )
            )
    poc = finding.get("poc")
    if isinstance(poc, Mapping) and poc.get("replayed"):
        why.append(_entry("poc", POC_POINTS, "a PoC was replayed", "PoC replayed"))
    fix = fixed_version(finding, closed)
    if dependency and fix:
        why.append(_entry("fix", FIX_POINTS, f"a fixed version exists ({fix})", f"fix {fix}"))
    elif dependency:
        why.append(_entry("nofix", 0, "no fixed version known"))
    if loc.get("scope") == "development":
        why.append(_entry("development", DEVELOPMENT_POINTS, "development dependency", "dev"))
    noise = finding.get("noise")
    if isinstance(noise, Mapping) and noise.get("hint") == "likely_noise":
        why.append(
            _entry("noise", NOISE_POINTS, "hinted likely noise (breaks ties only; no points)")
        )
    if loc.get("direct") is True:
        why.append(_entry("direct", DIRECT_POINTS, "direct dependency"))
    score = max(0, min(100, sum(w["points"] for w in why)))
    band = band_of(score)
    exploited = _exploited(closed)
    if kind == "image" and not fix and exploited:
        why.append(_entry("exploited", 0, "actively exploited: not treated as base-image noise"))
    elif kind == "image" and not fix:
        score, band = min(score, BASE_IMAGE_CAP), "base-image"
        why.append(
            _entry("base-image", 0, f"image package without a fix: capped at {BASE_IMAGE_CAP}")
        )
    return {"score": score, "band": band, "why": why}


def suffix(result: Mapping[str, Any]) -> str:
    """`(KEV, EPSS 0.61, fix 4.2.17)`: the tags of the factors worth a glance; empty if none."""
    tags = [w["tag"] for w in result["why"] if w.get("tag") and w["factor"] != "direct"]
    return f"({', '.join(tags)})" if tags else ""


def sort_key(finding: Mapping[str, Any]) -> tuple[int, int]:
    """For `sorted`: base-image band last, then the higher score first."""
    result = priority(finding)
    return (1 if result["band"] == "base-image" else 0, -result["score"])


STALE_RULE = "dependency-stale"


def is_base_image(finding: Mapping[str, Any]) -> bool:
    """An image finding with no fixed version that is not actively exploited (the band
    `base-image`, AD-291)."""
    return finding.get("kind") == "image" and not has_fix(finding) and not is_exploited(finding)


def is_stale(finding: Mapping[str, Any]) -> bool:
    return finding.get("rule_id") == STALE_RULE


def base_images(findings: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One entry per image: how many packages have CVEs and no fix, how many are critical or
    high, and how many are operating-system (`os`), language (`lang`) or of unknown class
    (documents from before Trivy's class was kept). The rows themselves are untouched."""
    groups: dict[str, dict[str, Any]] = {}
    for f in findings:
        if not is_base_image(f):
            continue
        loc = f.get("location") if isinstance(f.get("location"), Mapping) else {}
        name = str(loc.get("image") or "unknown image")
        g = groups.setdefault(
            name, {"image": name, "count": 0, "critical": 0, "high": 0, "os": 0, "lang": 0}
        )
        g["count"] += 1
        if f.get("severity") in ("critical", "high"):
            g[f["severity"]] += 1
        klass = _IMAGE_CLASS.get(str(loc.get("class")))
        if klass:
            g[klass] += 1
    return sorted(groups.values(), key=lambda g: (-g["count"], g["image"]))


def base_image_line(item: Mapping[str, Any]) -> str:
    n = item["count"]
    line = (
        f"{item['image']}: {n} image {'package' if n == 1 else 'packages'} with CVEs and no fix "
        f"available ({item['critical']} critical, {item['high']} high)"
    )
    os_n, lang_n = item.get("os", 0), item.get("lang", 0)
    advice = []
    if os_n:
        advice.append(
            "a newer base image may carry the fix" + (" for OS packages" if lang_n else "")
        )
    if lang_n:
        advice.append(
            "update the dependency in the image" + (" for language packages" if os_n else "")
        )
    return f"{line}; {'; '.join(advice)}" if advice else line


_STALE_DAYS = re.compile(r"more than (\d{1,5}) days", re.ASCII)


def stale_days_of(finding: Mapping[str, Any]) -> int | None:
    """The `stale_days` threshold the run used, read from the finding's own evidence
    (`more than N days before this run`); None when it is not there (an older document)."""
    match = _STALE_DAYS.search(str(finding.get("evidence") or ""))
    return int(match.group(1)) if match else None


def stale_dependencies(
    findings: Iterable[Mapping[str, Any]], new_ids: Iterable[str] | None = None
) -> list[dict[str, Any]]:
    """One entry per lockfile holding `dependency-stale` findings (AD-292): the count of every row,
    how many of them are new against the baseline (`new`, only when `new_ids` is given: the rows
    themselves stay in the New list) and the smallest threshold in days the rows name."""
    fresh = None if new_ids is None else set(new_ids)
    groups: dict[str, dict[str, Any]] = {}
    for f in findings:
        if is_stale(f):
            loc = f.get("location") if isinstance(f.get("location"), Mapping) else {}
            path = str(loc.get("path") or "unknown lockfile")
            g = groups.setdefault(path, {"path": path, "count": 0})
            g["count"] += 1
            if fresh is not None:
                g["new"] = g.get("new", 0) + (1 if f.get("id") in fresh else 0)
            days = stale_days_of(f)
            if days is not None:
                g["days"] = min(days, g.get("days", days))
    return sorted(groups.values(), key=lambda g: (-g["count"], g["path"]))


def stale_line(item: Mapping[str, Any]) -> str:
    age = f"{item['days']} days or more" if item.get("days") else "a long time"
    new = f" ({item['new']} new)" if item.get("new") is not None else ""
    n = item["count"]
    return f"{item['path']}: {n} {'package' if n == 1 else 'packages'} unmaintained for {age}{new}"
