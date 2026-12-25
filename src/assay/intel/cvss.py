"""CVSS vectors: grammar check and the 3.x base score (criterion 13). Pure.

4.0 vectors are kept as given, with no score: Assay does not compute the 4.0 macro-vector."""

from __future__ import annotations

import math
import re

_V3_BASE = r"CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]"
_V4_BASE = (
    r"CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]"
    r"/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]"
)
_OPTIONAL = r"(?:/[A-Za-z]{1,3}:[A-Za-z0-9]{1,3}){0,40}"  # temporal and environmental metrics
V3 = re.compile(_V3_BASE + _OPTIONAL, re.ASCII)
V4 = re.compile(_V4_BASE + _OPTIONAL, re.ASCII)

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}


def version_of(vector: str) -> str | None:
    """`3.0`, `3.1` or `4.0` for a vector that matches the grammar, else None."""
    if len(vector) > 300:
        return None
    if V3.fullmatch(vector):
        return vector[5:8]
    if V4.fullmatch(vector):
        return "4.0"
    return None


def _roundup(value: float, version: str) -> float:
    if version == "3.0":
        return math.ceil(value * 10) / 10
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def severity_of(score: float) -> str:
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def base_score(vector: str) -> float | None:
    """The CVSS 3.0 / 3.1 base score of a vector, or None for 4.0 and for a bad vector."""
    version = version_of(vector)
    if version not in ("3.0", "3.1"):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:9])
    changed = metrics["S"] == "C"
    iss = 1 - (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]])
    if not changed:
        impact = 6.42 * iss
    elif version == "3.1":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss * 0.9731 - 0.02) ** 13
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    pr = (_PR_C if changed else _PR_U)[metrics["PR"]]
    exploit = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr * _UI[metrics["UI"]]
    if impact <= 0:
        return 0.0
    total = impact + exploit
    return _roundup(min((1.08 if changed else 1.0) * total, 10), version or "3.1")
