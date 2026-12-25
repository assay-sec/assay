"""NVD CVE API 2.0, opt-in (criteria 36-39): one GET per CVE id, paced, the key only in the
`apiKey` header, the answer trimmed to the fields the block reads.

Confirmed 2026-11-21: base URL
`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>`, 5 requests per rolling 30 seconds
without a key and 50 with one, the key in the `apiKey` request header, response
`vulnerabilities[].cve` with `published`, `lastModified`, `vulnStatus`, `metrics.cvssMetricV31` and
`cvssMetricV40` (`source`, `cvssData.vectorString|baseScore|baseSeverity`) and `weaknesses`."""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from typing import Any

from assay.intel import cvss
from assay.intel.ids import kind_of, normalize

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEY_ENV = "ASSAY_NVD_API_KEY"
WINDOW_S = 30.0
LIMIT_NO_KEY = 5
LIMIT_WITH_KEY = 50
MAX_IDS = 100
CEILING_S = 300.0


class NvdError(Exception):
    """NVD did not give a usable answer; the message is one line with no URL and no key."""


class NvdStop(NvdError):
    """403, 429 or 5xx: stop asking NVD for the rest of this call (criterion 39)."""


class Pacer:
    """No more than `limit` requests start in any `window` seconds. The clock and the sleep are
    injected, so a fake clock proves the spacing."""

    def __init__(
        self,
        limit: int,
        window: float = WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.limit, self.window, self.clock, self.sleep = limit, window, clock, sleep
        self.starts: deque[float] = deque()

    def acquire(self, deadline: float) -> bool:
        """Wait until a request may start and record it; False when that is past `deadline`."""
        now = self.clock()
        while self.starts and now - self.starts[0] >= self.window:
            self.starts.popleft()
        if len(self.starts) >= self.limit:
            ready = self.starts[0] + self.window
            if ready > deadline:
                return False
            self.sleep(max(ready - now, 0.0))
            now = self.clock()
            while self.starts and now - self.starts[0] >= self.window:
                self.starts.popleft()
        self.starts.append(now)
        return True


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if 0 <= value <= 10 else None


def trim(answer: Any, wanted: str) -> dict[str, Any] | None:
    """The fields the block reads from an NVD answer, or None when it holds no such CVE."""
    vulns = answer.get("vulnerabilities") if isinstance(answer, dict) else None
    if not isinstance(vulns, list) or not vulns:
        return None
    record = vulns[0].get("cve") if isinstance(vulns[0], dict) else None
    if not isinstance(record, dict) or str(record.get("id", "")).upper() != wanted.upper():
        raise NvdError("record id does not match the id asked for")
    out: dict[str, Any] = {"id": wanted}
    for key, name in (("published", "published"), ("lastModified", "modified")):
        if isinstance(record.get(key), str):
            out[name] = record[key][:40]
    status = record.get("vulnStatus")
    if isinstance(status, str):
        out["vuln_status"] = status[:40]
        out["withdrawn"] = status == "Rejected"
    metrics = record.get("metrics") if isinstance(record.get("metrics"), dict) else {}
    entries: list[dict[str, Any]] = []
    for key in ("cvssMetricV31", "cvssMetricV40"):
        for metric in metrics.get(key) if isinstance(metrics.get(key), list) else []:
            data = metric.get("cvssData") if isinstance(metric, dict) else None
            vector = data.get("vectorString") if isinstance(data, dict) else None
            version = cvss.version_of(vector) if isinstance(vector, str) else None
            if version is None:
                continue
            entry: dict[str, Any] = {"version": version, "vector": vector}
            score = _number(data.get("baseScore"))
            if score is not None:
                entry["score"] = score
            if isinstance(data.get("baseSeverity"), str):
                entry["severity"] = data["baseSeverity"].lower()[:20]
            if isinstance(metric.get("source"), str):
                entry["source"] = metric["source"][:80]
            entries.append(entry)
    out["cvss"] = entries[:8]
    cwes: list[str] = []
    for weakness in record.get("weaknesses") if isinstance(record.get("weaknesses"), list) else []:
        descriptions = weakness.get("description") if isinstance(weakness, dict) else None
        for item in descriptions if isinstance(descriptions, list) else []:
            valid = normalize(item.get("value")) if isinstance(item, dict) else None
            if valid is not None and kind_of(valid) == "cwe" and valid not in cwes:
                cwes.append(valid)
    out["cwe_ids"] = cwes[:20]
    return out


def reload(data: Any, wanted: str) -> dict[str, Any] | None:
    """A cached record read back: the same fields `trim` writes, each checked again (a file anyone
    can edit), every list capped. None when it is not a record of `wanted`."""
    if not isinstance(data, dict) or str(data.get("id", "")).upper() != wanted.upper():
        return None
    out: dict[str, Any] = {"id": wanted}
    for key in ("published", "modified", "vuln_status"):
        if isinstance(data.get(key), str):
            out[key] = data[key][:40]
    if isinstance(data.get("withdrawn"), bool):
        out["withdrawn"] = data["withdrawn"]
    entries: list[dict[str, Any]] = []
    for item in data.get("cvss") if isinstance(data.get("cvss"), list) else []:
        vector = item.get("vector") if isinstance(item, dict) else None
        version = cvss.version_of(vector) if isinstance(vector, str) else None
        if version is None:
            continue
        entry: dict[str, Any] = {"version": version, "vector": vector[:300]}
        score = _number(item.get("score"))
        if score is not None:
            entry["score"] = score
        for key, cap in (("severity", 20), ("source", 80)):
            if isinstance(item.get(key), str):
                entry[key] = item[key][:cap]
        entries.append(entry)
    out["cvss"] = entries[:8]
    cwes = data.get("cwe_ids") if isinstance(data.get("cwe_ids"), list) else []
    out["cwe_ids"] = [c for c in cwes if isinstance(c, str) and kind_of(c) == "cwe"][:20]
    return out
