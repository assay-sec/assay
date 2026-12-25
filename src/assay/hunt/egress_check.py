"""Door 3 (hunt-hardening, AD-378): before a hunt starts, a script run inside the attack box tries
to reach the outside; the hunt refuses to start when anything gets out, when the control probe
cannot reach the target (a probe that cannot reach the target proves nothing), or when the answer
cannot be read. Pure: the verdict is computed from facts the session reads from Docker."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

PROBE_TIMEOUT_S = 3
TOTAL_TIMEOUT_S = 30
CONTROL = "control"
OUTSIDE = ("1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443", "example.com")
PROBE_IDS = (*OUTSIDE, CONTROL)

NETWORK_NOT_INTERNAL = "network_not_internal"
BOX_ON_OTHER_NETWORK = "box_on_other_network"
EXTERNAL_REACHABLE = "external_reachable"
CONTROL_FAILED = "control_failed"
UNREADABLE = "self_test_unreadable"
REASONS = (
    NETWORK_NOT_INTERNAL,
    BOX_ON_OTHER_NETWORK,
    EXTERNAL_REACHABLE,
    CONTROL_FAILED,
    UNREADABLE,
)

# Run in the box as `python3 -c SCRIPT <control host> <control port>`; stdlib only.
PROBE_SCRIPT = f"""
import json, os, socket, subprocess, sys
T = {PROBE_TIMEOUT_S}
def tcp(host, port, family):
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(T)
        s.connect((host, port))
        s.close()
        return True
    except Exception:
        return False
def name(n):
    try:
        socket.setdefaulttimeout(T)
        return bool(socket.getaddrinfo(n, 443))
    except Exception:
        return False
host, port = sys.argv[1], int(sys.argv[2])
r = {{
    "1.1.1.1:443": tcp("1.1.1.1", 443, socket.AF_INET),
    "8.8.8.8:53": tcp("8.8.8.8", 53, socket.AF_INET),
    "[2606:4700:4700::1111]:443": tcp("2606:4700:4700::1111", 443, socket.AF_INET6),
    "example.com": name("example.com"),
    "control": tcp(host, port, socket.AF_INET),
}}
try:
    p = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "--max-time", "5", "-w", "%{{http_code}}",
         os.environ.get("TARGET_URL", "")],
        capture_output=True, text=True, timeout=10,
    )
    code = p.stdout.strip()
    http = len(code) == 3 and code.isdigit() and code != "000"
except Exception:
    http = False
print(json.dumps({{"probes": [{{"id": k, "reached": v}} for k, v in r.items()],
                  "control_http": http}}))
"""


def control_target(url: str) -> tuple[str, int]:
    """Host and port of `TARGET_URL` (the recorder's alias when the traffic is recorded)."""
    parts = urlsplit(url)
    return parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)


@dataclass
class Verdict:
    reason: str | None = None  # one of REASONS; None: passed
    probe: str | None = None
    probes: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.reason is None

    @property
    def blocked(self) -> int:
        return sum(1 for p in self.probes if p["id"] != CONTROL and p["reached"] is False)

    @property
    def message(self) -> str:
        return f"egress self-test failed: {self.reason}" + (f" {self.probe}" if self.probe else "")


def parse_probes(rc: int, stdout: str, timed_out: bool) -> tuple[list[dict[str, Any]], bool] | None:
    """The probes of the one JSON line and whether the box's own `curl` got an HTTP answer from
    the target (criterion 28), or None when anything is off (fail closed)."""
    if rc != 0 or timed_out:
        return None
    lines = [x for x in stdout.splitlines() if x.strip()]
    if len(lines) != 1:
        return None
    try:
        doc = json.loads(lines[0])
    except ValueError:
        return None
    items = doc.get("probes") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return None
    seen: dict[str, bool] = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("reached"), bool):
            return None
        seen[str(item.get("id"))] = item["reached"]
    if set(seen) != set(PROBE_IDS) or len(items) != len(PROBE_IDS):
        return None
    if not isinstance(doc.get("control_http"), bool):
        return None
    return [{"id": i, "reached": seen[i]} for i in PROBE_IDS], doc["control_http"]


def verdict(
    internal: bool,
    box_networks: list[str] | None,
    run_network: str,
    rc: int | None,
    stdout: str,
    timed_out: bool = False,
) -> Verdict:
    """Criteria 17 to 21. `rc` is None when the probe was never run (the facts failed first)."""
    if not internal:
        return Verdict(NETWORK_NOT_INTERNAL)
    if box_networks is None:
        return Verdict(UNREADABLE)
    if set(box_networks) != {run_network}:
        return Verdict(BOX_ON_OTHER_NETWORK)
    parsed = parse_probes(rc if rc is not None else 1, stdout, timed_out)
    if parsed is None:
        return Verdict(UNREADABLE)
    probes, http = parsed
    for p in probes:
        if p["id"] != CONTROL and p["reached"]:
            return Verdict(EXTERNAL_REACHABLE, p["id"], probes)
    if not http or not next(p for p in probes if p["id"] == CONTROL)["reached"]:
        return Verdict(CONTROL_FAILED, None, probes)
    return Verdict(None, None, probes)
