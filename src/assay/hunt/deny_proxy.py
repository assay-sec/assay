"""AD-379: the deny-only proxy of a hunt. It is `egress_proxy.py` with an empty allow-list, on the
run's internal network only, under the alias `egress-deny`. The attack box's proxy variables point
at it, so every attempt to reach an outside host through them is one refused CONNECT and one
`DENY <host>` log line, which the hunt end counts. Direct socket attempts bypass it and are not
counted; the self-test, not this counter, proves isolation."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from assay.dynamic.docker import DockerOps
from assay.hunt import egress_proxy

ALIAS = "egress-deny"
PORT = egress_proxy.PORT
PROXY_URL = f"http://{ALIAS}:{PORT}"
MAX_HOSTS = 20
LOCAL_NAMES = ("assay-canary", "localhost", "127.0.0.1")


def proxy_env(no_proxy: list[str]) -> dict[str, str]:
    """The six variables of the box (criterion 27)."""
    skip = ",".join(no_proxy)
    return {
        "HTTPS_PROXY": PROXY_URL,
        "HTTP_PROXY": PROXY_URL,
        "https_proxy": PROXY_URL,
        "http_proxy": PROXY_URL,
        "NO_PROXY": skip,
        "no_proxy": skip,
    }


def count_denied(log: str) -> tuple[int, list[str]]:
    """`DENY <host>` lines: how many, and the first `MAX_HOSTS` distinct hosts (safe_host)."""
    total, hosts = 0, []
    for line in log.splitlines():
        if line.startswith("DENY "):
            total += 1
            host = egress_proxy.safe_host(line[5:])
            if host not in hosts and len(hosts) < MAX_HOSTS:
                hosts.append(host)
    return total, hosts


@dataclass
class DenyProxy:
    ops: DockerOps
    name: str
    network: str
    image: str

    def start(self) -> bool:
        """False when the container cannot start: the hunt runs and the count is null."""
        source = Path(egress_proxy.__file__).read_text(encoding="utf-8")
        out = self.ops.container(
            "run",
            "-d",
            "--name",
            self.name,
            "--network",
            self.network,
            "--network-alias",
            ALIAS,
            "--user",
            "65534:65534",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--memory",
            "128m",
            "--pids-limit",
            "128",
            "--log-driver",
            "json-file",
            "--log-opt",
            "max-size=2m",
            "-e",
            f"{egress_proxy.ALLOW_ENV}=",
            self.image,
            "python3",
            "-I",
            "-c",
            source,
            timeout=120,
        )
        if out.rc != 0:
            return False
        for _ in range(50):
            logs = self.ops.container("logs", self.name, timeout=30)
            if egress_proxy.READY_LINE in logs.stdout + logs.stderr:
                return True
            time.sleep(0.1)
        return False

    def read(self) -> tuple[int, list[str]]:
        logs = self.ops.container("logs", self.name, timeout=60)
        return count_denied(logs.stdout + "\n" + logs.stderr)

    def stop(self) -> None:
        self.ops.container("rm", "-f", "-v", self.name, timeout=120)
