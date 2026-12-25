"""The egress proxy of the runtime box (AD-093): a tiny HTTPS CONNECT proxy, Python standard library
only, that runs in its own container on the per-run internal Docker network and on the default
bridge. The box has no other route out, so a runtime that honours HTTPS_PROXY reaches only the
hosts on the allow-list, and a runtime that ignores the proxy has no route at all (fail closed).

Rules (`is_allowed`): CONNECT only; the target must be an allow-list entry, `host` (port 443) or
`host:port`; matching is exact and case-insensitive, no wildcards. Everything else (other hosts,
other ports, plain HTTP requests) gets 403 and one `DENY <host>` line on stderr: the host only,
never a path, header or body. The container's log is read by assay at the end of the run and goes
to the ledger.

This file is self-contained on purpose: assay sends its source to `python3 -I -c` inside the
container, so it must import nothing from `assay`."""

from __future__ import annotations

import os
import re
import select
import socket
import socketserver
import sys

ALLOW_ENV = "ASSAY_EGRESS_ALLOW"
PORT = 3128
READY_LINE = "assay-egress-proxy listening"
DEFAULT_PORT = 443
MAX_LINE = 8192
IDLE_S = 300.0
_SAFE_HOST = re.compile(r"[^A-Za-z0-9._:\[\]-]")


def parse_allow(text: str) -> frozenset[str]:
    """`a.example,b.example:8443` -> the lower-case entries."""
    return frozenset(p.strip().lower() for p in text.split(",") if p.strip())


def split_target(target: str) -> tuple[str, int] | None:
    """`host:port` of a CONNECT target (an IPv6 literal in brackets is kept whole), or None."""
    target = target.strip()
    if not target:
        return None
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        host, port_text = f"[{host}]", rest.lstrip(":")
    elif target.count(":") == 1:
        host, port_text = target.split(":")
    else:
        host, port_text = target, ""
    if not host:
        return None
    try:
        port = int(port_text) if port_text else DEFAULT_PORT
    except ValueError:
        return None
    if not 0 < port < 65536:
        return None
    return host.lower().rstrip("."), port


def is_allowed(host: str, port: int, allow: frozenset[str]) -> bool:
    """The one rule: exact host, and port 443 unless the entry names a port."""
    host = host.lower().rstrip(".")
    return host in allow if port == DEFAULT_PORT else f"{host}:{port}" in allow


def safe_host(text: str) -> str:
    """What may go in a log line: a host name, no path, no control character, bounded."""
    return _SAFE_HOST.sub("", text.split("/")[0])[:253] or "?"


def deny_line(host: str) -> str:
    return f"DENY {safe_host(host)}"


def _relay(a: socket.socket, b: socket.socket) -> None:
    socks = [a, b]
    while True:
        ready, _, _ = select.select(socks, [], [], IDLE_S)
        if not ready:
            return
        for s in ready:
            data = s.recv(65536)
            if not data:
                return
            (b if s is a else a).sendall(data)


def make_handler(allow: frozenset[str]) -> type[socketserver.StreamRequestHandler]:
    class Handler(socketserver.StreamRequestHandler):
        def _deny(self, host: str) -> None:
            print(deny_line(host), file=sys.stderr, flush=True)
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")

        def handle(self) -> None:
            self.request.settimeout(30)
            try:
                line = self.rfile.readline(MAX_LINE).decode("latin-1").strip()
                headers: dict[str, str] = {}
                for _ in range(100):
                    raw = self.rfile.readline(MAX_LINE).decode("latin-1").strip()
                    if not raw:
                        break
                    name, _, value = raw.partition(":")
                    headers[name.strip().lower()] = value.strip()
                parts = line.split()
                if len(parts) < 2:
                    return
                method, target = parts[0].upper(), parts[1]
                if method != "CONNECT":  # plain HTTP is never forwarded
                    host = (
                        target.split("://", 1)[-1] if "://" in target else headers.get("host", "")
                    )
                    self._deny(host or "?")
                    return
                split = split_target(target)
                if split is None or not is_allowed(split[0], split[1], allow):
                    self._deny(split[0] if split else target)
                    return
                try:
                    upstream = socket.create_connection(split, timeout=15)
                except OSError:
                    self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    return
                with upstream:
                    self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    self.wfile.flush()
                    upstream.settimeout(None)
                    self.request.settimeout(None)
                    _relay(self.request, upstream)
            except OSError:
                return

    return Handler


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(allow: frozenset[str], port: int = PORT) -> None:
    with Server(("0.0.0.0", port), make_handler(allow)) as server:  # noqa: S104 (own network)
        print(READY_LINE, file=sys.stderr, flush=True)
        server.serve_forever()


def main() -> None:
    allow = parse_allow(os.environ.get(ALLOW_ENV, ""))  # empty list: everything is denied
    serve(allow)


if __name__ == "__main__":
    main()
