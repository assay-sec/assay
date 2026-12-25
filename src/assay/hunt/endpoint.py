"""AD-025: how an embedded CLI reaches the session the `assay hunt` process holds. `assay hunt`
serves the three session tools as MCP over streamable HTTP on 127.0.0.1, on an ephemeral port,
behind a random bearer token that only the CLI's `--mcp-config` file carries. The tools are the same
objects the session uses, so the CLI drives the very containers `assay hunt` opened (and tears
down)."""

from __future__ import annotations

import hmac
import secrets
import socket
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from assay.hunt.tools import (
    DESCRIPTIONS,
    HuntTools,
    box_exec_description,
    report_finding_description,
)

if TYPE_CHECKING:  # a plain install has neither, and a scan imports this module
    import uvicorn
    from starlette.types import ASGIApp, Receive, Scope, Send

SERVER_NAME = "assay"


class BearerAuth:
    """ASGI middleware: 401 unless `Authorization: Bearer <token>` matches (constant time)."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self.expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            given = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(given, self.expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"text/plain")],
                    }
                )
                await send({"type": "http.response.body", "body": b"unauthorized"})
                return
        await self.app(scope, receive, send)


def build_mcp(tools: HuntTools) -> Any:
    from mcp.server.mcpserver import MCPServer

    from assay import __version__

    server = MCPServer(SERVER_NAME, version=__version__, log_level="WARNING")

    @server.tool(name="box_exec", description=box_exec_description())
    def box_exec(command: str, timeout_s: int = 120) -> dict[str, Any]:
        return tools.box_exec(command, timeout_s)

    canary_on = getattr(getattr(tools, "session", None), "canary_on", False) is True

    @server.tool(name="report_finding", description=report_finding_description(canary_on))
    def report_finding(
        title: str,
        kind: str,
        severity: str,
        cwe: str,
        location: dict[str, Any],
        description: str,
        poc: str,
        snippet: Any = None,
        oob_claim: bool = False,
        evidence: Any = None,
    ) -> dict[str, Any]:
        return tools.report_finding(
            title, kind, severity, cwe, location, description, poc, snippet, oob_claim, evidence
        )

    @server.tool(name="target_restart", description=DESCRIPTIONS["target_restart"])
    def target_restart() -> dict[str, Any]:
        return tools.target_restart()

    return server


class LoopbackEndpoint:
    def __init__(self, tools: Any, build: Callable[[Any], Any] | None = None) -> None:
        self.tools = tools
        self._build = build or build_mcp
        self.token = secrets.token_urlsafe(32)
        self.url = ""
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        import uvicorn

        app = self._build(self.tools).streamable_http_app(stateless_http=True, json_response=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        config = uvicorn.Config(
            BearerAuth(app, self.token), log_level="critical", lifespan="on", access_log=False
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(
            target=self._server.run, kwargs={"sockets": [sock]}, name="assay-hunt-mcp", daemon=True
        )
        self._thread.start()
        deadline = time.monotonic() + 15
        while not self._server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        if not self._server.started:
            raise RuntimeError("the loopback MCP endpoint did not start")
        self.url = f"http://127.0.0.1:{port}/mcp"

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=10)
