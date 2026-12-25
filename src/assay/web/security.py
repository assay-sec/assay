"""Door 2: who may talk to the dashboard. The pure rules (Host, Origin, token, headers) and the
ASGI middleware that applies them to every request, in this order: Host (421), Origin (403), the
token exchange or the session cookie (401). Every response, rejections included, carries the CSP
and `X-Content-Type-Options: nosniff`."""

from __future__ import annotations

import hmac
import secrets
import threading
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any
from urllib.parse import parse_qs

from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
)
SECURITY_HEADERS = {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff"}
MUTATING = {"POST", "PUT", "DELETE", "PATCH"}
LOCAL_NAMES = ("127.0.0.1", "localhost")

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


def cookie_name(port: int) -> str:
    return f"assay_{port}"


def host_ok(host: str | None, port: int) -> bool:
    """`Host` must be exactly `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding)."""
    return host is not None and host in {f"{n}:{port}" for n in LOCAL_NAMES}


def origin_ok(origin: str | None, port: int) -> bool:
    """`Origin` must be exactly `http://127.0.0.1:<port>` or `http://localhost:<port>`."""
    return origin is not None and origin in {f"http://{n}:{port}" for n in LOCAL_NAMES}


class Auth:
    """The one-time token printed in the URL and the session ids it is exchanged for."""

    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(32)  # 32 random bytes
        self._token_open = True
        self._sessions: set[str] = set()
        self._lock = threading.Lock()

    def exchange(self, token: str) -> str | None:
        """A session id for the token, once; None when wrong or already used."""
        with self._lock:
            if not self._token_open or not hmac.compare_digest(token, self.token):
                return None
            self._token_open = False
            session = secrets.token_urlsafe(32)
            self._sessions.add(session)
            return session

    def valid(self, session: str | None) -> bool:
        if not session:
            return False
        with self._lock:
            return any(hmac.compare_digest(session, s) for s in self._sessions)


class SecurityMiddleware:
    def __init__(self, app: Callable[..., Awaitable[None]], auth: Auth, port: int) -> None:
        self.app, self.auth, self.port = app, auth, port

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "lifespan":
                await self.app(scope, receive, send)
            return  # no websocket in this app

        async def send_with_headers(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                for k, v in SECURITY_HEADERS.items():
                    headers.append((k.lower().encode(), v.encode()))
                message = {**message, "headers": headers}
            await send(message)

        async def reply(response: Response) -> None:
            await response(scope, receive, send_with_headers)

        request = Request(scope)
        if not host_ok(request.headers.get("host"), self.port):
            return await reply(PlainTextResponse("misdirected request", status_code=421))
        origin = request.headers.get("origin")
        if origin is not None and not origin_ok(origin, self.port):
            return await reply(PlainTextResponse("forbidden origin", status_code=403))
        if origin is None and request.method in MUTATING:
            return await reply(PlainTextResponse("missing origin", status_code=403))
        name = cookie_name(self.port)
        if not self.auth.valid(request.cookies.get(name)):
            token = parse_qs(request.url.query).get("token", [None])[0]
            if request.method == "GET" and request.url.path == "/" and token is not None:
                session = self.auth.exchange(token)
                if session is not None:
                    response = RedirectResponse("/", status_code=303)
                    response.set_cookie(
                        name, session, httponly=True, samesite="strict", secure=False, path="/"
                    )
                    return await reply(response)
            return await reply(PlainTextResponse("unauthorized", status_code=401))
        await self.app(scope, receive, send_with_headers)
