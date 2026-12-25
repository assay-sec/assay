"""A tiny target for the authenticated-target tests.

- Prints a static token in its log (`TARGET_TOKEN`), always accepted as `Authorization: Bearer`.
- `POST /login` (JSON `{"email", "password"}`) answers `{"authentication": {"token": ...}}`;
  `POST /form-login` (form `username`, `password`) sets the cookie `sid`. Accounts: `alice`
  (user) and `root` (admin). Each login mints a new token.
- With `TOKEN_LIFE` set, a minted token stops working after that many authenticated requests
  (a session that drops: the scanner has to log in again).
- Every other request answers 401 without a valid session. `/w/home/` links `/w/secret/page` and
  `/w/p1` ... `/w/p<PAGES>`, and has a button that only JavaScript turns into the link
  `/w/js-only` (the classic spider cannot see it). `/logout` must never be requested.
"""

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

STATIC = os.environ.get("TARGET_TOKEN", "")
TOKEN_LIFE = int(os.environ.get("TOKEN_LIFE", "0"))
PAGES = int(os.environ.get("PAGES", "0"))
ACCOUNTS = {"alice": ("alice-pw-123456", "user"), "root": ("root-pw-7654321", "admin")}
sessions: dict[str, list] = {}  # token -> [role, requests left or -1]

HOME = (
    "<html><body><a href='/w/secret/page'>board</a>"
    + "".join(f"<a href='/w/p{i}'>p{i}</a>" for i in range(1, PAGES + 1))
    + "<button onclick=\"location.href='/w/js-only'\">more</button>"
    + "<a href='/logout'>log out</a></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def session(self) -> str | None:
        """The role of a valid session, spending one request of its life."""
        token = ""
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:]
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                token = value
        if STATIC and token == STATIC:
            return "user"
        state = sessions.get(token)
        if state is None:
            return None
        if state[1] == 0:
            del sessions[token]
            return None
        if state[1] > 0:
            state[1] -= 1
        return state[0]

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        if self.path == "/login":
            try:
                data = json.loads(raw)
            except ValueError:
                return self.reply(400, "bad json")
            who, password = data.get("email"), data.get("password")
        elif self.path == "/form-login":
            data = {k: v[0] for k, v in parse_qs(raw).items()}
            who, password = data.get("username"), data.get("password")
        else:
            return self.reply(404, "not found")
        account = ACCOUNTS.get(who or "")
        if account is None or account[0] != password:
            return self.reply(401, "bad credentials")
        token = "sess_" + secrets.token_hex(12)
        sessions[token] = [account[1], TOKEN_LIFE if TOKEN_LIFE else -1]
        print(f"login {who}", flush=True)
        if self.path == "/login":
            return self.reply(200, json.dumps({"authentication": {"token": token}}), "json")
        self.reply(302, "", cookie=f"sid={token}; Path=/; HttpOnly")

    def do_GET(self) -> None:
        if self.path.startswith("/logout"):
            print("LOGOUT REQUESTED", flush=True)
        role = self.session()
        if role is None:
            return self.reply(401, "unauthorized")
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/w/home/")
            self.end_headers()
        elif self.path == "/w/home/":
            self.reply(200, HOME)
        elif self.path == "/w/secret/page":
            self.reply(200, f"<html><body>only with the token ({role})</body></html>")
        elif self.path == "/w/js-only":
            self.reply(200, "<html><body>reached by JavaScript only</body></html>")
        elif self.path.startswith("/w/p"):
            self.reply(200, "<html><body>page</body></html>")
        else:
            self.reply(404, "not found")

    def reply(self, code: int, body: str, kind: str = "html", cookie: str | None = None) -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json" if kind == "json" else "text/html")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
            self.send_header("Location", "/w/home/")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


if STATIC:
    print(f"Open http 127.0.0.1:4242 ?token={STATIC}", flush=True)
HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
