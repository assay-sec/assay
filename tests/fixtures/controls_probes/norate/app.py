"""Tiny vulnerable app for the app-controls probes (S3b): MODE = 'norate'.

Login with NO rate limit: every wrong password is a 401, forever.
Standard library only. Never run it outside a test."""

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

MODE = "norate"
USERS: dict[str, str] = {}
SESSIONS: set[str] = set()
FAILS: list[float] = []
LOCK = threading.Lock()
MIN_LEN = 0  # shortest password /register accepts (0: any)
LIMIT_AFTER = 0  # login attempts allowed before the limiter answers (0: never limits)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def send(self, status, body="", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def fields(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("application/json"):
            try:
                return json.loads(raw)
            except ValueError:
                return None
        if ctype.startswith("application/x-www-form-urlencoded"):
            return {k: v[0] for k, v in parse_qs(raw).items()}
        return None

    def do_GET(self):
        if self.path == "/":
            self.send(200, '{"ok":true}')
        elif self.path == "/me":
            cookie = self.headers.get("Cookie", "")
            if cookie.startswith("sid=") and cookie[4:] in SESSIONS:
                self.send(200, '{"user":"x"}')
            else:
                self.send(401, '{"error":"login required"}')
        else:
            self.send(404, '{"error":"not found"}')

    def do_POST(self):
        if self.path == "/logout":
            cookie = self.headers.get("Cookie", "")
            SESSIONS.discard(cookie[4:])
            return self.send(200, '{"ok":true}')
        body = self.fields()
        if self.path not in ("/login", "/register"):
            return self.send(404, '{"error":"not found"}')
        if not isinstance(body, dict) or "username" not in body:
            return self.send(415 if body is None else 400, '{"error":"bad request"}')
        user, password = str(body["username"]), str(body.get("password", ""))
        if self.path == "/register":
            if MIN_LEN and len(password) < MIN_LEN:
                return self.send(400, '{"error":"password too short"}')
            USERS[user] = password
            return self.send(201, '{"id":1,"created":true}')
        return self.login(user, password)

    def login(self, user, password):
        with LOCK:
            now = time.monotonic()
            FAILS[:] = [t for t in FAILS if now - t < 60]
            FAILS.append(now)
            count = len(FAILS)
        if LIMIT_AFTER and count > LIMIT_AFTER:
            if MODE == "lockout":
                return self.send(
                    403,
                    '{"error":"Conta bloqueada, muitas tentativas"}',
                    [("Retry-After", "60")],
                )
            return self.send(429, '{"error":"slow down"}')
        if USERS.get(user) == password:
            sid = os.urandom(8).hex()
            SESSIONS.add(sid)
            return self.send(200, '{"ok":true}', [("Set-Cookie", f"sid={sid}; Path=/")])
        return self.send(401, '{"error":"invalid credentials"}')


def serve(port=8080, host="0.0.0.0"):
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    serve().serve_forever()
