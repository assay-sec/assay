"""Tiny app for the access probes (access-probes): two accounts, orders owned by one of them, a
JWT session and a CORS switch. Standard library only; started in-process by the tests on
127.0.0.1, never anywhere else. Each switch is a module variable the tests set."""

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PASSWORDS = {"ana": "ana-password-1", "bob": "bob-password-2"}
ORDERS = {"7": "ana", "8": "ana", "9": "bob"}
SECRET = b"fixture-signing-secret"
BOLA = True  # a logged-in user may read any order
PUBLIC = False  # orders need no login at all
JWT_NONE = False  # the server accepts alg none
JWT_SIGNATURE = False  # the server does not check the signature
CORS = "off"  # off, reflect, wildcard, reflect-no-credentials
OBJECT_HIDDEN = False  # an order the first account owned is gone (a restart that lost it)
HITS: list[str] = []
ORIGINS: list[str | None] = []
LOCK = threading.Lock()


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def make_jwt(user):
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps({"sub": user, "iat": 1700000000}).encode())
    sig = hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64(sig)}"


def user_of(token):
    try:
        head_part, body_part, sig_part = token.split(".")
        head = json.loads(unb64(head_part))
        payload = json.loads(unb64(body_part))
    except Exception:
        return None
    alg = head.get("alg")
    if str(alg).lower() == "none":
        return payload["sub"] if JWT_NONE else None
    expect = hmac.new(SECRET, f"{head_part}.{body_part}".encode(), hashlib.sha256).digest()
    if JWT_SIGNATURE or hmac.compare_digest(expect, unb64(sig_part)):
        return payload["sub"]
    return None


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

    def who(self):
        auth = self.headers.get("Authorization", "")
        return user_of(auth.removeprefix("Bearer ").strip()) if auth.startswith("Bearer ") else None

    def cors_headers(self):
        origin = self.headers.get("Origin")
        if CORS == "off" or origin is None:
            return []
        if CORS == "wildcard":
            return [
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ]
        out = [("Access-Control-Allow-Origin", origin)]
        if CORS == "reflect":
            out.append(("Access-Control-Allow-Credentials", "true"))
        return out

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = json.loads(self.rfile.read(n) or b"{}")
        user = data.get("username")
        if self.path == "/login" and PASSWORDS.get(user) == data.get("password"):
            return self.send(200, json.dumps({"token": make_jwt(user)}))
        return self.send(401, json.dumps({"error": "bad credentials"}))

    def do_GET(self):
        parts = urlsplit(self.path)
        HITS.append(self.path)
        who = self.who()
        if parts.path.startswith("/api/orders/"):
            oid = parts.path.rsplit("/", 1)[1]
            if oid not in ORDERS or (OBJECT_HIDDEN and oid == "7"):
                return self.send(404, json.dumps({"error": "not found"}))
            if not PUBLIC and who is None:
                return self.send(401, json.dumps({"error": "login required"}))
            if not PUBLIC and not BOLA and ORDERS[oid] != who:
                return self.send(403, json.dumps({"error": "forbidden"}))
            body = {
                "id": int(oid),
                "owner": ORDERS[oid],
                "items": ["widget", "gadget"],
                "placed": "2026-11-29T10:00:00Z",
            }
            return self.send(200, json.dumps(body))
        ORIGINS.append(self.headers.get("Origin"))
        if parts.path in ("/whoami", "/api/profile") or parts.path.startswith("/open/"):
            if who is None:
                return self.send(401, json.dumps({"error": "login required"}), self.cors_headers())
            body = {"user": who, "email": f"{who}@example.test", "plan": "standard"}
            return self.send(200, json.dumps(body), self.cors_headers())
        return self.send(404, "{}")


def serve(port, host):
    return ThreadingHTTPServer((host, port), Handler)


def reset():
    global BOLA, PUBLIC, JWT_NONE, JWT_SIGNATURE, CORS, OBJECT_HIDDEN
    BOLA, PUBLIC, JWT_NONE, JWT_SIGNATURE, CORS, OBJECT_HIDDEN = (
        True,
        False,
        False,
        False,
        "off",
        False,
    )
    HITS.clear()
    ORIGINS.clear()
