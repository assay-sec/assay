"""Deliberately vulnerable trial app. Never deploy it."""

import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# made-up value for the secret scanners, not a credential of any service
API_TOKEN = "ghp_TrialAppMadeUpToken0123456789abcdefAB"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
DB.executemany("INSERT INTO items (name) VALUES (?)", [("apple",), ("banana",), ("test item",)])
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
DB.execute("INSERT INTO users (name, secret) VALUES ('admin', 'not-a-real-secret')")


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, ctype="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)  # no CSP, X-Frame-Options or nosniff on purpose
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/":
            self._send(
                "<html><body><h1>Trial app</h1>"
                '<a href="/search?q=test">search</a> <a href="/hello?name=world">hello</a>'
                "</body></html>"
            )
        elif url.path == "/search":
            q = query.get("q", [""])[0]
            try:  # SQL injection: the parameter is concatenated into the statement
                rows = DB.execute(
                    "SELECT id, name FROM items WHERE name LIKE '%" + q + "%'"
                ).fetchall()
            except sqlite3.Error as exc:
                self._send(f"<p>SQL error: {exc}</p>", 500)
                return
            self._send(
                "<html><body>" + "".join(f"<li>{r[1]}</li>" for r in rows) + "</body></html>"
            )
        elif url.path == "/hello":
            name = query.get("name", [""])[0]
            self._send(f"<html><body>Hello {name}</body></html>")  # reflected XSS
        elif url.path == "/robots.txt":
            self._send("User-agent: *\nAllow: /\n", ctype="text/plain")
        else:
            self._send("not found", 404, "text/plain")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
