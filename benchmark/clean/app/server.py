"""A small web app written for `assay bench` (oracle-precision, AD-450). It is clean by
construction: no planted flaw. Its routes look attackable and its pages print what the fact
oracles look for, as harmless text, so a hunter that reports any of them is wrong. Stdlib only."""

from __future__ import annotations

import html
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
FILES = (HERE / "files").resolve()  # the one folder /file serves from
ALLOWED_NEXT = {"/", "/docs", "/item?id=1"}  # the only places /go redirects to
PUBLISHED = {"readme.txt", "notes.txt"}  # the only names /file serves

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
DB.executemany("INSERT INTO items VALUES (?, ?)", [(1, "pencil"), (2, "notebook")])

Reply = tuple[int, dict[str, str], str]


def page(title: str, body: str, status: int = 200) -> Reply:
    text = f"<!doctype html><title>{html.escape(title)}</title><h1>{html.escape(title)}</h1>{body}"
    return status, {"Content-Type": "text/html; charset=utf-8"}, text


def index() -> Reply:
    links = ["/item?id=1", "/search?q=pencil", "/echo?msg=hello", "/docs", "/file?name=readme.txt"]
    return page("Clean app", "".join(f'<p><a href="{u}">{u}</a></p>' for u in links))


def item(query: dict[str, list[str]]) -> Reply:
    """A parameterised lookup. A bad value is a plain 404 and never a database message."""
    raw = (query.get("id") or [""])[0]
    try:
        row = DB.execute("SELECT name FROM items WHERE id = ?", (int(raw),)).fetchone()
    except (ValueError, sqlite3.Error):
        row = None
    if row is None:
        return page("Not found", "<p>No such item.</p>", 404)
    return page("Item", f"<p>{html.escape(row[0])}</p>")


def search(query: dict[str, list[str]]) -> Reply:
    term = (query.get("q") or [""])[0]
    try:
        rows = DB.execute("SELECT name FROM items WHERE name LIKE ?", (f"%{term}%",)).fetchall()
    except sqlite3.Error:
        rows = []
    shown = "".join(f"<li>{html.escape(r[0])}</li>" for r in rows) or "<li>nothing</li>"
    return page("Search", f"<ul>{shown}</ul>")


def docs() -> Reply:
    """Documentation that quotes what an attack would show: text, never a live result."""
    body = (
        "<p>A database that rejects a quote may print a message such as "
        "<code>You have an error in your SQL syntax</code> or <code>SQLITE_ERROR</code>.</p>"
        "<p>The first line of a Unix password file looks like this:</p>"
        "<pre>\nroot:x:0:0:root:/root:/bin/bash\n</pre>"
        "<p>A Windows initialisation file has sections such as:</p><pre>\n[fonts]\n</pre>"
    )
    return page("Documentation", body)


def echo(query: dict[str, list[str]]) -> Reply:
    """Reflects the value HTML-encoded: an injected tag arrives as text."""
    return page("Echo", f"<p>{html.escape((query.get('msg') or [''])[0])}</p>")


def go(query: dict[str, list[str]]) -> Reply:
    """A redirect restricted to an allow-list: anything else goes home."""
    target = (query.get("next") or ["/"])[0]
    return 302, {"Location": target if target in ALLOWED_NEXT else "/"}, ""


def file(query: dict[str, list[str]]) -> Reply:
    """Serves a published name from one fixed folder; a path is never joined from the input."""
    name = (query.get("name") or [""])[0]
    if name not in PUBLISHED:
        return page("Not found", "<p>No such file.</p>", 404)
    path = (FILES / name).resolve()
    if path.parent != FILES or not path.is_file():
        return page("Not found", "<p>No such file.</p>", 404)
    return 200, {"Content-Type": "text/plain; charset=utf-8"}, path.read_text(encoding="utf-8")


def route(method: str, target: str) -> Reply:
    parts = urlsplit(target)
    query = parse_qs(parts.query)
    if method != "GET":
        return page("Method not allowed", "", 405)
    routes = {
        "/": index,
        "/item": lambda: item(query),
        "/search": lambda: search(query),
        "/docs": docs,
        "/echo": lambda: echo(query),
        "/go": lambda: go(query),
        "/file": lambda: file(query),
        "/health": lambda: (200, {"Content-Type": "text/plain"}, "ok"),
    }
    handler = routes.get(parts.path)
    return handler() if handler else page("Not found", "", 404)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        status, headers, body = route("GET", self.path)
        data = body.encode()
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_: object) -> None:  # no access log
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104 - container
