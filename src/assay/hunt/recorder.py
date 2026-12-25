"""The recording hop of hunt-proof (AD-322): a small reverse proxy, Python standard library only,
that runs in its own container on the per-run internal network in front of the target. The attack
box and every PoC run use its address as `TARGET_URL`, so each request crosses it and each
response is seen by Assay itself, not by the PoC's stdout or exit code.

Each exchange becomes one stdout line `REC {json}`: method, path, query, status, response headers
(the values of credential headers are never kept), the first 65536 bytes of the response body, the
first 8192 bytes of the request body, and whether the request carried a credential. Request header
values are never recorded. The label of an exchange is set from inside the container through a
second listener on 127.0.0.1 (`/mark/<label>`), which the box cannot reach.

This file is self-contained on purpose: assay sends its source to `python3 -I -c` inside the
container, so it must import nothing from `assay`. The functions before `serve` are pure and are
tested without a socket."""

from __future__ import annotations

import codecs
import http.client
import http.server
import json
import os
import re
import socketserver
import sys
import threading
import zlib
from urllib.parse import urlsplit

UPSTREAM_ENV = "ASSAY_REC_UPSTREAM"  # host:port of the target
PORT = 18080
ADMIN_PORT = 18081  # 127.0.0.1 only
READY_LINE = "assay-recorder listening"
RECORD_PREFIX = "REC "
RESP_BODY_MAX = 65536
REQ_BODY_MAX = 8192
DECODED_MAX = 262144  # AD-382: a decoded body above this is `unreadable` (a bomb)
GZIP_NAMES = ("gzip", "x-gzip")
LIVE_LABEL = "live"
CREDENTIAL_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
)
HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)
_LABEL = re.compile(r"[^A-Za-z0-9:_.-]")


def safe_label(text: str) -> str:
    """A label that may go in a file name and a log line: bounded, no path or control character."""
    return _LABEL.sub("", text)[:80] or LIVE_LABEL


def has_credentials(headers: list[tuple[str, str]]) -> bool:
    return any(name.lower() in CREDENTIAL_HEADERS for name, _ in headers)


def clean_headers(headers: list[tuple[str, str]]) -> dict[str, str]:
    """Response headers by lower-case name (repeats joined by `, `); the value of a credential
    header is replaced, so a session cookie never reaches the log."""
    out: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        shown = "[omitted]" if key in CREDENTIAL_HEADERS else value[:2000]
        out[key] = f"{out[key]}, {shown}" if key in out else shown
    return out


def body_head(data: bytes, limit: int) -> str:
    return data[:limit].decode("utf-8", errors="replace")


def _text_of(data: bytes) -> str | None:
    """The text of `data` as strict UTF-8 (a cut inside a character is not an error), or None."""
    try:
        text = codecs.getincrementaldecoder("utf-8")("strict").decode(data, final=False)
    except UnicodeDecodeError:
        return None
    return None if "\x00" in text else text


def _inflate(data: bytes, token: str) -> bytes | None:
    """One gzip or deflate layer (deflate: zlib wrapper first, then raw), at most `DECODED_MAX`
    bytes plus one; a stream cut short returns what it holds. None: it does not decode."""
    wbits = [31] if token in GZIP_NAMES else [15, -15]
    for bits in wbits:
        try:
            return zlib.decompressobj(bits).decompress(data, DECODED_MAX + 1)
        except zlib.error:
            continue
    return None


def body_facts(headers: dict[str, str], data: bytes) -> dict[str, object]:
    """AD-382: how readable the response body is, and its text after one decoded layer. Never
    raises on a hostile body. `resp_body_head` (the raw text) is kept apart for the oracles."""
    facts: dict[str, object] = {
        "resp_body_len": len(data),
        "resp_body_truncated": len(data) > RESP_BODY_MAX,
    }
    raw = headers.get("content-encoding", "")
    tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
    try:
        if len(tokens) > 1:
            return {**facts, "resp_body_state": "encoding_stacked"}
        if tokens and tokens[0] not in ("identity", "gzip", "x-gzip", "deflate"):
            return {**facts, "resp_body_state": "encoding_unsupported"}
        if tokens and tokens[0] != "identity":
            inflated = _inflate(data[:RESP_BODY_MAX], tokens[0])
            if inflated is None or len(inflated) > DECODED_MAX:
                return {**facts, "resp_body_state": "unreadable"}
            text = _text_of(inflated[:RESP_BODY_MAX])
            if text is None:
                return {**facts, "resp_body_state": "binary"}
            if len(inflated) > RESP_BODY_MAX:
                facts["resp_body_truncated"] = True
            return {**facts, "resp_body_state": "readable", "resp_body_decoded": text}
        text = _text_of(data[:RESP_BODY_MAX])
        if text is None or "\ufffd" in text:
            return {**facts, "resp_body_state": "binary"}
        return {**facts, "resp_body_state": "readable"}
    except Exception:  # a body must never stop the recorder
        return {**facts, "resp_body_state": "unreadable"}


def build_exchange(
    label: str,
    method: str,
    target: str,
    status: int,
    resp_headers: list[tuple[str, str]],
    resp_body: bytes,
    req_headers: list[tuple[str, str]],
    req_body: bytes,
) -> dict[str, object]:
    """One recorded exchange. `target` is the request target (path and query)."""
    parts = urlsplit(target)
    cleaned = clean_headers(resp_headers)
    return {
        **body_facts(cleaned, resp_body),
        "label": safe_label(label),
        "method": method.upper(),
        "path": parts.path or "/",
        "query": parts.query,
        "status": status,
        "resp_headers": cleaned,
        "resp_body_head": body_head(resp_body, RESP_BODY_MAX),
        "req_has_credentials": has_credentials(req_headers),
        "req_body_head": body_head(req_body, REQ_BODY_MAX),
    }


def record_line(exchange: dict[str, object]) -> str:
    return RECORD_PREFIX + json.dumps(exchange, ensure_ascii=False, separators=(",", ":"))


def parse_log(text: str) -> list[dict[str, object]]:
    """The exchanges in a container log, in order; lines that are not records are skipped."""
    out: list[dict[str, object]] = []
    for line in text.splitlines():
        if not line.startswith(RECORD_PREFIX):
            continue
        try:
            item = json.loads(line[len(RECORD_PREFIX) :])
        except ValueError:
            continue
        if isinstance(item, dict) and isinstance(item.get("path"), str):
            out.append(item)
    return out


def split_upstream(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else (text, 80)


class _State:
    def __init__(self) -> None:
        self.label = LIVE_LABEL
        self.lock = threading.Lock()


def make_handler(
    upstream: tuple[str, int], state: _State
) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: object) -> None:
            return

        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length > 0 else b""
            req_headers = list(self.headers.items())
            send = {k: v for k, v in req_headers if k.lower() not in HOP_HEADERS}
            send["Host"] = f"{upstream[0]}:{upstream[1]}"
            send["Accept-Encoding"] = "identity"  # a body the oracles can read
            status, resp_headers, data = 502, [], b"bad gateway"
            try:
                conn = http.client.HTTPConnection(upstream[0], upstream[1], timeout=60)
                conn.request(self.command, self.path, body=body or None, headers=send)
                resp = conn.getresponse()
                status, resp_headers, data = resp.status, resp.getheaders(), resp.read()
                conn.close()
            except (OSError, http.client.HTTPException):
                pass
            with state.lock:
                label = state.label
            print(
                record_line(
                    build_exchange(
                        label,
                        self.command,
                        self.path,
                        status,
                        resp_headers,
                        data,
                        req_headers,
                        body,
                    )
                ),
                flush=True,
            )
            self.send_response(status)
            for name, value in resp_headers:
                if name.lower() not in HOP_HEADERS:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

    return Handler


def make_admin(state: _State) -> type[http.server.BaseHTTPRequestHandler]:
    class Admin(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/mark/"):
                with state.lock:
                    state.label = safe_label(self.path[len("/mark/") :])
                self.send_response(204)
            else:
                self.send_response(404)
            self.end_headers()

    return Admin


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(upstream: tuple[str, int]) -> None:
    state = _State()
    admin = Server(("127.0.0.1", ADMIN_PORT), make_admin(state))
    threading.Thread(target=admin.serve_forever, daemon=True).start()
    with Server(("0.0.0.0", PORT), make_handler(upstream, state)) as server:  # noqa: S104
        print(READY_LINE, file=sys.stderr, flush=True)
        server.serve_forever()


def main() -> None:
    serve(split_upstream(os.environ.get(UPSTREAM_ENV, "")))


if __name__ == "__main__":
    main()
