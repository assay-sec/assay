"""The callback receiver's program (oob-canary, AD-335, AD-339), as one constant. It runs as
`python -I -c <SCRIPT>` in the pinned runner image (stdlib only), on the run's internal network,
as `assay-canary:8080`. It is a sink: every request is answered `200` with an empty body, no
request body is ever read, and no route returns what was logged. It prints one JSON line per hit
to stdout and Assay reads that through `docker logs`. It stops recording at 1000 hits and 20 per
path and prints the count it dropped (a line at the first drop, then at most one a second while
the count changes)."""

from __future__ import annotations

SCRIPT = r"""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8080
MAX_HITS = 1000
MAX_PER_PATH = 20
LINE_MAX = 4096
VALUE_MAX = 200
KEEP = ("host", "user-agent", "referer", "content-type", "content-length", "x-forwarded-for",
        "origin")
METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS")


class Recorder:
    def __init__(self, out):
        self.out = out
        self.lock = threading.Lock()
        self.total = 0
        self.per_path = {}
        self.dropped = 0
        self.shown = 0

    def emit(self, obj):
        self.out.write(json.dumps(obj) + "\n")
        self.out.flush()

    def flush_locked(self):
        if self.dropped != self.shown:
            self.shown = self.dropped
            self.emit({"dropped": self.dropped})

    def flush(self):
        with self.lock:
            self.flush_locked()

    def hit(self, ip, method, path, headers):
        record = {"t": time.time(), "ip": ip, "m": method, "p": path[:VALUE_MAX], "h": headers}
        with self.lock:
            key = record["p"]
            if self.total >= MAX_HITS or self.per_path.get(key, 0) >= MAX_PER_PATH:
                self.dropped += 1
                if self.dropped == 1:
                    self.flush_locked()
                return
            self.total += 1
            self.per_path[key] = self.per_path.get(key, 0) + 1
            self.emit(record)


RECORDER = Recorder(sys.stdout)


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(LINE_MAX + 1)
            if len(self.raw_requestline) > LINE_MAX:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.send_error(414)
                self.close_connection = True
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            if self.command not in METHODS:
                self.send_error(501)
                return
            headers = {}
            for name in KEEP:
                value = self.headers.get(name)
                if value is not None:
                    headers[name] = value[:VALUE_MAX]
            RECORDER.hit(self.client_address[0], self.command, self.path, headers)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.close_connection = True
        except Exception:
            self.close_connection = True


def ticker():
    while True:
        time.sleep(1)
        RECORDER.flush()


def main():
    threading.Thread(target=ticker, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
"""
