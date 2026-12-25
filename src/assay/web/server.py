"""`assay web`: validate the target, bind 127.0.0.1, print the token URL, open the browser, and shut
everything down on Ctrl-C. `WebServer` owns the listening socket, so the port is known before the
app (which checks Host and Origin against it) is built."""

from __future__ import annotations

import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

import uvicorn

from assay.gate import EXIT_USAGE
from assay.report.i18n import check_lang
from assay.runs import runs_dir
from assay.web.app import RouteProvider, WebContext, create_app
from assay.web.deps import WebDeps
from assay.web.security import Auth

HOST = "127.0.0.1"


class WebServer:
    def __init__(
        self,
        repo: Path,
        port: int = 0,
        deps: WebDeps | None = None,
        route_providers: Sequence[RouteProvider] = (),
        lang: str = "en",
    ) -> None:
        self.lang = lang
        self.repo, self.requested_port = repo, port
        self.deps, self.route_providers = deps, route_providers
        self.auth = Auth()
        self.socket: socket.socket | None = None
        self.port = 0
        self.context: WebContext | None = None
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}/?token={self.auth.token}"

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # a restart on the same port must not wait for the old connections to leave TIME_WAIT
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, self.requested_port))  # 127.0.0.1 only; port 0 lets the system pick
            sock.listen(128)
        except OSError:
            sock.close()
            raise
        self.socket, self.port = sock, sock.getsockname()[1]
        app = create_app(
            self.repo, self.port, self.auth, self.deps, self.route_providers, self.lang
        )
        self.context = app.state.web
        config = uvicorn.Config(app, log_level="warning", lifespan="off", ws="none")
        self._server = uvicorn.Server(config)
        server = self._server
        self._thread = threading.Thread(
            target=lambda: server.run(sockets=[sock]), name="assay-web", daemon=True
        )
        self._thread.start()
        for _ in range(200):
            if server.started:
                return
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("the web server did not start")

    def stop(self) -> None:
        """Cancel the running task (and whatever the routes registered), stop uvicorn, close the
        socket."""
        if self.context is not None:
            self.context.shutdown()
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(10)
        if self.socket is not None:
            self.socket.close()
            self.socket = None


def check_target(target: str) -> Path:
    from assay.config import UsageError

    repo = Path(target).expanduser()
    if not repo.is_dir():
        raise UsageError(f"target {target} is not a directory; run `assay scan <repo>` first")
    if not runs_dir(repo).is_dir():
        raise UsageError(
            f"{repo} has no .assay/runs/ yet; generate the first run with `assay scan {target}`"
        )
    return repo.resolve()


def _wait_forever() -> None:
    while True:
        time.sleep(0.5)


def run_web(
    target: str,
    port: int = 0,
    open_browser: bool = True,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    opener: Callable[[str], object] = webbrowser.open,
    wait: Callable[[], None] = _wait_forever,
    deps: WebDeps | None = None,
    route_providers: Sequence[RouteProvider] = (),
    lang: str = "en",
) -> int:
    """Exit 0 after a clean stop, 2 for a usage problem (including an unknown `lang`)."""
    from assay.chat.tempdirs import reap_stale
    from assay.config import UsageError

    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    reap_stale()  # what a killed run left in the system temp folder
    try:
        check_lang(lang)
        repo = check_target(target)
        server = WebServer(repo, port, deps, route_providers, lang)
        server.start()
    except (UsageError, OSError) as exc:
        print(f"assay: error: {exc}", file=stderr)
        return EXIT_USAGE
    try:
        print(f"assay web: {server.url}", file=stdout)
        print("assay web: press Ctrl-C to stop", file=stdout)
        stdout.flush()
        if open_browser:
            opener(server.url)
        try:
            wait()
        except KeyboardInterrupt:
            print("assay web: stopping", file=stderr)
    finally:
        server.stop()
    return 0
