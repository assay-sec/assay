"""The dashboard's ASGI app (door 1). `create_app` is the one assembly: the test client and
`assay.web.server.WebServer` both build the app here, so the Host/Origin/token rules and the
headers cannot differ between them. Chat and session routes plug in through `route_providers`."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay.config import UsageError
from assay.insight import (
    MAX_RUNS,
    UnknownFinding,
    build_evidence_detail,
    build_finding_detail,
    build_history,
    build_overview,
    build_trends,
)
from assay.insight.finding import history_of
from assay.noise_labels import labels_of
from assay.notes import load_notes, notes_path
from assay.report.data import build_report_data, load_findings, make_redactor
from assay.report.i18n import LANGS
from assay.report.render import JS_MODULE
from assay.report.run import read_guides
from assay.runs import diff_files, list_runs, resolve_run
from assay.web.deps import WebDeps
from assay.web.i18n import ui_strings
from assay.web.security import Auth, SecurityMiddleware
from assay.web.tasks import TaskManager

STATIC = Path(__file__).parent / "static"
REPORT_ASSETS = Path(__file__).parent.parent / "report" / "assets"
# the only files served under /static/, with their media type
STATIC_FILES = {
    "dashboard.js": (STATIC / "dashboard.js", "text/javascript"),
    "chat.js": (STATIC / "chat.js", "text/javascript"),
    "chat-empty.js": (STATIC / "chat-empty.js", "text/javascript"),
    "layout.js": (STATIC / "layout.js", "text/javascript"),
    "markdown.js": (STATIC / "markdown.js", "text/javascript"),
    "official-link.js": (STATIC / "official-link.js", "text/javascript"),
    "format.js": (STATIC / "format.js", "text/javascript"),
    "i18n.js": (STATIC / "i18n.js", "text/javascript"),
    "theme.js": (STATIC / "theme.js", "text/javascript"),
    "router.js": (STATIC / "router.js", "text/javascript"),
    "icons.js": (STATIC / "icons.js", "text/javascript"),
    "charts.js": (STATIC / "charts.js", "text/javascript"),
    "chart-geometry.js": (STATIC / "chart-geometry.js", "text/javascript"),
    "table-model.js": (STATIC / "table-model.js", "text/javascript"),
    "table-view.js": (STATIC / "table-view.js", "text/javascript"),
    "saved-filters.js": (STATIC / "saved-filters.js", "text/javascript"),
    "palette-model.js": (STATIC / "palette-model.js", "text/javascript"),
    "overview.js": (STATIC / "overview.js", "text/javascript"),
    "console.js": (STATIC / "console.js", "text/javascript"),
    "console-model.js": (STATIC / "console-model.js", "text/javascript"),
    "investigate-view.js": (STATIC / "investigate-view.js", "text/javascript"),
    "finding-tabs.js": (STATIC / "finding-tabs.js", "text/javascript"),
    "finding-details.js": (STATIC / "finding-details.js", "text/javascript"),
    "finding-details-model.js": (STATIC / "finding-details-model.js", "text/javascript"),
    "state-label.js": (STATIC / "state-label.js", "text/javascript"),
    "code-lookup-model.js": (STATIC / "code-lookup-model.js", "text/javascript"),
    "findings-model.js": (STATIC / "findings-model.js", "text/javascript"),
    "findings-preview.js": (STATIC / "findings-preview.js", "text/javascript"),
    "overview-panels.js": (STATIC / "overview-panels.js", "text/javascript"),
    "enterprise.css": (STATIC / "enterprise.css", "text/css"),
    "overview-model.js": (STATIC / "overview-model.js", "text/javascript"),
    "suppress-model.js": (STATIC / "suppress-model.js", "text/javascript"),
    "suppress-dialog.js": (STATIC / "suppress-dialog.js", "text/javascript"),
    "findings.js": (STATIC / "findings.js", "text/javascript"),
    "finding-page.js": (STATIC / "finding-page.js", "text/javascript"),
    "finding-model.js": (STATIC / "finding-model.js", "text/javascript"),
    "evidence-model.js": (STATIC / "evidence-model.js", "text/javascript"),
    "evidence-card.js": (STATIC / "evidence-card.js", "text/javascript"),
    "attackmap-model.js": (STATIC / "attackmap-model.js", "text/javascript"),
    "attackmap-view.js": (STATIC / "attackmap-view.js", "text/javascript"),
    "attackmap-card.js": (STATIC / "attackmap-card.js", "text/javascript"),
    "shell.js": (STATIC / "shell.js", "text/javascript"),
    "shell-model.js": (STATIC / "shell-model.js", "text/javascript"),
    "palette.js": (STATIC / "palette.js", "text/javascript"),
    "runs-view.js": (STATIC / "runs-view.js", "text/javascript"),
    "history-view.js": (STATIC / "history-view.js", "text/javascript"),
    "history-model.js": (STATIC / "history-model.js", "text/javascript"),
    "dom.js": (STATIC / "dom.js", "text/javascript"),
    "logs-model.js": (STATIC / "logs-model.js", "text/javascript"),
    "log-viewer.js": (STATIC / "log-viewer.js", "text/javascript"),
    "logs-view.js": (STATIC / "logs-view.js", "text/javascript"),
    "live-model.js": (STATIC / "live-model.js", "text/javascript"),
    "live-view.js": (STATIC / "live-view.js", "text/javascript"),
    "hunter-lane.js": (STATIC / "hunter-lane.js", "text/javascript"),
    "hunt-model.js": (STATIC / "hunt-model.js", "text/javascript"),
    "hunt-view.js": (STATIC / "hunt-view.js", "text/javascript"),
    "fixes-view.js": (STATIC / "fixes-view.js", "text/javascript"),
    "hunt.css": (STATIC / "hunt.css", "text/css"),
    "hunter-model.js": (STATIC / "hunter-model.js", "text/javascript"),
    "alerts-view.js": (STATIC / "alerts-view.js", "text/javascript"),
    "alerts-model.js": (STATIC / "alerts-model.js", "text/javascript"),
    "wall-view.js": (STATIC / "wall-view.js", "text/javascript"),
    "wall-model.js": (STATIC / "wall-model.js", "text/javascript"),
    "wall.css": (STATIC / "wall.css", "text/css"),
    "logs.css": (STATIC / "logs.css", "text/css"),
    "alerts.css": (STATIC / "alerts.css", "text/css"),
    "tokens.css": (STATIC / "tokens.css", "text/css"),
    "app.css": (STATIC / "app.css", "text/css"),
    "dashboard.css": (STATIC / "dashboard.css", "text/css"),
    "views.css": (STATIC / "views.css", "text/css"),
    "table.css": (STATIC / "table.css", "text/css"),
    "finding.css": (STATIC / "finding.css", "text/css"),
    "report.css": (REPORT_ASSETS / "report.css", "text/css"),
}


# the fonts of the dashboard (OFL-1.1, each with its licence): the only binary files served
FONT_FILES = {
    "Geist-Variable.woff2": "font/woff2",
    "Inter-Variable.woff2": "font/woff2",
    "JetBrainsMono-Regular.woff2": "font/woff2",
    "JetBrainsMono-Medium.woff2": "font/woff2",
    "JetBrainsMono-SemiBold.woff2": "font/woff2",
    "Geist-OFL.txt": "text/plain; charset=utf-8",
    "Inter-OFL.txt": "text/plain; charset=utf-8",
    "JetBrainsMono-OFL.txt": "text/plain; charset=utf-8",
}


@dataclass
class WebContext:
    """State shared by every route (and by the chat routes of batch 2)."""

    repo: Path
    port: int
    auth: Auth
    tasks: TaskManager = field(default_factory=TaskManager)
    lang: str = "en"  # `assay web --lang`: the language of the page and of what it asks for
    deps: WebDeps = field(default_factory=WebDeps)
    shutdown_hooks: list[Callable[[], None]] = field(default_factory=list)

    def shutdown(self) -> None:
        for hook in self.shutdown_hooks:
            with contextlib.suppress(Exception):  # one failing hook must not block the others
                hook()
        self.tasks.cancel_all()


RouteProvider = Callable[[WebContext], Sequence[BaseRoute]]


def error(status: int, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": message, **extra}, status_code=status)


def scrub_paths(message: str, repo: Path) -> str:
    """No absolute host path leaves in an error body: the target becomes `.` (paths inside it are
    relative to it) and the home folder `~`."""
    root = str(repo)
    message = message.replace(root + "/", "").replace(root, ".")
    home = str(Path.home())
    if home not in ("", "/"):
        message = message.replace(home + "/", "~/").replace(home, "~")
    return message


def fail(ctx: WebContext, status: int, exc: Exception) -> JSONResponse:
    """An error response for `exc` with every absolute path of the host removed."""
    return error(status, scrub_paths(str(exc), ctx.repo))


async def json_body(request: Request) -> Any:
    """The JSON body, None when empty; UsageError (HTTP 422) when it is not valid JSON."""
    raw = await request.body()
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise UsageError("the body is not valid JSON") from exc


def create_app(
    repo: Path,
    port: int,
    auth: Auth,
    deps: WebDeps | None = None,
    route_providers: Sequence[RouteProvider] = (),
    lang: str = "en",
) -> Starlette:
    ctx = WebContext(repo=repo.resolve(), port=port, auth=auth, deps=deps or WebDeps(), lang=lang)

    async def index(request: Request) -> Response:
        return Response((STATIC / "index.html").read_text(encoding="utf-8"), media_type="text/html")

    async def favicon(request: Request) -> Response:
        return Response(status_code=204)

    async def static(request: Request) -> Response:
        name = request.path_params["name"]
        if name == "report-view.js":  # door 5: the very module the report embeds
            return Response(JS_MODULE, media_type="text/javascript")
        entry = STATIC_FILES.get(name)
        if entry is None:
            return error(404, "not found")
        return Response(entry[0].read_text(encoding="utf-8"), media_type=entry[1])

    async def font(request: Request) -> Response:
        name = request.path_params["name"]
        kind = FONT_FILES.get(name)
        if kind is None:
            return error(404, "not found")
        return Response((STATIC / "fonts" / name).read_bytes(), media_type=kind)

    async def ui(request: Request) -> Response:
        return JSONResponse({"lang": ctx.lang, "strings": ui_strings(ctx.lang)})

    async def runs(request: Request) -> Response:
        return JSONResponse({"target": str(ctx.repo), "runs": list_runs(ctx.repo)})

    async def run_view(request: Request) -> Response:
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        lang = request.query_params.get("lang", ctx.lang)
        if lang not in LANGS:
            return error(422, f"lang must be one of: {', '.join(LANGS)}")
        try:
            document = load_findings(findings)
        except UsageError as exc:
            return fail(ctx, 422, exc)
        guides, guide_errors = read_guides(findings.parent)
        data = build_report_data(
            document,
            findings,
            lang,
            guides=guides,
            guide_errors=guide_errors,
            redactor=make_redactor(),
            notes=load_notes(notes_path(ctx.repo)),
            labels=labels_of(ctx.repo),
            include_evidence=False,
        )
        return JSONResponse({"id": findings.parent.name, "data": data})

    async def trends(request: Request) -> Response:
        raw = request.query_params.get("limit", str(MAX_RUNS))
        try:
            limit = int(raw)
        except ValueError:
            limit = 0
        if not 1 <= limit <= MAX_RUNS:
            return error(422, f"limit must be an integer between 1 and {MAX_RUNS}")
        return JSONResponse(build_trends(ctx.repo, limit))

    def history(request: Request) -> Response:  # sync: Starlette runs it in the threadpool
        raw = request.query_params.get("limit", str(MAX_RUNS))
        try:
            limit = int(raw)
        except ValueError:
            limit = 0
        if not 1 <= limit <= MAX_RUNS:
            return error(422, f"limit must be an integer between 1 and {MAX_RUNS}")
        return JSONResponse(build_history(ctx.repo, limit))

    async def overview(request: Request) -> Response:
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        try:
            return JSONResponse(build_overview(ctx.repo, findings))
        except UsageError as exc:
            return fail(ctx, 422, exc)

    async def finding_detail(request: Request) -> Response:
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        try:
            wanted = request.path_params["finding_id"]
            return JSONResponse(build_finding_detail(ctx.repo, findings, wanted, make_redactor()))
        except UnknownFinding:
            seen = [r for r in history_of(ctx.repo, wanted) if r["present"]]
            return error(404, "unknown finding", **({"history": seen} if seen else {}))
        except UsageError as exc:
            return fail(ctx, 422, exc)

    async def finding_evidence(request: Request) -> Response:
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        full = request.query_params.get("full") == "1"
        try:
            wanted = request.path_params["finding_id"]
            every = request.query_params.get("steps") == "all"
            return JSONResponse(
                build_evidence_detail(findings, wanted, make_redactor(), full=full, all_steps=every)
            )
        except UnknownFinding:
            return error(404, "unknown finding")
        except UsageError as exc:
            return fail(ctx, 422, exc)

    async def run_diff(request: Request) -> Response:
        current = resolve_run(ctx.repo, request.path_params["run"])
        base = resolve_run(ctx.repo, request.path_params["other"])
        if current is None or base is None:
            return error(404, "unknown run")
        try:
            return JSONResponse(diff_files(base, current))
        except UsageError as exc:
            return fail(ctx, 422, exc)

    routes: list[BaseRoute] = [
        Route("/", index),
        Route("/favicon.ico", favicon),
        Route("/static/fonts/{name}", font),
        Route("/static/{name}", static),
        Route("/api/ui", ui),
        Route("/api/runs", runs),
        Route("/api/trends", trends),
        Route("/api/history", history),
        Route("/api/runs/{run}", run_view),
        Route("/api/runs/{run}/overview", overview),
        Route("/api/runs/{run}/findings/{finding_id}", finding_detail),
        Route("/api/runs/{run}/findings/{finding_id}/evidence", finding_evidence),
        Route("/api/runs/{run}/diff/{other}", run_diff),
    ]
    from assay.web.routes_actions import action_routes  # S2; imports this module
    from assay.web.routes_alerts import alert_routes  # alert-panel S4; imports this module
    from assay.web.routes_attackmap import attackmap_routes  # attack-map S2; imports this module
    from assay.web.routes_chat import chat_routes  # S3-S5; imports this module
    from assay.web.routes_fixes import fixes_routes  # osv-native S3; imports this module
    from assay.web.routes_hunt import hunt_routes  # hunt-view; imports this module
    from assay.web.routes_logs import log_routes  # live-logs; imports this module
    from assay.web.routes_noise import noise_routes  # noise labels S3; imports this module
    from assay.web.routes_suppress import suppress_routes  # suppressions S4; imports this module

    for provider in (
        action_routes,
        chat_routes,
        log_routes,
        hunt_routes,
        fixes_routes,
        attackmap_routes,
        suppress_routes,
        noise_routes,
        alert_routes,
        *route_providers,
    ):
        routes.extend(provider(ctx))
    app = Starlette(routes=routes)
    app.state.web = ctx
    app.add_middleware(SecurityMiddleware, auth=auth, port=port)
    return app
