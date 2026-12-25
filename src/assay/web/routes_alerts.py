"""Routes of the Alerts view (alert-panel S4, AD-268): read the alerts the CLI lists, ask "am I
affected?" from the local cache, and move one alert to `seen` or `dismissed`. Same protection as
every route (loopback Host, session cookie, an exact Origin on a write). The web server has no
network role: nothing here fetches, and no route runs `alerts update` (criterion 37); the page only
shows the command. Reads and writes go through the same functions as `assay alerts`."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay.alerts import match, registry, store, views, wall
from assay.config import UsageError
from assay.web.app import WebContext, error, fail

MAX_BODY = 4 * 1024
ID_RE = store.ID_RE


def alert_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    # sync handlers: Starlette runs them in the threadpool (the registry lock may wait)
    def listing(request: Request) -> Response:
        q = request.query_params
        state = q.get("state", "open")
        kind = q.get("type") or None
        project = q.get("project") or None
        if state != "open" and state not in views.STATES:
            return error(400, f"state must be one of: open, {', '.join(views.STATES)}")
        if kind is not None and kind not in match.TYPES:
            return error(400, f"type must be one of: {', '.join(match.TYPES)}")
        if project is not None and not registry.KEY_RE.fullmatch(project):
            return error(400, "project must be a project key from `assay projects list`")
        try:
            data = views.list_payload(state, kind, project, limit=views.LIST_CAP)
        except Exception as exc:  # a damaged store must never be a bare 500 (the type, no path)
            print(f"assay: alerts list failed: {type(exc).__name__}", file=sys.stderr)
            return error(500, "the alerts could not be read; see the server log")
        return JSONResponse({"v": 1, **data})

    def affected(request: Request) -> Response:
        payload = views.affected_payload(request.query_params.get("id", ""))
        if payload is None:
            return error(400, "id must be a CVE, GHSA, MAL or OSV advisory id")
        return JSONResponse({"v": 1, **payload})

    def wall_view(_request: Request) -> Response:
        try:
            data = wall.wall_payload()
        except Exception as exc:  # a damaged store must never be a bare 500 (the type, no path)
            print(f"assay: wall payload failed: {type(exc).__name__}", file=sys.stderr)
            return error(500, "the wall could not be built; see the server log")
        return JSONResponse(data)

    async def read_body(request: Request) -> Any:
        raw = await request.body()
        if len(raw) > MAX_BODY:
            raise UsageError("the body is too large")
        try:
            return json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise UsageError("the body is not valid JSON") from exc

    async def set_state(request: Request) -> Response:
        alert_id = request.path_params["alert_id"]
        if not ID_RE.fullmatch(alert_id):
            return error(400, "not an alert id")
        try:
            body = await read_body(request)
            wanted = body.get("state") if isinstance(body, dict) else None
            if wanted not in ("seen", "dismissed"):
                raise UsageError('state must be "seen" or "dismissed"')
        except UsageError as exc:
            return fail(ctx, 400, exc)
        if store.find(alert_id) is None:
            return error(404, "unknown alert")
        try:
            alert = store.set_state(alert_id, wanted, views.now())
        except UsageError as exc:
            return fail(ctx, 400, exc)
        view = views.alert_view(alert, views.labels(), views.now())
        return JSONResponse({"v": 1, "id": alert_id, "state": view["state"], "alert": view})

    return [
        Route("/api/alerts", listing, methods=["GET"]),
        Route("/api/alerts/affected", affected, methods=["GET"]),
        Route("/api/alerts/wall", wall_view, methods=["GET"]),
        Route("/api/alerts/{alert_id}/state", set_state, methods=["POST"]),
    ]
