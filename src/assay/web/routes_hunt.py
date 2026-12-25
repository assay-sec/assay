"""Routes of the Hunt view (hunt-view, AD-418 to AD-423): the runs that have a hunt, the header and
task list of one run, and one task's timeline in pages. Read-only; the run id goes through
`resolve_run_folder`, and no path comes from the client. The answer is masked again."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay.redact import mask_secrets_walk
from assay.runs import list_run_folders, read_document, resolve_run, resolve_run_folder
from assay.web import hunt_view
from assay.web.app import WebContext, error


def _document(ctx: WebContext, run_id: str) -> dict[str, Any] | None:
    findings = resolve_run(ctx.repo, run_id)
    if findings is None:
        return None
    try:
        return read_document(findings)
    except Exception:
        return None


def hunt_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    def folder_of(request: Request) -> Path | None:
        return resolve_run_folder(ctx.repo, request.path_params["run"])

    def reply(data: Any) -> Response:
        return JSONResponse(mask_secrets_walk(data))

    def hunt_runs(request: Request) -> Response:
        ids = [f.name for f in list_run_folders(ctx.repo) if hunt_view.hunt_dir_of(f) is not None]
        return reply({"runs": [{"id": i} for i in ids], "default": ids[0] if ids else None})

    def hunt_run(request: Request) -> Response:
        folder = folder_of(request)
        if folder is None:
            return error(404, "unknown run")
        data = hunt_view.build_run(folder, _document(ctx, folder.name))
        if data is None:
            return error(404, "this run has no hunt")
        return reply({"run": folder.name, **data})

    def timeline(request: Request) -> Response:
        folder = folder_of(request)
        if folder is None:
            return error(404, "unknown run")
        task = request.path_params["task"]
        if not hunt_view.TASK_ID_RE.fullmatch(task):
            return error(404, "unknown task")
        try:
            start = int(request.query_params.get("from", "0"))
            limit = int(request.query_params.get("limit", str(hunt_view.PAGE_DEFAULT)))
        except ValueError:
            return error(422, "from and limit are integers")
        data = hunt_view.build_timeline(folder, task, _document(ctx, folder.name), start, limit)
        if data is None:
            return error(404, "this run has no hunt")
        return reply(data)

    return [
        Route("/api/hunt/runs", hunt_runs),
        Route("/api/runs/{run}/hunt", hunt_run),
        Route("/api/runs/{run}/hunt/tasks/{task}/timeline", timeline),
    ]
