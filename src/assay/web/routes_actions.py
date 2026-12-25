"""Routes of S2: new scan, triage, fix guide, the task event stream and the notes. They call the
same functions as the CLI (`assay.web.actions`, `assay.notes`)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay.config import UsageError
from assay.notes import load_notes, notes_path, set_note
from assay.report.i18n import LANGS
from assay.runs import resolve_run
from assay.web.actions import (
    fix_guide_task,
    parse_scan_request,
    precheck_hunt,
    scan_task,
    triage_task,
)
from assay.web.app import WebContext, error, fail, json_body
from assay.web.tasks import Busy, sse_response


def action_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    def start(kind: str, fn: Callable[..., int]) -> Response:
        try:
            task = ctx.tasks.start(kind, fn)
        except Busy as busy:
            return error(409, f"a {kind} cannot start: a task is running", task_id=busy.task_id)
        return JSONResponse({"id": task.id, "kind": kind}, status_code=202)

    async def post_scan(request: Request) -> Response:
        try:
            req = parse_scan_request(await json_body(request))
        except UsageError as exc:
            return fail(ctx, 422, exc)
        return start("scan", scan_task(ctx.repo, req, ctx.deps))

    def action(kind: str) -> Callable[[Request], Any]:
        async def post_action(request: Request) -> Response:
            findings = resolve_run(ctx.repo, request.path_params["run"])
            if findings is None:
                return error(404, "unknown run")
            try:
                body = await json_body(request) or {}
                lang = body.get("lang", "en") if isinstance(body, dict) else "en"
                if lang not in LANGS:
                    raise UsageError(f"lang must be one of: {', '.join(LANGS)}")
                precheck_hunt(kind, ctx.repo, ctx.deps)
            except UsageError as exc:
                return fail(ctx, 422, exc)
            if kind == "triage":
                fn = triage_task(ctx.repo, findings, ctx.deps)
            else:
                fn = fix_guide_task(ctx.repo, findings, lang, ctx.deps)
            return start(kind, fn)

        return post_action

    async def events(request: Request) -> Response:
        task = ctx.tasks.get(request.path_params["id"])
        if task is None:
            return error(404, "unknown task")
        return sse_response(task, ctx.tasks)

    async def get_notes(request: Request) -> Response:
        return JSONResponse(load_notes(notes_path(ctx.repo)))

    async def put_note(request: Request) -> Response:
        try:
            body = await json_body(request)
            if not isinstance(body, dict):
                raise UsageError("the body must be a JSON object")
            note = set_note(
                ctx.repo,
                request.path_params["finding_id"],
                str(body.get("status", "")),
                str(body.get("text", "")),
            )
        except UsageError as exc:
            return fail(ctx, 422, exc)
        return JSONResponse(note)

    return [
        Route("/api/scans", post_scan, methods=["POST"]),
        Route("/api/scans/{id}/events", events),
        Route("/api/runs/{run}/triage", action("triage"), methods=["POST"]),
        Route("/api/runs/{run}/fix-guide", action("fix-guide"), methods=["POST"]),
        Route("/api/notes", get_notes),
        Route("/api/notes/{finding_id}", put_note, methods=["PUT"]),
    ]
