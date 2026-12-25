"""Routes of the suppressions dashboard (suppressions S4, AD-108): list, create and remove, for the
owner of the machine only. They are the third place that may write a suppression (after
`assay.suppress` and `assay.cli_suppress`), and only on a click of the user: the security
middleware already demands the loopback Host, the session cookie and, for every write, an exact
Origin. The same validation as the CLI runs (`assay.suppress.prepare_add`) and its refusals are 422
with `{"error": msg}`. Nothing here reads the scanned repository's own suppression files."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay import suppress
from assay.config import UsageError
from assay.insight.finding import mask_payload
from assay.web.app import WebContext, error, fail

MAX_BODY = 16 * 1024  # a reason is at most 500 characters: anything near this is not a form
FIELDS = ("finding", "rule", "path")


async def _body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise UsageError(f"the body is larger than {MAX_BODY // 1024} KiB")
    if not raw.strip():
        raise UsageError("the body must be a JSON object")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise UsageError("the body is not valid JSON") from exc
    if not isinstance(data, dict):
        raise UsageError("the body must be a JSON object")
    return data


def _text(body: dict[str, Any], key: str, required: bool = False) -> str | None:
    value = body.get(key)
    if value is None:
        if required:
            raise UsageError(f"{key} is required")
        return None
    if not isinstance(value, str):
        raise UsageError(f"{key} must be a string")
    return value


def suppress_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    async def get_all(request: Request) -> Response:
        rows, loaded = suppress.listing(ctx.repo, None, suppress.utc_now())
        states = [r["state"] for r in rows]
        payload: dict[str, Any] = {
            "entries": rows,
            "summary": {
                "total": len(rows),
                "active": states.count("active"),
                "expiring": states.count("expiring"),
                "expired": states.count("expired"),
                "within_days": suppress.EXPIRING_DAYS,
            },
            "owner": suppress.default_owner(),
        }
        if loaded.fatal is not None:
            payload["warning"] = f"suppressions ignored: {loaded.fatal}"
        return JSONResponse(mask_payload(payload))

    async def put(request: Request) -> Response:
        try:
            body = await _body(request)
            given = [(k, body[k]) for k in FIELDS if body.get(k) not in (None, "")]
            if len(given) != 1:
                raise UsageError("give exactly one of finding, rule or path")
            kind, value = given[0]
            if not isinstance(value, str):
                raise UsageError(f"{kind} must be a string")
            prepared = suppress.prepare_add(
                ctx.repo,
                kind,
                value,
                _text(body, "status", True) or "",
                _text(body, "reason"),
                _text(body, "until"),
                _text(body, "owner"),
                via="web",
                now=suppress.utc_now(),
            )
            suppress.add_entry(ctx.repo, prepared)
        except UsageError as exc:
            return fail(ctx, 422, exc)
        state = suppress.entry_state(prepared.entry, suppress.utc_now().date())
        out = {
            **prepared.entry,
            "state": state,
            "replaced": prepared.replaced,
            "matches": prepared.matches_latest,
        }
        return JSONResponse(mask_payload(out))

    async def delete(request: Request) -> Response:
        sup_id = request.path_params["sup_id"]
        try:
            suppress.remove_entry(ctx.repo, sup_id)
        except UsageError as exc:
            status = 404 if str(exc).startswith("unknown suppression") else 422
            return fail(ctx, status, exc) if status == 422 else error(404, str(exc))
        return JSONResponse({"removed": sup_id})

    return [
        Route("/api/suppressions", get_all),
        Route("/api/suppressions", put, methods=["PUT"]),
        Route("/api/suppressions/{sup_id}", delete, methods=["DELETE"]),
    ]
