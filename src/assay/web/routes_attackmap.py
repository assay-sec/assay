"""`GET /api/runs/{run}/attack` (attack-map S2, door 4): the tactic matrix of one run, the same
payload `assay attack --json` prints. Read-only; the run id goes through `resolve_run`, no path
comes from the client, and the answer is masked again."""

from __future__ import annotations

from collections.abc import Sequence

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay.attackmap import matrix
from assay.config import UsageError
from assay.redact import mask_secrets_walk
from assay.runs import resolve_run
from assay.web.app import WebContext, error, fail


def attackmap_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    def run_attack(request: Request) -> Response:
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        try:
            return JSONResponse(mask_secrets_walk(matrix.load(findings)))
        except UsageError as exc:
            return fail(ctx, 422, exc)

    return [Route("/api/runs/{run}/attack", run_attack)]
