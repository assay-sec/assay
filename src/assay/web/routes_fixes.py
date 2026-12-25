"""`GET /api/runs/{run}/fixes` (osv-native S3, AD-467): the ranked dependency upgrades of one run,
the same list `assay fixes` prints. Read-only; the run id goes through `resolve_run`, no path comes
from the client, and the answer is masked again."""

from __future__ import annotations

from collections.abc import Sequence

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay import fixes
from assay.config import UsageError
from assay.redact import mask_secrets_walk
from assay.runs import resolve_run
from assay.web.app import WebContext, error, fail


def fixes_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    def run_fixes(request: Request) -> Response:
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        try:
            return JSONResponse(mask_secrets_walk(fixes.load(findings)))
        except UsageError as exc:
            return fail(ctx, 422, exc)

    return [Route("/api/runs/{run}/fixes", run_fixes)]
