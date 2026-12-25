"""Routes of the noise labels (false-positive-reduction S3, door 4): mark a finding real and undo
it, and read the counts of the open run. Same protection as the suppressions routes: the
security middleware demands the loopback Host, the session cookie and, for every write, an exact
Origin. A label is written only on the click of the user and only to `~/.assay/noise/labels.json`;
nothing is read from the scanned repository. The recorded signals never change: the shown hint
does (`assay.noise_labels.effective`)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay import noise_labels as labels
from assay.config import UsageError
from assay.insight.cache import DOCS
from assay.insight.finding import mask_payload
from assay.noise.text import localize
from assay.runs import default_run_id, resolve_run
from assay.web.app import WebContext, error, fail

MAX_BODY = 4 * 1024
ID_RE = re.compile(r"[0-9a-f]{16}")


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


def noise_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    def open_run(request: Request) -> dict[str, Any] | None:
        """The document of `?run=<id>`, else of the newest run; None when there is none."""
        run_id = request.query_params.get("run") or default_run_id(ctx.repo)
        path = resolve_run(ctx.repo, run_id) if run_id else None
        if path is None:
            return None
        return dict(DOCS.read(path))

    def find(doc: dict[str, Any], finding_id: str) -> dict[str, Any] | None:
        if not ID_RE.fullmatch(finding_id):
            return None
        return next((f for f in doc.get("findings", []) if f.get("id") == finding_id), None)

    def shown(finding: dict[str, Any]) -> dict[str, Any]:
        block = finding["noise"]
        mark = labels.labels_of(ctx.repo).get(finding["id"])
        return mask_payload(localize(labels.effective(block, mark, finding), ctx.lang))

    async def put(request: Request) -> Response:
        finding_id = request.path_params["finding_id"]
        try:
            doc = open_run(request)
            finding = find(doc, finding_id) if doc is not None else None
            if finding is None:
                return error(404, "unknown finding")
            if not isinstance(finding.get("noise"), dict):
                raise UsageError("this run has no noise data: scan again")
            body = await _body(request)
            label = body.get("label")
            reason = body.get("reason")
            if label not in labels.LABELS:
                raise UsageError(f"label must be one of: {', '.join(labels.LABELS)}")
            if reason is not None and not isinstance(reason, str):
                raise UsageError("reason must be a string")
            floor = finding["noise"].get("floor")
            if label == "noise" and floor:
                raise UsageError(
                    f"{floor} findings are never labelled noise: "
                    "use assay suppress add with a reason"
                )
            labels.put(ctx.repo, finding_id, label, reason, labels.rule_of(finding))
        except UsageError as exc:
            return fail(ctx, 422, exc)
        block = shown(finding)
        return JSONResponse(
            {"id": finding_id, "label": label, "hint": block["hint"], "noise": block}
        )

    async def delete(request: Request) -> Response:
        finding_id = request.path_params["finding_id"]
        try:
            doc = open_run(request)
            finding = find(doc, finding_id) if doc is not None else None
            if finding is None or not isinstance(finding.get("noise"), dict):
                return error(404, "unknown finding")
            if not labels.remove(ctx.repo, finding_id):
                return error(404, "no label on this finding")
        except UsageError as exc:
            return fail(ctx, 422, exc)
        block = shown(finding)
        return JSONResponse({"id": finding_id, "hint": block["hint"], "noise": block})

    async def summary(request: Request) -> Response:
        doc = open_run(request)
        if doc is None:
            return error(404, "no run")
        block = (doc.get("run") or {}).get("noise")
        if not isinstance(block, dict):
            return error(404, "run has no noise data: scan again")
        return JSONResponse(block)

    return [
        Route("/api/noise/labels/{finding_id}", put, methods=["PUT"]),
        Route("/api/noise/labels/{finding_id}", delete, methods=["DELETE"]),
        Route("/api/noise/summary", summary),
    ]
