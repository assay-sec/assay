"""Routes of the run logs (live-logs S2, S3): the list of sources, pages of a source, the download,
the multiplexed SSE stream and the run in progress. They only read, through the same
`assay.runlog` functions `assay logs` uses; the Host, Origin and cookie rules are those of the
middleware."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator, Sequence
from pathlib import Path
from typing import Any

from sse_starlette.sse import EventSourceResponse
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import BaseRoute, Route

from assay import runlog
from assay.redact import mask_secrets
from assay.runs import resolve_run_folder, runs_dir
from assay.web.app import WebContext, error

LIVE_FIELDS = ("state", "kind", "started", "updated")
MAX_STREAMS = 8
POLL_S = 0.25
PING_S = 15.0
GRACE_POLLS = 12  # 3 s of a missing marker are a swap, not the end of the run
BATCH_LINES = 200
BATCH_BYTES = 65_536


def public_live(live: dict[str, Any] | None) -> dict[str, Any] | None:
    """The live marker without the pid and the host."""
    if live is None:
        return None
    return {k: live.get(k) for k in LIVE_FIELDS}


def remask(raw: bytes) -> bytes:
    """One stored record masked again, as it was written otherwise (the line is JSON)."""
    text = raw.decode("utf-8", errors="replace")
    try:
        record = json.loads(text)
        if isinstance(record, dict):
            record["line"] = mask_secrets(str(record.get("line", "")))
            return (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    except ValueError:
        pass
    return (mask_secrets(text.rstrip("\n")) + "\n").encode("utf-8")


def parse_sources(raw: str | None) -> list[str]:
    """`source=all` or names separated by commas, each from the closed list."""
    if raw in (None, "", "all"):
        return list(runlog.SOURCES)
    names = [part for part in raw.split(",") if part]
    for name in names:
        if name not in runlog.SOURCES:
            raise ValueError(f"unknown source {name!r}")
    return names


def parse_cursors(raw: str | None, sources: list[str]) -> dict[str, int]:
    """`from=<source>:<offset>,...`; a bare number is the offset when one source is streamed."""
    out: dict[str, int] = {}
    for part in (raw or "").split(","):
        if not part:
            continue
        name, sep, number = part.rpartition(":")
        if not sep:
            if len(sources) != 1:
                raise ValueError("from needs <source>:<offset> when several sources are streamed")
            name = sources[0]
        if name not in runlog.SOURCES or name not in sources:
            raise ValueError(f"from names an unknown source {name!r}")
        if not number.isdigit():
            raise ValueError("from offsets are non-negative integers")
        out[name] = int(number)
    return out


def poll_page(directory: Path, source: str, offset: int) -> tuple[dict[str, Any] | None, bool]:
    """The next whole lines of `source` after `offset` (at most 200 lines and 64 KB), or None when
    there are none; the second value is True when the file was recreated: shorter than the
    cursor, or the cursor no longer starts a line."""
    try:
        size = runlog.source_path(directory, source).stat().st_size
    except OSError:
        return None, False
    if offset > size:
        return None, True
    try:
        page = runlog.read_page(directory, source, offset, BATCH_LINES, max_chars=BATCH_BYTES)
    except runlog.LogRangeError:  # rewritten in place past the cursor (a source restarted)
        return None, True
    except FileNotFoundError:  # removed between the size check and the read
        return None, False
    return (page if page["lines"] else None), False


def _int_param(request: Request, name: str) -> int | None:
    raw = request.query_params.get(name)
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise runlog.LogRangeError(f"{name} must be an integer") from exc


def _event(name: str, data: dict[str, Any]) -> dict[str, str]:
    return {"event": name, "data": json.dumps(data)}  # ASCII: no separator inside an SSE line


def log_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    def folder_of(request: Request) -> Path | None:
        return resolve_run_folder(ctx.repo, request.path_params["run"])

    async def sources_view(request: Request) -> Response:
        folder = folder_of(request)
        if folder is None:
            return error(404, "unknown run")
        directory = runlog.logs_dir_of(folder)
        if not directory.is_dir():
            return JSONResponse({"run": folder.name, "live": None, "sources": []})
        return JSONResponse(
            {
                "run": folder.name,
                "live": public_live(runlog.live_state(directory)),
                "sources": runlog.list_sources(directory),
            }
        )

    async def source_page(request: Request) -> Response:
        folder = folder_of(request)
        if folder is None:
            return error(404, "unknown run")
        source = request.path_params["source"]
        if source not in runlog.SOURCES:
            return error(404, "unknown source")
        try:
            page = runlog.read_page(
                runlog.logs_dir_of(folder),
                source,
                _int_param(request, "from"),
                _int_param(request, "limit"),
                _int_param(request, "tail"),
            )
        except runlog.LogRangeError as exc:
            return error(422, str(exc))
        except FileNotFoundError:
            return error(404, "no log for this source")
        return JSONResponse(page)

    async def download(request: Request) -> Response:
        folder = folder_of(request)
        if folder is None:
            return error(404, "unknown run")
        source = request.path_params["source"]
        if source not in runlog.SOURCES:
            return error(404, "unknown source")
        path = runlog.source_path(runlog.logs_dir_of(folder), source)
        try:
            handle = runlog.open_regular(path)
        except OSError:
            return error(404, "no log for this source")

        def chunks() -> Iterator[bytes]:
            with handle:
                for raw in handle:
                    yield remask(raw)

        return StreamingResponse(
            chunks(),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="{source}.jsonl"'},
        )

    async def live_view(request: Request) -> Response:
        base = runs_dir(ctx.repo)
        best: tuple[str, str, dict[str, Any]] | None = None
        for entry in sorted(base.iterdir()) if base.is_dir() else []:
            folder = resolve_run_folder(ctx.repo, entry.name)
            live = runlog.in_progress_safe(runlog.logs_dir_of(folder)) if folder else None
            if folder is None or live is None:
                continue
            key = (str(live.get("updated")), folder.name)
            if best is None or key > best[:2]:
                best = (key[0], key[1], live)
        if best is None:
            return JSONResponse(None)
        return JSONResponse({"run": best[1], **(public_live(best[2]) or {})})

    streams = {"open": 0}

    async def stream(request: Request) -> Response:
        folder = folder_of(request)
        if folder is None:
            return error(404, "unknown run")
        try:
            sources = parse_sources(request.query_params.get("source"))
            cursors = parse_cursors(request.query_params.get("from"), sources)
            directory = runlog.logs_dir_of(folder)
            for name, offset in cursors.items():
                runlog.check_cursor(directory, name, offset)
        except ValueError as exc:  # LogRangeError is a ValueError
            return error(422, str(exc))
        if streams["open"] >= MAX_STREAMS:
            return error(429, "too many open streams")

        async def events() -> AsyncIterator[dict[str, str]]:
            if streams["open"] >= MAX_STREAMS:
                return
            streams["open"] += 1
            offsets = {name: cursors.get(name, 0) for name in sources}
            last_event: dict[str, dict[str, Any] | None] = {}
            shown: dict[str, str] = {}
            marker_seen = ""
            try:
                for name in sources:
                    row = await asyncio.to_thread(runlog.summarize, directory, name, False)
                    if row is not None:
                        shown[name] = row["status"]
                missing = 0
                while not ctx.tasks.closing:
                    live = runlog.live_state(directory)
                    state = live["state"] if live else "done"
                    if live is None and marker_seen:
                        # the marker vanished mid-run (a swap): wait before reading it as the end
                        missing += 1
                        if missing <= GRACE_POLLS:
                            state = "running"
                    else:
                        missing = 0
                    if live and str(live.get("updated")) != marker_seen:
                        marker_seen = str(live.get("updated"))
                        yield _event("live", {"state": state, "updated": marker_seen})
                    moved = False
                    for name in sources:
                        page, reset = await asyncio.to_thread(
                            poll_page, directory, name, offsets[name]
                        )
                        if reset:
                            offsets[name] = 0
                            shown.pop(name, None)
                            yield _event("reset", {"source": name})
                            moved = True
                            continue
                        if page is None:
                            continue
                        moved = True
                        offsets[name] = page["next"]
                        yield _event(
                            "lines",
                            {
                                "source": name,
                                "from": page["from"],
                                "next": page["next"],
                                "lines": page["lines"],
                            },
                        )
                        for record in page["lines"]:
                            if record.get("stream") == "event" and record.get("event"):
                                last_event[name] = record
                        status = runlog.source_status(
                            last_event.get(name), name, state == "running"
                        )
                        if shown.get(name) != status:
                            shown[name] = status
                            yield _event("status", {"source": name, "status": status})
                    if state != "running" and not moved:
                        yield _event("end", {"state": state})
                        return
                    if not moved:
                        await asyncio.sleep(POLL_S)
            finally:
                streams["open"] -= 1

        return EventSourceResponse(events(), ping=PING_S)

    return [
        Route("/api/live", live_view),
        Route("/api/runs/{run}/logs/stream", stream),
        Route("/api/runs/{run}/logs", sources_view),
        Route("/api/runs/{run}/logs/{source}", source_page),
        Route("/api/runs/{run}/logs/{source}/download", download),
    ]
