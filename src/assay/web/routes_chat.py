"""Routes of S3-S5: the chat, its event stream, the test session's confirmation and the proposals
the user confirms. They are thin: every rule lives in `assay.chat.engine`, which `assay chat` uses
too."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from assay.chat.code import FileNotAvailable, clamp_context, code_excerpt
from assay.chat.engine import (
    ActionBusy,
    Blocked,
    Busy,
    Chat,
    ChatDeps,
    ChatHub,
    NotPending,
    SessionBusy,
    UnknownAction,
    resolve_chat_settings,
)
from assay.config import UsageError
from assay.insight.evidence_tools import flow_step_finding
from assay.report.data import make_redactor
from assay.runs import read_document, resolve_run
from assay.web.actions import ScanRequest, fix_guide_task, precheck_hunt, scan_task
from assay.web.app import WebContext, error, fail, json_body, scrub_paths
from assay.web.tasks import Busy as TaskBusy
from assay.web.tasks import sse_response


class WebBackend:
    """What the buttons `fix_guide` and `rescan` start in the page: the same background tasks as
    the toolbar and the new-scan form (one task at a time, `409` with the running task's id)."""

    def __init__(self, ctx: WebContext) -> None:
        self.ctx = ctx

    def _start(self, kind: str, fn: Callable[..., int]) -> str:
        try:
            return self.ctx.tasks.start(kind, fn).id
        except TaskBusy as busy:
            raise ActionBusy(busy.task_id) from busy

    def fix_guide(self, chat: Chat) -> str:
        findings = resolve_run(self.ctx.repo, chat.run_id)
        if findings is None:
            raise UsageError(f"unknown run {chat.run_id!r}")
        precheck_hunt("fix-guide", self.ctx.repo, self.ctx.deps)  # UsageError: no usable driver
        return self._start(
            "fix-guide", fix_guide_task(self.ctx.repo, findings, self.ctx.lang, self.ctx.deps)
        )

    def rescan(self, chat: Chat) -> str:
        return self._start("scan", scan_task(self.ctx.repo, ScanRequest(), self.ctx.deps))


def make_hub(ctx: WebContext) -> ChatHub:
    deps: ChatDeps = ctx.deps.chat_deps or ChatDeps()
    hub = ChatHub(ctx.repo, deps)
    hub.lang = ctx.lang
    hub.backend = WebBackend(ctx)
    hub.sessions.start_watcher()
    ctx.shutdown_hooks.append(hub.shutdown)  # criterion 8: Ctrl-C removes what a session started
    ctx.deps.extras["chat_hub"] = hub
    return hub


def chat_routes(ctx: WebContext) -> Sequence[BaseRoute]:
    hub = make_hub(ctx)

    def find(request: Request) -> Chat | None:
        return hub.get(request.path_params["id"])

    def guarded(fn: Callable[[Request, Chat], Any], status: int = 202) -> Callable[..., Any]:
        """404 for an unknown conversation; the engine's refusals become their status codes."""

        async def handler(request: Request) -> Response:
            chat = find(request)
            if chat is None:
                return error(404, "unknown conversation")
            try:
                extra = await fn(request, chat)
            except Busy:
                return error(409, "a reply is in flight")
            except Blocked as blocked:
                return error(
                    409, f"the conversation is stopped: {blocked.reason}", blocked=blocked.reason
                )
            except SessionBusy as busy:
                return error(409, "a test session is already in use", conversation_id=busy.chat_id)
            except UnknownAction:
                return error(404, "unknown action")
            except ActionBusy as busy:
                return error(409, "a task is running", task_id=busy.task_id)
            except NotPending:
                return error(409, "nothing is waiting for that")
            except UsageError as exc:
                return fail(ctx, 422, exc)
            return JSONResponse(extra or {"id": chat.id}, status_code=status)

        return handler

    async def create(request: Request) -> Response:
        try:
            body = await json_body(request)
            if not isinstance(body, dict) or not isinstance(body.get("run"), str):
                raise UsageError("the body must be a JSON object with the run id in `run`")
            chat = hub.create(body["run"])
        except UsageError as exc:
            return fail(ctx, 422, exc)
        return JSONResponse(chat.meta(), status_code=201)

    async def listing(request: Request) -> Response:
        run = request.path_params["run"]
        if resolve_run(ctx.repo, run) is None:
            return error(404, "unknown run")
        return JSONResponse({"chats": hub.list_for_run(run)})

    async def meta(request: Request) -> Response:
        chat = find(request)
        return error(404, "unknown conversation") if chat is None else JSONResponse(chat.meta())

    async def events(request: Request) -> Response:
        chat = find(request)
        if chat is None:
            return error(404, "unknown conversation")
        return sse_response(chat, hub)  # type: ignore[arg-type]

    async def message(request: Request, chat: Chat) -> dict[str, Any]:
        body = await json_body(request)
        if not isinstance(body, dict) or not isinstance(body.get("text"), str):
            raise UsageError("the body must be a JSON object with the message in `text`")
        chat.send(body["text"], body.get("context"))
        return {"id": chat.id}

    async def proceed(request: Request, chat: Chat) -> dict[str, Any]:
        chat.continue_()
        return {"id": chat.id}

    async def session_confirm(request: Request, chat: Chat) -> dict[str, Any]:
        chat.confirm_session()
        return {"id": chat.id}

    async def session_deny(request: Request, chat: Chat) -> dict[str, Any]:
        chat.deny_session()
        return {"id": chat.id}

    async def session_close(request: Request) -> Response:
        chat = find(request)
        if chat is None or not hub.sessions.active(chat):
            return error(404, "no open test session")
        threading.Thread(target=chat.close_session, name="assay-web-close", daemon=True).start()
        return JSONResponse({"id": chat.id}, status_code=202)

    async def action_run(request: Request, chat: Chat) -> dict[str, Any]:
        return chat.run_action(int(request.path_params["n"]))

    async def action_dismiss(request: Request, chat: Chat) -> dict[str, Any]:
        return chat.dismiss_action(int(request.path_params["n"]))

    async def actions_expire(request: Request, chat: Chat) -> dict[str, Any]:
        chat.expire_actions()
        return {"id": chat.id}

    def preference(action: str) -> Callable[[Request], Any]:
        async def handle(request: Request) -> Response:
            chat = find(request)
            if chat is None:
                return error(404, "unknown conversation")
            try:
                n = int(request.path_params["n"])
                if action == "confirm":
                    saved = chat.confirm_preference(n)
                else:
                    chat.deny_preference(n)
                    saved = False
            except NotPending:
                return error(404, "no such proposal waiting")
            return JSONResponse({"id": chat.id, "n": n, "saved": saved}, status_code=202)

        return handle

    async def code(request: Request) -> Response:
        """Criteria 33 to 35: the masked code around a finding, by the read rules of the tools."""
        findings = resolve_run(ctx.repo, request.path_params["run"])
        if findings is None:
            return error(404, "unknown run")
        try:
            document = read_document(findings)
            wanted = request.path_params["finding_id"]
            hit = next((f for f in document.get("findings", []) if f["id"] == wanted), None)
            if hit is None:
                return error(404, "unknown finding")
            step = request.query_params.get("step")
            if step is not None:  # a data-flow step of the finding, by index: never a client path
                hit = flow_step_finding(findings.parent, hit, step)
            lines = clamp_context(request.query_params.get("context"))
            redactor = make_redactor(hub.deps.env)
            return JSONResponse(code_excerpt(ctx.repo, hit, lines, redactor, hub.deps.runner))
        except FileNotAvailable as exc:
            if request.query_params.get("soft") == "1":  # additive: "not available" is an answer
                return JSONResponse({"available": False, "reason": exc.reason})
            return fail(ctx, 422, exc)
        except UsageError as exc:
            return fail(ctx, 422, exc)

    async def assistant(request: Request) -> Response:
        """The driver and ceilings a new conversation would use, for the empty assistant column.
        Nothing starts and no model is called; a missing driver is a reason, not an error."""
        try:
            s = resolve_chat_settings(ctx.repo, hub.deps)
        except UsageError as exc:
            return JSONResponse({"driver": None, "reason": scrub_paths(str(exc), ctx.repo)})
        return JSONResponse(
            {
                "driver": s.driver,
                "model": s.model,
                "max_usd": s.max_usd,
                "max_minutes": s.max_minutes,
                "max_steps": s.max_steps,
                "is_default": s.is_default,
            }
        )

    return [
        Route("/api/assistant", assistant),
        Route("/api/runs/{run}/findings/{finding_id}/code", code),
        Route("/api/chats", create, methods=["POST"]),
        Route("/api/runs/{run}/chats", listing),
        Route("/api/chats/{id}", meta),
        Route("/api/chats/{id}/events", events),
        Route("/api/chats/{id}/messages", guarded(message), methods=["POST"]),
        Route("/api/chats/{id}/continue", guarded(proceed), methods=["POST"]),
        Route("/api/chats/{id}/actions/expire", guarded(actions_expire), methods=["POST"]),
        Route("/api/chats/{id}/actions/{n:int}/run", guarded(action_run), methods=["POST"]),
        Route("/api/chats/{id}/actions/{n:int}/dismiss", guarded(action_dismiss), methods=["POST"]),
        Route("/api/chats/{id}/session/confirm", guarded(session_confirm), methods=["POST"]),
        Route("/api/chats/{id}/session/deny", guarded(session_deny), methods=["POST"]),
        Route("/api/chats/{id}/session", session_close, methods=["DELETE"]),
        Route(
            "/api/chats/{id}/preferences/{n:int}/confirm", preference("confirm"), methods=["POST"]
        ),
        Route("/api/chats/{id}/preferences/{n:int}/deny", preference("deny"), methods=["POST"]),
    ]
