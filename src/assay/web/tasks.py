"""Background tasks of the dashboard (a scan, a triage, a fix guide) and the SSE helper that streams
their events. One task runs at a time: they all write the same run folder."""

from __future__ import annotations

import asyncio
import threading
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

from sse_starlette.sse import EventSourceResponse


class Busy(Exception):
    def __init__(self, task_id: str) -> None:
        super().__init__(task_id)
        self.task_id = task_id


class Task:
    def __init__(self, kind: str) -> None:
        self.id = uuid.uuid4().hex[:12]
        self.kind = kind
        self.events: list[dict[str, Any]] = []
        self.done = False
        self.exit_code: int | None = None
        self.result: dict[str, Any] = {}  # extra fields of the final `done` event
        self.cancelled = threading.Event()
        self._lock = threading.Lock()

    def emit(self, event: str, **data: Any) -> None:
        with self._lock:
            self.events.append({"event": event, "data": data})

    def snapshot(self, start: int) -> list[dict[str, Any]]:
        with self._lock:
            return self.events[start:]


class TaskManager:
    def __init__(self) -> None:
        self._tasks: dict[str, Task] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.Lock()
        self.closing = False

    def running(self) -> Task | None:
        with self._lock:
            return next((t for t in self._tasks.values() if not t.done), None)

    def get(self, task_id: str) -> Task | None:
        return self._tasks.get(task_id)

    def start(self, kind: str, fn: Callable[[Task], int]) -> Task:
        """Run `fn(task)` in a thread. `fn` returns the exit code; whatever it raises ends the task
        with `done` and exit code 130 (cancelled) or 2. Raises `Busy` when a task is running."""
        with self._lock:
            current = next((t for t in self._tasks.values() if not t.done), None)
            if current is not None:
                raise Busy(current.id)
            task = Task(kind)
            self._tasks[task.id] = task

        def body() -> None:
            code = 2
            try:
                code = fn(task)
            except KeyboardInterrupt:
                code = 130
                task.emit("error", message="cancelled")
            except Exception as exc:
                task.emit("error", message=f"{type(exc).__name__}: {exc}")
            task.exit_code = code
            task.emit("done", exit_code=code, **task.result)
            task.done = True

        thread = threading.Thread(target=body, name=f"assay-web-{kind}", daemon=True)
        self._threads[task.id] = thread
        thread.start()
        return task

    def cancel_all(self, timeout: float = 10.0) -> None:
        self.closing = True
        for task in list(self._tasks.values()):
            task.cancelled.set()
        for thread in list(self._threads.values()):
            thread.join(timeout)


def sse_response(task: Task, manager: TaskManager, poll: float = 0.05) -> EventSourceResponse:
    """Stream the task's events from the first one; ends after `done` (or when the server stops)."""

    async def stream() -> AsyncIterator[dict[str, str]]:
        import json

        sent = 0
        while True:
            batch = task.snapshot(sent)
            for item in batch:
                sent += 1
                yield {"event": item["event"], "data": json.dumps(item["data"])}
            if task.done and not task.snapshot(sent):
                return
            if manager.closing:
                return
            await asyncio.sleep(poll)

    return EventSourceResponse(stream())
