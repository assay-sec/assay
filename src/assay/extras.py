"""The packages a plain install does not have, and which extra brings each one. A command that
needs one says so and exits 2: it is something to install, not a crash."""

from __future__ import annotations

from importlib.util import find_spec

from assay.config import UsageError

EXTRA_OF = {
    "uvicorn": "web",
    "starlette": "web",
    "sse_starlette": "web",
    "openai": "ai",
    "anthropic": "ai",
    "mcp": "mcp",
}
DRIVER_PACKAGE = {"openai": "openai", "anthropic": "anthropic", "claude-code": "mcp"}


def missing_text(package: str, what: str) -> str:
    extra = EXTRA_OF[package]
    return f'{what} needs the {extra} extra (install with: pip install "assay-sec[{extra}]")'


def require(package: str, what: str) -> None:
    if find_spec(package) is None:
        raise UsageError(missing_text(package, what))
