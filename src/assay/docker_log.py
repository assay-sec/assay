"""What the run log writes of a `docker` call (AD-414). The target's own output, a PoC's output and
the command the model sends to the attack box are target data no masking rule knows, so stdout and
stderr are written only for the subcommands that print none: the build, the pull, Compose's own
steps, and the housekeeping calls. Every other call logs its start and its exit code only."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from pathlib import Path

# thread-local, not global: tools overlap, and each keeps its own label; a stage that fans its
# `Runner` calls out to worker threads hands the label on with `carry_source`
_local = threading.local()


def source_stack() -> list[str]:
    stack = getattr(_local, "stack", None)
    if stack is None:
        stack = _local.stack = []
    return stack


PRINTS = frozenset(
    {
        "build",
        "pull",
        "compose build",
        "compose up",
        "compose down",
        "compose ps",
        "info",
        "network",
        "volume",
        "tag",
        "rmi",
        "image rm",
    }
)
_COMPOSE_FLAGS = frozenset({"-p", "-f", "--project-directory", "--profile", "--env-file"})


def is_docker(argv: Sequence[str]) -> bool:
    return bool(argv) and Path(argv[0]).name == "docker"


def subcommand(argv: Sequence[str]) -> str:
    """`build`, `compose up`, `image rm`, `exec` ...: the verb, with Compose's global flags and
    the `image` group folded in."""
    rest = list(argv[1:])
    if rest[:1] == ["compose"]:
        at = 1
        while at < len(rest) and rest[at].startswith("-"):
            at += 2 if rest[at] in _COMPOSE_FLAGS else 1
        return "compose " + (rest[at] if at < len(rest) else "")
    if rest[:1] == ["image"] and len(rest) > 1:
        return f"image {rest[1]}"
    return rest[0] if rest else ""


def is_quiet(argv: Sequence[str]) -> bool:
    """A docker call whose output is never written."""
    return is_docker(argv) and subcommand(argv) not in PRINTS


def _script_at(argv: Sequence[str]) -> int | None:
    """Where the argument after a `sh -c` is, when the call carries one."""
    for at in range(len(argv) - 2, -1, -1):
        if argv[at] == "sh" and argv[at + 1] == "-c":
            return at + 2
    return None


def start_text(argv: Sequence[str]) -> str:
    """The `$ ...` line of the start record. An `exec` is the model's command: only its size is
    written. A `sh -c <script>` of `run` and `create` (a PoC) is cut to its size too."""
    if not is_docker(argv):
        return "$ " + " ".join(argv)
    if subcommand(argv) == "exec":
        at = _script_at(argv)
        # `docker exec [flags] <container> <command...>`: the command is what follows the name
        size = len(argv[at].encode()) if at is not None and at < len(argv) else 0
        return f"exec in attack box ({size} bytes)"
    at = _script_at(argv)
    if at is not None and at < len(argv):
        shown = [*argv[:at], f"<{len(argv[at].encode())} bytes>", *argv[at + 1 :]]
        return "$ " + " ".join(shown)
    return "$ " + " ".join(argv)


def is_container_log(argv: Sequence[str]) -> bool:
    """`docker logs` and `docker compose logs`: the target's own output, which no rule of the
    masking knows; the end-of-run sweep masks `target/*.log` as a set, so it is never streamed."""
    return is_docker(argv) and "logs" in argv[1:]


def carry_source[**P, R](fn: Callable[P, R]) -> Callable[P, R]:
    """`fn` for a worker thread: it logs under the source that is current in the calling thread."""
    stack = source_stack()
    label = stack[-1] if stack else None

    def run(*args: P.args, **kwargs: P.kwargs) -> R:
        if label is None:
            return fn(*args, **kwargs)
        inner = source_stack()
        inner.append(label)
        try:
            return fn(*args, **kwargs)
        finally:
            inner.pop()

    return run


def source_for(argv: Sequence[str]) -> str:
    """The log source of a call: the binary's name for the tools, or the stage's override."""
    stack = source_stack()
    if stack:
        return stack[-1]
    name = Path(argv[0]).name if argv else ""
    if name == "trivy" and "--scanners" in argv:
        at = list(argv).index("--scanners") + 1
        if at < len(argv) and argv[at] == "license":
            return "licenses"  # AD-313: the licence stage runs trivy with only that scanner
    if name == "trivy":
        return "trivy-image" if len(argv) > 1 and argv[1] == "image" else "trivy"
    if name in (
        "gitleaks",
        "trufflehog",
        "semgrep",
        "opengrep",
        "codeql",
        "zizmor",
        "checkov",
        "kube-linter",
        "docker",
    ):
        return name
    return "scan"
