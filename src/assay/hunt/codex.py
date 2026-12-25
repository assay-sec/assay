"""Door 6: the `codex` driver. Criterion 54 starts Codex only if it can be limited to the
`assay` MCP server, and criterion 5 refuses the driver otherwise. Checked against codex-cli 0.163.0
without a model call (`codex exec --help`, `codex features list`, `codex debug --help`, the
binary's strings):

- `-c key=value`, `--enable` and `--disable` configure an MCP server (`mcp_servers.assay.*`) and can
  turn the `shell_tool` and `unified_exec` features off, and `-s read-only` limits what a shell
  command may write.
- But no flag or setting lists or removes the built-in tools as a set (there is nothing like
  Claude Code's `--tools ""`). The binary carries more of them than any feature flag names:
  `apply_patch`, `update_plan`, `request_user_input`, `view_image`, `list_mcp_resources`, web
  search, the multi-agent tools, `tool_suggest`, `sleep`. `codex exec --json` emits no init
  message that lists the tools the model sees, and `codex debug prompt-input` renders only the
  prompt, not the tools. So the exposed set can be neither narrowed to the three assay tools nor
  checked before the first model call, and a post-hoc check would come after the model already
  had the tools.

The driver is therefore refused with exit 2 and this reason. Reopen it when Codex gains a way to
list or turn off every built-in tool."""

from __future__ import annotations

from assay.config import UsageError
from assay.hunt.driver import DriverRefused, DriverResult, Endpoint, Progress

CODEX_REFUSAL = (
    "driver codex is refused (criteria 5 and 54): Codex CLI 0.163 cannot be limited to the assay "
    "hunt tools. It has no switch that removes its built-in tools as a set (apply_patch, "
    "update_plan, request_user_input, view_image, web search and others stay on besides shell) "
    "and `codex exec` does not report which tools the model sees. Use claude-code, openai or "
    "anthropic"
)


def check_codex() -> None:
    """Pure refusal, called before any container is started."""
    raise UsageError(CODEX_REFUSAL)


class CodexDriver:
    """Never starts Codex: `start` refuses so a caller that skips `check_codex` still stops."""

    def start(self, brief: str, endpoint: Endpoint) -> None:
        raise DriverRefused(CODEX_REFUSAL)

    def progress(self) -> Progress:
        return Progress(True)

    def stop(self) -> DriverResult:
        return DriverResult("stopped")
