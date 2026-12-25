"""Door 8: the merged `hunt` settings (assay.yaml plus flags) and the checks that must pass before
any container or model call (criterion 2). Pure apart from the injected environment and `which`."""

from __future__ import annotations

import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from assay.config import HUNT_DRIVERS, HuntConfig, HuntServerConfig, Price, UsageError
from assay.extras import DRIVER_PACKAGE, require

DEFAULT_ANTHROPIC_KEY_ENV = "ANTHROPIC_API_KEY"
CLI_DRIVERS = {"claude-code": "claude"}  # run on the host; codex and cursor run in the box
NEEDS_USD = ("anthropic", "claude-code")
TEXT_DRIVERS = ("codex", "cursor")  # AD-091: only inside the runtime box, only for text tasks
TOOL_DRIVERS = ("claude-code", "openai", "anthropic")
TASK_DRIVERS: dict[str, tuple[str, ...]] = {
    "hunt": TOOL_DRIVERS,
    "triage": TOOL_DRIVERS,
    "chat": TOOL_DRIVERS,
    "fix-guide": (*TOOL_DRIVERS, *TEXT_DRIVERS),
}
DEFAULT_DRIVER = "claude-code"
DEFAULT_MODEL = "sonnet"  # a Claude Code alias (`claude --help`: --model accepts aliases)
DEFAULT_MAX_USD = 2.00
DEFAULT_MAX_MINUTES = 15.0
DEFAULT_MAX_STEPS = 20
DEFAULT_REPLAY_RUNS = 3
DEFAULT_CONTEXT_TOKENS = 16384  # hunt-context, AD-435: for a local base_url only
MIN_REPLAY_RUNS, MAX_REPLAY_RUNS = 1, 5
NO_DRIVER_HELP = (
    "options: claude-code, codex, cursor, openai (covers Ollama with a local base_url) or "
    "anthropic; set hunt.driver in assay.yaml or in ~/.assay/config.yaml, or pass --driver"
)
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "host.docker.internal", "host.containers.internal")
DEFAULT_BASE_URL = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
}


@dataclass(frozen=True)
class HuntSettings:
    driver: str
    model: str
    max_minutes: float
    max_steps: int
    max_usd: float | None
    base_url: str | None = None
    api_key_env: str | None = None
    price: Price | None = None
    is_default: bool = False  # AD-091: the driver was not chosen, `claude-code` was assumed
    replay_runs: int = DEFAULT_REPLAY_RUNS  # hunt-proof, AD-320: PoC runs on fresh targets
    max_tasks: int = 12  # hunt-tasks: DEFAULT_MAX_TASKS of assay.hunt.tasks (door 7)
    mode: str = "tasks"  # hunt-tasks, AD-399: `hunt.mode`, `tasks` or `open`
    server: HuntServerConfig | None = None  # hunt-model-server, AD-428: from the global file
    context_tokens: int | None = None  # hunt-context, AD-435: None = no pruning
    poc_dryrun: bool = True  # hunt-poc-dryrun, AD-461: run the PoC once at report time


def is_local_url(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    return host in LOCAL_HOSTS or host.endswith(".local")


def public_base_url(url: str | None) -> str | None:
    """The base URL without credentials, for the ledger (criterion 56)."""
    if not url:
        return None
    parts = urlsplit(url)
    if parts.username is None and parts.password is None:
        return url
    host = parts.hostname or ""
    if parts.port:
        host += f":{parts.port}"
    return parts._replace(netloc=host).geturl()


def _positive(name: str, value: float | None) -> float | None:
    if value is not None and value <= 0:
        raise UsageError(f"{name} must be greater than 0")
    return value


def check_replay_runs(value: int | None) -> int | None:
    """`--replay-runs`: an integer 1 to 5, else a usage error naming the flag (criterion 11)."""
    if value is not None and not MIN_REPLAY_RUNS <= value <= MAX_REPLAY_RUNS:
        raise UsageError(
            f"--replay-runs must be an integer from {MIN_REPLAY_RUNS} to {MAX_REPLAY_RUNS}"
        )
    return value


def resolve_hunt(
    file: HuntConfig | None,
    *,
    driver: str | None = None,
    model: str | None = None,
    max_usd: float | None = None,
    max_minutes: float | None = None,
    max_steps: int | None = None,
    replay_runs: int | None = None,
    max_tasks: int | None = None,
    env: Mapping[str, str],
    which: Callable[[str], str | None] = shutil.which,
    task: str = "hunt",
) -> HuntSettings:
    """A flag wins over the file. Raises `UsageError` naming what is missing or wrong. `task` is
    `hunt`, `triage`, `chat` or `fix-guide` (door 2: which drivers may serve it)."""
    cfg = file or HuntConfig()
    check_replay_runs(replay_runs)
    runs = replay_runs if replay_runs is not None else cfg.replay_runs or DEFAULT_REPLAY_RUNS
    tasks_n = max_tasks if max_tasks is not None else cfg.max_tasks or 12
    mode = cfg.mode or "tasks"
    if not 1 <= tasks_n <= 40:
        raise UsageError("--max-tasks must be an integer from 1 to 40")
    chosen_driver = driver or cfg.driver
    if not chosen_driver:
        if task == "fix-guide":
            return replace(
                _default_settings(cfg, model, max_usd, max_minutes, max_steps, which),
                replay_runs=runs,
                max_tasks=tasks_n,
                mode=mode,
            )
        raise UsageError("hunt.driver is missing (or pass --driver)")
    if chosen_driver not in HUNT_DRIVERS:
        raise UsageError(f"unknown hunt driver {chosen_driver!r}; use {', '.join(HUNT_DRIVERS)}")
    if chosen_driver not in TASK_DRIVERS.get(task, TOOL_DRIVERS):
        raise UsageError(_refusal(chosen_driver, task))
    chosen_model = model or cfg.model
    if not chosen_model:
        raise UsageError("hunt.model is missing (or pass --model)")
    minutes = _positive("--max-minutes", max_minutes)
    minutes = minutes if minutes is not None else cfg.max_minutes
    if minutes is None:
        raise UsageError("hunt.max_minutes is missing (or pass --max-minutes)")
    if max_steps is not None and max_steps <= 0:
        raise UsageError("--max-steps must be greater than 0")
    steps = max_steps if max_steps is not None else cfg.max_steps
    if steps is None:
        raise UsageError("hunt.max_steps is missing (or pass --max-steps)")
    usd = _positive("--max-usd", max_usd)
    usd = usd if usd is not None else cfg.max_usd
    base_url = cfg.base_url
    if chosen_driver == "openai":
        base_url = base_url or DEFAULT_BASE_URL["openai"]
        if usd is None and (cfg.price is not None or not is_local_url(base_url)):
            raise UsageError(
                "hunt.max_usd is required for driver openai with a price or a remote base_url"
            )
        if not is_local_url(base_url) and cfg.price is None:
            # AD-070: whether the provider reports a cost is only known at runtime
            raise UsageError(
                "hunt.price is required for driver openai with a remote base_url "
                "(input_per_mtok and output_per_mtok), so the spend can be counted"
            )
    elif chosen_driver == "anthropic":
        base_url = base_url or DEFAULT_BASE_URL["anthropic"]
        if cfg.price is None:
            raise UsageError(
                "hunt.price is required for driver anthropic: the API reports no cost "
                "(input_per_mtok and output_per_mtok)"
            )
    elif chosen_driver == "claude-code":
        if base_url is not None:
            raise UsageError(f"hunt.base_url does not apply to driver {chosen_driver}")
        # `price` is allowed here for the running estimate in progress lines only (the real
        # cost still comes from the CLI's result event and is what the cap and the ledger use)
    elif base_url is not None or cfg.price is not None:
        raise UsageError(f"hunt.base_url and hunt.price do not apply to driver {chosen_driver}")
    if chosen_driver in NEEDS_USD and usd is None:
        raise UsageError(f"hunt.max_usd is required for driver {chosen_driver} (or pass --max-usd)")
    key_env = cfg.api_key_env
    if chosen_driver == "anthropic":
        key_env = key_env or DEFAULT_ANTHROPIC_KEY_ENV
    if chosen_driver in TEXT_DRIVERS and usd is not None:
        raise UsageError(
            f"hunt.max_usd cannot be used with driver {chosen_driver}: the runtime does not "
            "report its cost, so the ceiling cannot be enforced (use max_minutes and max_steps)"
        )
    if chosen_driver in CLI_DRIVERS and key_env:
        raise UsageError(f"hunt.api_key_env does not apply to driver {chosen_driver}")
    if key_env and not env.get(key_env, "").strip():
        raise UsageError(f"environment variable {key_env} (hunt.api_key_env) is not set or empty")
    binary = CLI_DRIVERS.get(chosen_driver)
    if binary and which(binary) is None:
        raise UsageError(f"driver {chosen_driver}: executable {binary!r} not found on PATH")
    if package := DRIVER_PACKAGE.get(chosen_driver):
        require(package, f"driver {chosen_driver}")
    budget = cfg.context_tokens
    if budget is None and base_url is not None and is_local_url(base_url):
        budget = DEFAULT_CONTEXT_TOKENS
    return HuntSettings(
        chosen_driver,
        chosen_model,
        minutes,
        steps,
        usd,
        base_url,
        key_env,
        cfg.price,
        replay_runs=runs,
        max_tasks=tasks_n,
        mode=mode,
        server=cfg.server,
        context_tokens=budget or None,  # 0 turns it off
        poc_dryrun=cfg.poc_dryrun is not False,
    )


def _refusal(driver: str, task: str) -> str:
    if driver in TEXT_DRIVERS:
        return (
            f"driver {driver} cannot run the {task} task: it cannot be limited to the assay hunt "
            "tools (its built-in tools stay on); this task needs a driver whose tools assay "
            "controls: " + ", ".join(TOOL_DRIVERS)
        )
    allowed = ", ".join(TASK_DRIVERS.get(task, TOOL_DRIVERS))
    return f"driver {driver} cannot run the {task} task; use {allowed}"


def _default_settings(
    cfg: HuntConfig,
    model: str | None,
    max_usd: float | None,
    max_minutes: float | None,
    max_steps: int | None,
    which: Callable[[str], str | None],
) -> HuntSettings:
    """AD-091: no driver in the flag, the repository or the global file, so `claude-code` with the
    default model and ceilings, each overridable by a field that was set without a driver."""
    if which(CLI_DRIVERS[DEFAULT_DRIVER]) is None:
        raise UsageError(
            "no LLM driver is configured and `claude` (Claude Code) is not on PATH; "
            + NO_DRIVER_HELP
        )
    require(DRIVER_PACKAGE[DEFAULT_DRIVER], f"driver {DEFAULT_DRIVER}")
    usd = _positive("--max-usd", max_usd)
    minutes = _positive("--max-minutes", max_minutes)
    if max_steps is not None and max_steps <= 0:
        raise UsageError("--max-steps must be greater than 0")
    return HuntSettings(
        DEFAULT_DRIVER,
        model or cfg.model or DEFAULT_MODEL,
        minutes if minutes is not None else (cfg.max_minutes or DEFAULT_MAX_MINUTES),
        max_steps if max_steps is not None else (cfg.max_steps or DEFAULT_MAX_STEPS),
        usd if usd is not None else (cfg.max_usd or DEFAULT_MAX_USD),
        None,
        None,
        None,
        is_default=True,
    )
