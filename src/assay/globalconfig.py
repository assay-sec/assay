"""`~/.assay/config.yaml` and the merge `flag > repo > global > default` (global-config door 1).

The merge rules are pure functions. The one file read is `load_global`."""

from __future__ import annotations

import ipaddress
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from assay.config import (
    DEFAULT_MEMORY_CHARS,
    AgentConfigBlock,
    AlertsConfig,
    DependencyPolicyConfig,
    FileConfig,
    HuntConfig,
    IntelConfig,
    NoiseConfig,
    OsvConfig,
    RetentionConfig,
    SharedConfig,
    TriggersConfig,
    UsageError,
    WordlistsConfig,
    _first_error,
    default_tools,
    read_yaml,
)
from assay.gate import DEFAULT_FAIL_ON
from assay.home import assay_home
from assay.hunt.settings import TEXT_DRIVERS

DEFAULT_KEY_ENV = "ANTHROPIC_API_KEY"  # the anthropic driver's default (hunt.settings)

CONFIG_FILE = "config.yaml"
HUNT_FIELDS = (
    "driver",
    "model",
    "max_minutes",
    "max_steps",
    "max_usd",
    "base_url",
    "api_key_env",
    "price",
)
CEILING_FIELDS = ("max_usd", "max_minutes", "max_steps")
ORIGINS = ("flag", "repo", "global", "default")


class GlobalConfig(SharedConfig):
    """`~/.assay/config.yaml`: the shared keys plus `wordlists` (AD-097). `run` is refused (a
    recipe is a repository's)."""

    wordlists: WordlistsConfig | None = None
    triggers: TriggersConfig | None = None
    retention: RetentionConfig | None = None
    intel: IntelConfig | None = None
    osv: OsvConfig | None = None
    noise: NoiseConfig | None = None
    agent_config: AgentConfigBlock | None = None
    dependency_policy: DependencyPolicyConfig | None = None
    alerts: AlertsConfig | None = None


def global_config_path() -> Path:
    return assay_home() / CONFIG_FILE


def parse_global(raw: Any, path: Path) -> GlobalConfig:
    """Pure: a parsed YAML value in, a `GlobalConfig` or a `UsageError` naming file and key."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise UsageError(f"{path}: must be a mapping")
    if "run" in raw:
        raise UsageError(
            f"{path}: run is not allowed in the global config (a recipe belongs to one repository)"
        )
    try:
        return GlobalConfig.model_validate(raw)
    except ValidationError as exc:
        raise UsageError(f"{path}: {_first_error(exc)}") from exc


def load_global(path: Path | None = None) -> GlobalConfig:
    """The global file, or an empty config when it does not exist."""
    path = path or global_config_path()
    if not path.is_file():
        return GlobalConfig()
    return parse_global(read_yaml(path), path)


def is_loopback_url(url: str) -> bool:
    """True when the URL's host is `localhost`, an IPv4 address in 127.0.0.0/8 or `::1`."""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _warn_stderr(message: str) -> None:
    print(f"assay: warning: {message}", file=sys.stderr)


def merge_hunt(
    repo: HuntConfig | None,
    glob: HuntConfig | None,
    *,
    repo_file: Path | str = "assay.yaml",
    key_from_flag: bool = False,
    driver_flag: str | None = None,
    warn: Callable[[str], None] = _warn_stderr,
) -> HuntConfig:
    """The `hunt` block per field: repo over global, with three limits on what a scanned
    repository's file may do (criterion 29, AD-092). `hunt.api_key_env` from the repository is
    ignored: only the global file or a flag chooses which variable is sent. A `hunt.base_url` from
    the repository is honoured only when it is loopback (127.0.0.0/8, ::1, localhost); any other
    host is ignored. `max_usd`, `max_minutes` and `max_steps` from the repository can only lower
    the global value (the minimum); flags raise them later, in `resolve_hunt`. Every ignored
    field produces a warning naming it and the file."""
    r = repo or HuntConfig()
    g = glob or HuntConfig()
    values: dict[str, Any] = {}
    for name in HUNT_FIELDS:
        got = getattr(r, name)
        values[name] = got if got is not None else getattr(g, name)
    if r.api_key_env is not None and not key_from_flag:
        values["api_key_env"] = g.api_key_env
        warn(
            f"ignoring hunt.api_key_env from {repo_file}: only {CONFIG_FILE} in the assay home "
            "or a flag may choose which environment variable is sent as the API key"
        )
    if r.base_url is not None and not is_loopback_url(r.base_url):
        values["base_url"] = g.base_url
        warn(
            f"ignoring hunt.base_url from {repo_file}: a scanned repository may only point "
            f"hunt at a loopback server; set it in {CONFIG_FILE} in the assay home instead"
        )
    elif r.base_url is not None and (
        values.get("api_key_env") is not None or values.get("driver") == "anthropic"
    ):
        values["base_url"] = g.base_url
        warn(
            f"ignoring hunt.base_url from {repo_file}: a scanned repository cannot redirect "
            f"requests that carry an API key; set it in {CONFIG_FILE} in the assay home instead"
        )
    if r.price is not None and g.price is not None and r.price != g.price:
        # a price of 0 would keep the cost at $0 and `max_usd` out of reach
        values["price"] = g.price
        warn(f"ignoring hunt.price from {repo_file}: your global price computes the spending cap")
    values["replay_runs"] = g.replay_runs  # AD-320: a repository cannot lower it to hide flakiness
    if r.replay_runs is not None:
        warn(
            f"ignoring hunt.replay_runs from {repo_file}: only {CONFIG_FILE} in the assay home "
            "or --replay-runs may set how many times a PoC is replayed"
        )
    values["max_tasks"] = g.max_tasks  # hunt-tasks: a repository cannot widen the queue
    if r.max_tasks is not None:
        warn(
            f"ignoring hunt.max_tasks from {repo_file}: only {CONFIG_FILE} in the assay home "
            "or --max-tasks may set how many tasks a hunt queues"
        )
    values["mode"] = g.mode  # hunt-tasks, AD-399: a repository cannot pick the hunt for the user
    if r.mode is not None:
        warn(
            f"ignoring hunt.mode from {repo_file}: only {CONFIG_FILE} in the assay home "
            "or --open may choose between the task queue and the open hunt"
        )
    values["server"] = g.server  # hunt-model-server, AD-428: a repository never starts a process
    if r.server is not None:
        warn(
            f"ignoring hunt.server from {repo_file}: only {CONFIG_FILE} in the assay home may "
            "name a command that Assay starts on this machine"
        )
    values["context_tokens"] = (
        g.context_tokens
    )  # hunt-context, AD-435: a repository cannot hide work
    if r.context_tokens is not None:
        warn(
            f"ignoring hunt.context_tokens from {repo_file}: only {CONFIG_FILE} in the assay home "
            "may set the context budget of a hunt"
        )
    values["poc_dryrun"] = g.poc_dryrun  # hunt-poc-dryrun, AD-461: a repository cannot switch it
    if r.poc_dryrun is not None:
        warn(
            f"ignoring hunt.poc_dryrun from {repo_file}: only {CONFIG_FILE} in the assay home "
            "may turn the report-time PoC dry run on or off"
        )
    if r.driver in TEXT_DRIVERS and not driver_flag:
        values["driver"] = g.driver
        warn(
            f"ignoring hunt.driver {r.driver} from {repo_file}: {r.driver} copies your login or "
            f"key into a box, so only {CONFIG_FILE} in the assay home or --driver may select it "
            "(AD-093)"
        )
    for name in CEILING_FIELDS:
        rv, gv = getattr(r, name), getattr(g, name)
        if rv is not None and gv is not None and rv > gv:
            values[name] = gv
            warn(
                f"ignoring hunt.{name}={rv} from {repo_file}: it is above your global {gv}; "
                "a repository can only lower a ceiling (a flag can raise it)"
            )
    return HuntConfig(**values)


def hunt_for(
    repo_cfg: FileConfig | None,
    repo_file: Path | str | None = None,
    driver: str | None = None,
) -> HuntConfig | None:
    """The merged `hunt` block for the commands that resolve settings (hunt, triage, fix-guide)."""
    glob = load_global()
    if repo_cfg is None and glob.hunt is None:
        return None
    return merge_hunt(
        repo_cfg.hunt if repo_cfg else None,
        glob.hunt,
        repo_file=repo_file or "assay.yaml",
        driver_flag=driver,
    )


def pick(name: str, flag: Any, repo: Any, glob: Any, default: Any) -> tuple[str, Any, str]:
    """`(name, value, origin)` for one field: the first layer that is not None wins."""
    for origin, value in (("flag", flag), ("repo", repo), ("global", glob)):
        if value is not None:
            return name, value, origin
    return name, default, "default"


def effective_config(
    repo: SharedConfig | None,
    glob: GlobalConfig | None,
    flags: Mapping[str, Any] | None = None,
) -> list[tuple[str, Any, str]]:
    """Every merged field with its origin, in a stable order. `flags` uses the same dotted names
    (`fail_on`, `hunt.max_usd`, ...)."""
    repo = repo or SharedConfig()
    glob = glob or GlobalConfig()
    flags = flags or {}
    rows: list[tuple[str, Any, str]] = []

    def add(name: str, rv: Any, gv: Any, default: Any = None) -> None:
        rows.append(pick(name, flags.get(name), rv, gv, default))

    add("fail_on", repo.fail_on, glob.fail_on, DEFAULT_FAIL_ON)
    add("tools", repo.tools, glob.tools, default_tools())
    add("lang", repo.lang, glob.lang, "en")
    rows.extend(_rules_rows(repo, glob, flags))
    rm, gm = repo.memory, glob.memory
    add("memory.enabled", rm.enabled if rm else None, gm.enabled if gm else None, True)
    add(
        "memory.max_chars",
        rm.max_chars if rm else None,
        gm.max_chars if gm else None,
        DEFAULT_MEMORY_CHARS,
    )
    merged = merge_hunt(repo.hunt, glob.hunt, warn=lambda _m: None)
    for name in HUNT_FIELDS:
        rv = getattr(repo.hunt, name) if repo.hunt else None
        gv = getattr(glob.hunt, name) if glob.hunt else None
        if rv is not None and name == "api_key_env":
            rv = None  # a repository never chooses the key variable
        elif rv is not None and getattr(merged, name) != rv:
            rv = None  # dropped by the criterion 29 rules
        value = getattr(merged, name)
        n, v, o = pick(f"hunt.{name}", flags.get(f"hunt.{name}"), rv, gv, None)
        rows.append((n, v if o != "default" else value, o))
    gw = glob.wordlists
    rows.append(("wordlists.source", gw.source if gw else None, "global" if gw else "default"))
    if gw and gw.dir:
        rows.append(("wordlists.dir", gw.dir, "global"))
    rp, gp = repo.paths, glob.paths
    for name in ("include", "exclude", "git_ignored", "skip", "scan"):
        rv = getattr(rp, name) if rp else None
        gv = getattr(gp, name) if gp else None
        rows.append(pick(f"paths.{name}", None, rv, gv, None))
    rows.extend(_comment_rows(repo, glob, flags))
    return rows


def _rules_rows(
    repo: SharedConfig, glob: GlobalConfig, flags: Mapping[str, Any]
) -> list[tuple[str, Any, str]]:
    """`codeql.suite` and `semgrep.rulesets` with their origin; the repository counts only where
    it broadens (app-controls S1)."""
    from assay import rules

    def get(cfg: SharedConfig, block: str, key: str) -> Any:
        sub = getattr(cfg, block)
        return getattr(sub, key) if sub is not None else None

    rows: list[tuple[str, Any, str]] = []
    trusted = flags.get("codeql.suite") or get(glob, "codeql", "suite")
    final, _ = rules.resolve_suite(trusted, get(repo, "codeql", "suite"))
    origin = (
        "flag"
        if flags.get("codeql.suite")
        else "repo"
        if final != (trusted or rules.DEFAULT_SUITE)
        else "global"
        if trusted
        else "default"
    )
    rows.append(("codeql.suite", final, origin))
    trusted_sets = flags.get("semgrep.rulesets") or get(glob, "semgrep", "rulesets")
    final_sets, _ = rules.resolve_rulesets(trusted_sets, get(repo, "semgrep", "rulesets"))
    base = list(trusted_sets) if trusted_sets else list(rules.DEFAULT_RULESETS)
    origin = (
        "flag"
        if flags.get("semgrep.rulesets")
        else "repo"
        if final_sets != base
        else "global"
        if trusted_sets
        else "default"
    )
    rows.append(("semgrep.rulesets", final_sets, origin))
    return rows


def _comment_rows(
    repo: SharedConfig, glob: GlobalConfig, flags: Mapping[str, Any]
) -> list[tuple[str, Any, str]]:
    """`comment.*` with its origin. The repository counts only where it may apply (it can only
    make the comment more verbose, AD-132), so a value it set that was ignored shows its trusted
    origin."""
    from assay.comment_keys import KEYS
    from assay.comment_policy import effective

    given = {k: flags[f"comment.{k}"] for k in KEYS if flags.get(f"comment.{k}") is not None}
    mute = lambda _m: None  # noqa: E731
    trusted = effective(given, None, glob.comment, None, warn=mute)
    final = effective(given, None, glob.comment, repo.comment, warn=mute)
    rows: list[tuple[str, Any, str]] = []
    for key in KEYS:
        value = getattr(final, key)
        value = list(value) if isinstance(value, tuple) else value
        if key in given:
            origin = "flag"
        elif getattr(final, key) != getattr(trusted, key):
            origin = "repo"
        elif glob.comment is not None and getattr(glob.comment, key) is not None:
            origin = "global"
        else:
            origin = "default"
        rows.append((f"comment.{key}", value, origin))
    return rows


def memory_settings(
    repo: SharedConfig | None, glob: GlobalConfig | None, no_memory: bool = False
) -> tuple[bool, int]:
    """`(enabled, max_chars)` by the merge rule; `--no-memory` turns it off."""
    values = {n: v for n, v, _ in effective_config(repo, glob)}
    enabled = bool(values["memory.enabled"]) and not no_memory
    return enabled, int(values["memory.max_chars"])


def _plain(value: Any) -> Any:
    return value.model_dump() if hasattr(value, "model_dump") else value


def render_config(rows: list[tuple[str, Any, str]], as_json: bool) -> str:
    """`--show` output: one line per field, `name = value  (origin)`; or JSON."""
    import json

    if as_json:
        return json.dumps(
            {n: {"value": _plain(v), "origin": o} for n, v, o in rows}, indent=2, sort_keys=False
        )
    return "\n".join(f"{n} = {json.dumps(_plain(v))}  ({o})" for n, v, o in rows)
