"""The setup wizards (global-config door 4): `assay config` writes `~/.assay/config.yaml`.

A wizard asks with typer prompts, each question with a default and a short explanation. It
refuses without a terminal unless every answer arrives by flag (criterion 21), and it never asks
for, nor writes, the value of an API key: only the name of the environment variable that holds
it (criterion 17). The rules (what is required, what a variable name may look like, the file it
writes) are plain functions; only `run_config_wizard` talks to the terminal."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer
import yaml

from assay.config import HUNT_DRIVERS, LANGS, UsageError, parse_tools
from assay.globalconfig import global_config_path, load_global, parse_global
from assay.home import ensure_home, write_private
from assay.hunt.settings import DEFAULT_BASE_URL, NEEDS_USD, is_local_url

DEFAULT_DRIVER = "openai"
DEFAULT_MINUTES = 30.0
DEFAULT_STEPS = 40
DEFAULT_USD = 5.0
DEFAULT_KEY_ENV = {"anthropic": "ANTHROPIC_API_KEY"}
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# shapes of a key value pasted where a variable name belongs (never echoed back)
SECRET_SHAPES = (re.compile(r"^(sk|pk|ghp|gho|ghs|github_pat|xox[a-z]|AKIA|AIza)[-_A-Za-z0-9]"),)


def stdin_is_tty() -> bool:
    """A seam for tests: a wizard asks only when a person can answer."""
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def check_key_env_name(value: str) -> str:
    """The name of an environment variable, or a `UsageError` that does not echo the input (it
    may be a key value pasted by mistake)."""
    value = value.strip()
    if (
        not NAME_RE.fullmatch(value)
        or any(p.match(value) for p in SECRET_SHAPES)
        or (len(value) > 40 and not value.isupper())
    ):
        raise UsageError(
            "that is not an environment variable name (a name looks like MY_API_KEY). "
            "Give the name of the variable that holds the key, never the key itself"
        )
    return value


@dataclass
class ConfigFlags:
    """Every answer the config wizard can take from a flag (None: ask)."""

    driver: str | None = None
    model: str | None = None
    max_minutes: float | None = None
    max_steps: int | None = None
    max_usd: float | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    price_input: float | None = None
    price_output: float | None = None
    lang: str | None = None
    tools: str | None = None
    wordlists: str | None = None
    skip: str | None = None  # scope presets to skip: "tests,docs" or "none"
    yes: bool = False


def price_required(driver: str, base_url: str | None) -> bool:
    """AD-070: `anthropic` always needs a price; `openai` only with a remote `base_url`."""
    if driver == "anthropic":
        return True
    if driver == "openai":
        return not is_local_url(base_url or DEFAULT_BASE_URL["openai"])
    return False


def usd_required(driver: str, base_url: str | None, price_given: bool) -> bool:
    if driver in NEEDS_USD:
        return True
    return driver == "openai" and (price_given or not is_local_url(base_url or ""))


def missing_flags(flags: ConfigFlags) -> list[str]:
    """Without a terminal: the flags still needed for `flags` to be a complete set of answers."""
    missing: list[str] = []
    if flags.driver is None:
        return ["--driver", "--model"] if flags.model is None else ["--driver"]
    if flags.model is None:
        missing.append("--model")
    if flags.driver in ("anthropic", "openai") and price_required(flags.driver, flags.base_url):
        if flags.price_input is None:
            missing.append("--price-input")
        if flags.price_output is None:
            missing.append("--price-output")
    price_given = flags.price_input is not None
    if flags.max_usd is None and usd_required(flags.driver, flags.base_url, price_given):
        missing.append("--max-usd")
    return missing


def build_global(
    existing: dict[str, Any],
    *,
    driver: str,
    model: str,
    max_minutes: float,
    max_steps: int,
    max_usd: float | None,
    base_url: str | None,
    api_key_env: str | None,
    price: tuple[float, float] | None,
    lang: str | None,
    tools: list[str] | None,
) -> dict[str, Any]:
    """Pure: the new content of `config.yaml`, keeping the keys the wizard does not ask
    (`paths`, `memory`, `fail_on`). Raises `UsageError` when the result is not a valid file."""
    data = dict(existing)
    hunt: dict[str, Any] = {"driver": driver, "model": model}
    hunt["max_minutes"] = max_minutes
    hunt["max_steps"] = max_steps
    if max_usd is not None:
        hunt["max_usd"] = max_usd
    if base_url:
        hunt["base_url"] = base_url
    if api_key_env:
        hunt["api_key_env"] = check_key_env_name(api_key_env)
    if price is not None:
        hunt["price"] = {"input_per_mtok": price[0], "output_per_mtok": price[1]}
    data["hunt"] = hunt
    if lang is not None:
        data["lang"] = lang
    if tools is not None:
        data["tools"] = tools
    else:
        data.pop("tools", None)
    parse_global(data, global_config_path())  # validates: unknown key, bad value
    return data


def _ask(
    text: str, default: Any = None, *, cast: Callable[[str], Any] | None = None, help_: str = ""
) -> Any:
    if help_:
        typer.echo(f"  {help_}")
    while True:
        raw = typer.prompt(text, default=default if default is not None else "", show_default=True)
        raw = str(raw).strip()
        try:
            return cast(raw) if cast else raw
        except (ValueError, UsageError) as exc:
            typer.echo(f"  invalid: {exc}", err=True)


def _number(kind: type, positive: bool = True) -> Callable[[str], Any]:
    def parse(raw: str) -> Any:
        value = kind(raw)
        if positive and value <= 0:
            raise ValueError("must be greater than 0")
        return value

    return parse


def _optional(inner: Callable[[str], Any]) -> Callable[[str], Any]:
    return lambda raw: None if raw == "" else inner(raw)


def _choice(options: tuple[str, ...]) -> Callable[[str], str]:
    def parse(raw: str) -> str:
        if raw not in options:
            raise ValueError(f"choose one of {', '.join(options)}")
        return raw

    return parse


def _nonempty(raw: str) -> str:
    if not raw:
        raise ValueError("an answer is required")
    return raw


def run_config_wizard(
    flags: ConfigFlags,
    *,
    tty: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """`assay config` without `--show`. Exit 0 written, 2 invalid answer or no terminal."""
    tty = stdin_is_tty() if tty is None else tty
    env = os.environ if env is None else env
    try:
        if not tty:
            missing = missing_flags(flags)
            if missing:
                raise UsageError(
                    "no terminal to ask the questions: pass "
                    + ", ".join(missing)
                    + " (or run assay config in a terminal)"
                )
        ensure_home()
        path = global_config_path()
        current = load_global(path)
        existing: dict[str, Any] = {}
        if path.is_file():
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            existing = loaded if isinstance(loaded, dict) else {}
        old = current.hunt
        answers = _collect(flags, tty, env, old.model_dump() if old else {}, current.lang)
        data = build_global(existing, **answers)
        _scope_answer(data, flags, tty, path)
        text = yaml.safe_dump(data, sort_keys=False)
        if tty and not flags.yes:
            typer.echo(f"\n{path} will contain:\n\n{text}")
            if not typer.confirm("Write it?", default=True):
                typer.echo("nothing written")
                return 0
        write_private(path, text)
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        return 2
    except typer.Abort:
        print("assay: error: no answer (input ended)", file=sys.stderr)
        return 2
    typer.echo(f"wrote {path}")
    return _wordlists_step(flags, tty)


def _scope_answer(data: dict[str, Any], flags: ConfigFlags, tty: bool, path: Path) -> None:
    """Scope presets (AD-120): `--skip` or the question set `paths.skip`; absent, the file's own
    value stays. A preset the user now skips is taken out of `paths.scan`."""
    from assay.preset_prompt import ask_skip, parse_presets
    from assay.scope import GlobError

    paths = dict(data.get("paths") or {})
    try:
        if flags.skip is not None:
            skip = parse_presets(flags.skip)
        elif tty:
            skip = ask_skip(list(paths.get("skip") or []))
        else:
            return
    except GlobError as exc:
        raise UsageError(str(exc)) from exc
    if skip:
        paths["skip"] = skip
    else:
        paths.pop("skip", None)
    if paths.get("scan"):
        paths["scan"] = [p for p in paths["scan"] if p not in skip] or None
        if paths["scan"] is None:
            del paths["scan"]
    if paths:
        data["paths"] = paths
    else:
        data.pop("paths", None)
    parse_global(data, path)


def _wordlists_step(flags: ConfigFlags, tty: bool) -> int:
    """Ask which wordlists the attack box gets, then install them (AD-097). Without a terminal
    only `--wordlists` triggers it."""
    from assay.wordlists import CHOICES, configured, run_wordlists_install

    choice = flags.wordlists
    if choice is None and tty:
        current = configured()
        default = current.source if current and current.source in CHOICES else "curated"
        try:
            choice = _ask(
                "Wordlists for the attack box (none, curated, full)",
                default,
                cast=_choice(CHOICES),
                help_="curated: a pinned SecLists subset, about 10 MB (recommended). "
                "full: the whole SecLists, about 2 GB. none: nothing is installed.",
            )
        except typer.Abort:
            return 0
        if current and current.source == choice:
            return 0  # unchanged: do not download again
    if choice is None:
        return 0
    if choice not in CHOICES:
        print(
            f"assay: error: unknown wordlists {choice!r}; use {', '.join(CHOICES)}", file=sys.stderr
        )
        return 2
    return run_wordlists_install(choice, None, [], yes=flags.yes)


def _collect(
    flags: ConfigFlags, tty: bool, env: Mapping[str, str], old: dict[str, Any], old_lang: str | None
) -> dict[str, Any]:
    def pick(given: Any, ask: Callable[[], Any], default: Any) -> Any:
        if given is not None:
            return given
        return ask() if tty else default

    if flags.driver is not None and flags.driver not in HUNT_DRIVERS:
        raise UsageError(f"unknown driver {flags.driver!r}; use {', '.join(HUNT_DRIVERS)}")
    driver = pick(
        flags.driver,
        lambda: _ask(
            "Driver",
            old.get("driver") or DEFAULT_DRIVER,
            cast=_choice(HUNT_DRIVERS),
            help_="Who runs the hunter and the judge: " + ", ".join(HUNT_DRIVERS),
        ),
        DEFAULT_DRIVER,
    )
    model = pick(
        flags.model,
        lambda: _ask("Model", old.get("model") or "", cast=_nonempty, help_="Model name."),
        "",
    )
    minutes = pick(
        flags.max_minutes,
        lambda: _ask(
            "Ceiling: minutes per hunt",
            old.get("max_minutes") or DEFAULT_MINUTES,
            cast=_number(float),
        ),
        DEFAULT_MINUTES,
    )
    steps = pick(
        flags.max_steps,
        lambda: _ask(
            "Ceiling: steps per hunt", old.get("max_steps") or DEFAULT_STEPS, cast=_number(int)
        ),
        DEFAULT_STEPS,
    )
    api_driver = driver in ("openai", "anthropic")
    base_url: str | None = None
    if api_driver:
        base_url = pick(
            flags.base_url,
            lambda: (
                _ask(
                    "Base URL (blank: the driver's default)",
                    old.get("base_url") or "",
                    help_="A local server (Ollama, LM Studio, vLLM) or another provider.",
                )
                or None
            ),
            old.get("base_url"),
        )
    price: tuple[float, float] | None = None
    if api_driver:
        old_price = old.get("price") or {}
        if flags.price_input is not None or flags.price_output is not None:
            price = (flags.price_input or 0.0, flags.price_output or 0.0)
        elif price_required(driver, base_url) and tty:
            typer.echo("  This driver reports no cost: give the price per million tokens.")
            price = (
                _ask(
                    "Price: USD per million input tokens",
                    old_price.get("input_per_mtok") or "",
                    cast=_number(float, positive=False),
                ),
                _ask(
                    "Price: USD per million output tokens",
                    old_price.get("output_per_mtok") or "",
                    cast=_number(float, positive=False),
                ),
            )
    price_given = price is not None
    max_usd = flags.max_usd
    if max_usd is None and tty:
        required = usd_required(driver, base_url, price_given)
        got = _ask(
            "Ceiling: USD per hunt" + ("" if required else " (blank: none)"),
            old.get("max_usd") or (DEFAULT_USD if required else ""),
            cast=_number(float) if required else _optional(_number(float)),
        )
        max_usd = got
    key_env: str | None = None
    if api_driver:
        default_key = old.get("api_key_env") or DEFAULT_KEY_ENV.get(driver, "")
        if flags.api_key_env is not None:
            key_env = check_key_env_name(flags.api_key_env)
            _warn_missing(key_env, env)
        elif tty:
            key_env = _ask_key_env(default_key, env)
        else:
            key_env = default_key or None
    lang = pick(
        flags.lang,
        lambda: _ask("Language of reports", old_lang or "en", cast=_choice(LANGS)),
        None,
    )
    if lang is not None and lang not in LANGS:
        raise UsageError(f"unknown language {lang!r}; use {', '.join(LANGS)}")
    tools: list[str] | None = None
    if flags.tools is not None:
        tools = None if flags.tools == "all" else parse_tools(flags.tools)
    elif tty:
        got = _ask(
            "Tools to run by default (comma separated, or all)",
            "all",
            help_="Narrower than the default only when you never want the others.",
        )
        tools = None if got == "all" else parse_tools(got)
    return {
        "driver": driver,
        "model": model,
        "max_minutes": minutes,
        "max_steps": steps,
        "max_usd": max_usd,
        "base_url": base_url,
        "api_key_env": key_env,
        "price": price,
        "lang": lang,
        "tools": tools,
    }


def _warn_missing(name: str, env: Mapping[str, str]) -> bool:
    """Warn when the variable is not set in this shell; True when it is set."""
    if env.get(name, "").strip():
        return True
    print(f"assay: warning: environment variable {name} is not set in this shell", file=sys.stderr)
    return False


def _ask_key_env(default: str, env: Mapping[str, str]) -> str | None:
    """Criterion 17: only the variable's name; a missing variable warns and asks."""
    while True:
        name = _ask(
            "Environment variable that holds the API key (blank: none)",
            default,
            help_="Name only. The key itself is never asked for and never written.",
        )
        if not name:
            return None
        try:
            name = check_key_env_name(name)
        except UsageError as exc:
            typer.echo(f"  invalid: {exc}", err=True)
            continue
        if env.get(name, "").strip():
            return name
        _warn_missing(name, env)
        if typer.confirm(f"{name} is not set. Write it anyway?", default=True):
            return name
