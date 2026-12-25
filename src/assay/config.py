"""`assay.yaml` and the scan options. Anything invalid is a `UsageError`: exit 2, one line."""

from __future__ import annotations

import os
import re
import shlex
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    field_validator,
    model_validator,
)

from assay import rules
from assay.comment_keys import CommentConfig
from assay.gate import DEFAULT_FAIL_ON, FAIL_ON_CHOICES
from assay.jsonguard import yaml_load
from assay.model import KINDS
from assay.scope import GIT_IGNORED_CHOICES, GlobError, check_glob, check_presets

TOOLS = (
    "trivy",
    "gitleaks",
    "trufflehog",
    "semgrep",
    "codeql",
    "zizmor",
    "zap",
    "nuclei",
    "supply-chain",
    "osv",
    "agent-config",
    "sqlmap",
    "params",
    "dalfox",
    "opengrep",
    "checkov",
    "kube-linter",
    "controls",
    "licenses",
    "canary",
)
# valid names that no default list includes: they run only when named (AD-188, AD-253)
OPT_IN_TOOLS = (
    "codeql",
    "sqlmap",
    "params",
    "dalfox",
    "opengrep",
    "checkov",
    "kube-linter",
    "controls",
    "licenses",
    "canary",
)
CONFIG_NAME = "assay.yaml"
DEFAULT_TOOLS_ENV = "ASSAY_DEFAULT_TOOLS"  # set by the image (door 10) to leave codeql out


class UsageError(Exception):
    """Bad target, flag, or configuration. The message is one line."""


class Ready(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = "/"
    status: int = 200
    timeout_s: int = Field(default=180, gt=0)


DEFAULT_SEND = "Authorization: Bearer {token}"
LOGOUT_PATTERN = "logout|signout|sign_out|log_out"  # always excluded from an authenticated scan
_HEADER_LINE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+:\s*\S")


def header_line_ok(value: str) -> bool:
    """A complete header line: `Name: value`."""
    return _HEADER_LINE.match(value) is not None


def _regex(value: str, what: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        raise ValueError(f"{what} is not a valid regex: {exc}") from exc
    return value


class _AuthBase(BaseModel):
    """Keys every `run.auth` method accepts (authenticated-target door 1)."""

    model_config = ConfigDict(extra="forbid")
    logged_out: str = "status:401"
    exclude: list[str] = Field(default_factory=list)
    visit: list[str] = Field(default_factory=list)

    @field_validator("visit")
    @classmethod
    def _visit(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item.startswith("/") or re.search(r"\s", item):
                raise ValueError(f"visit entry {item!r} must be a path under base_url, e.g. /x")
        return value

    @field_validator("logged_out")
    @classmethod
    def _logged_out(cls, value: str) -> str:
        if re.fullmatch(r"status:\d{3}", value):
            return value
        if value.startswith("regex:") and len(value) > len("regex:"):
            _regex(value.removeprefix("regex:"), "logged_out")
            return value
        raise ValueError("must be status:<code> or regex:<pattern>")

    @field_validator("exclude")
    @classmethod
    def _exclude(cls, value: list[str]) -> list[str]:
        for item in value:
            _regex(item, "exclude entry")
        return value


def _send(value: str | None) -> str | None:
    if value is not None and ("{token}" not in value or not _HEADER_LINE.match(value)):
        raise ValueError('must look like "Header-Name: value" and contain {token}')
    return value


class LogTokenAuth(_AuthBase):
    method: Literal["log_token"]
    service: str
    token_regex: str
    send: str = DEFAULT_SEND
    users: Any = None  # only here to refuse `users.other` by name (access-probes door 1)

    @field_validator("users")
    @classmethod
    def _no_users(cls, value: Any) -> Any:
        if value is not None:
            raise ValueError(
                "users.other is not allowed with method log_token (a log token is one identity)"
            )
        return value

    @field_validator("token_regex")
    @classmethod
    def _token_regex(cls, value: str) -> str:
        if re.compile(_regex(value, "token_regex")).groups < 1:
            raise ValueError("needs a capture group: group 1 is the token")
        return value

    @field_validator("send")
    @classmethod
    def _check_send(cls, value: str) -> str:
        return _send(value) or DEFAULT_SEND


class LoginFields(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    password: str


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    password: str


class LoginUsers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: Credentials
    admin: Credentials | None = None
    # access-probes door 1: a second account with the privilege of `user` (not `admin`: an admin
    # reading a user's object is not broken access control)
    other: Credentials | None = None

    @model_validator(mode="after")
    def _other_differs(self) -> LoginUsers:
        if self.other is not None and self.other.username == self.user.username:
            raise ValueError("users.other must be a different account than users.user")
        return self


class LoginAuth(_AuthBase):
    method: Literal["login"]
    url: str
    format: Literal["json", "form"]
    fields: LoginFields
    token_from: str
    send: str | None = None
    users: LoginUsers

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("must be a path under base_url, starting with /")
        return value

    @field_validator("token_from")
    @classmethod
    def _token_from(cls, value: str) -> str:
        kind, _, name = value.partition(":")
        if kind not in ("json", "cookie", "header") or not name:
            raise ValueError("must be json:<path>, cookie:<name> or header:<name>")
        return value

    @field_validator("send")
    @classmethod
    def _check_send(cls, value: str | None) -> str | None:
        return _send(value)


class HeaderEnv(BaseModel):
    model_config = ConfigDict(extra="forbid")
    header_env: str

    @field_validator("header_env")
    @classmethod
    def _name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
            raise ValueError("must be an environment variable name")
        return value


class HeaderUsers(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: HeaderEnv
    admin: HeaderEnv | None = None
    other: HeaderEnv | None = None  # access-probes door 1

    @model_validator(mode="after")
    def _other_differs(self) -> HeaderUsers:
        if self.other is not None and self.other.header_env == self.user.header_env:
            raise ValueError("users.other.header_env must differ from users.user.header_env")
        return self


class HeaderAuth(_AuthBase):
    method: Literal["header"]
    users: HeaderUsers


# `other` (access-probes) is a peer of `user` and is kept out of this tuple on purpose: ZAP and the
# hunter see `user` and `admin` only (AD-327)
AUTH_IDENTITIES = ("user", "admin")
OTHER_IDENTITY = "other"


def header_values(
    auth: HeaderAuth, env: Mapping[str, str], names: tuple[str, ...] = AUTH_IDENTITIES
) -> dict[str, str]:
    """Identity -> the header read from its variable (empty values are skipped)."""
    values = {}
    for name in names:
        spec = getattr(auth.users, name)
        if spec is not None and env.get(spec.header_env, "").strip():
            values[name] = env[spec.header_env].strip()
    return values


def missing_header_env(auth: HeaderAuth, env: Mapping[str, str]) -> str | None:
    """The first variable that is unset, empty or not a `Name: value` header."""
    for name in AUTH_IDENTITIES:
        spec = getattr(auth.users, name)
        if spec is not None and not header_line_ok(env.get(spec.header_env, "").strip()):
            return spec.header_env
    return None


AuthConfig = Annotated[LogTokenAuth | LoginAuth | HeaderAuth, Field(discriminator="method")]


class SqlmapConfig(BaseModel):
    """`run.sqlmap` (AD-188): the caps and, only here, how hard sqlmap tests. It matters only when
    `sqlmap` is named in the tools. The default is level 2, risk 1 (AD-194): level 1 does not find
    the juice-shop search injection; risk stays 1 (risk 2-3 adds heavy and OR payloads) and level
    3 or risk 2-3 are one explicit key away. The file is the scanned repository's `assay.yaml`."""

    model_config = ConfigDict(extra="forbid")
    level: int = Field(default=2, ge=1, le=5)
    risk: int = Field(default=1, ge=1, le=3)
    max_targets: int = Field(default=10, ge=1, le=50)
    target_seconds: int = Field(default=300, ge=30, le=1800)
    total_seconds: int = Field(default=1800, ge=60, le=7200)


class ParamsConfig(BaseModel):
    """`run.params` (param-xss door 1, AD-341): the caps of hidden-parameter discovery. Set only in
    the scanned repository's config, like `run.sqlmap`; there is no CLI flag for them."""

    model_config = ConfigDict(extra="forbid")
    max_paths: int = Field(default=20, ge=1, le=100)
    max_names: int = Field(default=1000, ge=50, le=10000)
    batch_size: int = Field(default=40, ge=5, le=100)
    max_requests: int = Field(default=1500, ge=100, le=20000)
    total_seconds: int = Field(default=300, ge=60, le=3600)


class DalfoxConfig(BaseModel):
    """`run.dalfox` (param-xss door 1, AD-344): the caps of the dalfox XSS check."""

    model_config = ConfigDict(extra="forbid")
    max_targets: int = Field(default=10, ge=1, le=50)
    target_seconds: int = Field(default=120, ge=30, le=900)
    total_seconds: int = Field(default=900, ge=60, le=7200)


class CanaryConfig(BaseModel):
    """`run.canary` (AD-337): the caps of the out-of-band callback probe. It matters only when
    `canary` is named in the tools. `hunt` stays false until a real Docker run is recorded
    (AD-340)."""

    model_config = ConfigDict(extra="forbid")
    max_params: int = Field(default=30, ge=1, le=100)
    wait_seconds: int = Field(default=5, ge=1, le=30)
    total_seconds: int = Field(default=300, ge=30, le=1800)
    hunt: bool = False


class RunRecipe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    compose: str
    base_url: str
    ready: Ready = Field(default_factory=Ready)
    auth: AuthConfig | None = None
    sqlmap: SqlmapConfig = Field(default_factory=SqlmapConfig)
    params: ParamsConfig = Field(default_factory=ParamsConfig)
    dalfox: DalfoxConfig = Field(default_factory=DalfoxConfig)
    canary: CanaryConfig = Field(default_factory=CanaryConfig)
    # openapi-dast (AD-314): the keys exist so a recipe naming them is refused, not ignored: the
    # DAST stage does not read them yet (the checks are `assay.dynamic.openapi.check_*`)
    openapi: str | None = None
    openapi_file: str | None = None

    @model_validator(mode="after")
    def _openapi_not_wired(self) -> RunRecipe:
        for key in ("openapi", "openapi_file"):
            if getattr(self, key) is not None:
                raise ValueError(
                    f"run.{key} is not wired into the DAST stage yet "
                    "(T-25 stage wiring pending); remove it"
                )
        return self

    @field_validator("base_url")
    @classmethod
    def _http(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("must start with http:// or https://")
        return value.rstrip("/")


HUNT_DRIVERS = ("openai", "anthropic", "claude-code", "codex", "cursor")


class Price(BaseModel):
    model_config = ConfigDict(extra="forbid")
    input_per_mtok: float = Field(ge=0)
    output_per_mtok: float = Field(ge=0)


class HuntServerConfig(BaseModel):
    """`hunt.server` (hunt-model-server, AD-428): the host command that starts the model server
    when nothing answers at `hunt.base_url`. Global config only: a scanned repository must never be
    able to make Assay start a host process."""

    model_config = ConfigDict(extra="forbid")
    command: list[str] | str
    ready_timeout_s: float = Field(default=600.0, gt=0)
    stop: bool = True
    log: str | None = None

    @field_validator("command")
    @classmethod
    def _command(cls, value: list[str] | str) -> list[str] | str:
        argv = shlex.split(value) if isinstance(value, str) else value
        if not argv or not all(isinstance(a, str) for a in argv) or not argv[0].strip():
            raise ValueError("command must be a non-empty list of strings (or a string)")
        return value

    def argv(self) -> list[str]:
        return shlex.split(self.command) if isinstance(self.command, str) else list(self.command)


class HuntConfig(BaseModel):
    """The `hunt` block of assay.yaml (hunter door 8). Every field is optional here because a flag
    can supply it; `assay.hunt.settings.resolve_hunt` checks the merged result. `api_key_env` names
    a variable: a key itself never goes in the file."""

    model_config = ConfigDict(extra="forbid")
    driver: str | None = None
    model: str | None = None
    max_minutes: float | None = Field(default=None, gt=0)
    max_steps: int | None = Field(default=None, gt=0)
    max_usd: float | None = Field(default=None, gt=0)
    base_url: str | None = None
    api_key_env: str | None = None
    price: Price | None = None
    replay_runs: int | None = Field(default=None, ge=1, le=5)  # hunt-proof, AD-320: global only
    max_tasks: int | None = Field(default=None, ge=1, le=40)  # hunt-tasks, AD-398: global only
    mode: str | None = None  # hunt-tasks, AD-399: `tasks` or `open`, global only
    server: HuntServerConfig | None = None  # hunt-model-server, AD-428: global only
    context_tokens: int | None = None  # hunt-context, AD-435: 0 or 4000..1000000, global only
    poc_dryrun: bool | None = None  # hunt-poc-dryrun, AD-461: default true, global only

    @field_validator("context_tokens")
    @classmethod
    def _context_tokens(cls, value: int | None) -> int | None:
        if value is not None and value != 0 and not 4000 <= value <= 1_000_000:
            raise ValueError("must be 0 (off) or from 4000 to 1000000")
        return value

    @field_validator("mode")
    @classmethod
    def _mode(cls, value: str | None) -> str | None:
        if value is not None and value not in ("tasks", "open"):
            raise ValueError("must be tasks or open")
        return value

    @field_validator("driver")
    @classmethod
    def _driver(cls, value: str | None) -> str | None:
        if value is not None and value not in HUNT_DRIVERS:
            raise ValueError(f"must be one of {', '.join(HUNT_DRIVERS)}")
        return value


class PathsConfig(BaseModel):
    """The `paths` block (scan-scope door 1): which folders the static stage reads. Globs are
    gitignore-style and relative to the target root. Every field is optional: an absent one falls
    through to the next layer (flag > repository file > global file > default)."""

    model_config = ConfigDict(extra="forbid")
    include: list[str] | None = None
    exclude: list[str] | None = None
    git_ignored: str | None = None
    # named presets (assay.scope.PRESETS): `skip` switches one off the scan, `scan` switches it
    # back on (it wins over `skip` of the same layer); a layer overrides the one below it
    skip: list[str] | None = None
    scan: list[str] | None = None

    @field_validator("skip", "scan")
    @classmethod
    def _presets(cls, value: list[str] | None) -> list[str] | None:
        try:
            return check_presets(value) if value is not None else None
        except GlobError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("include", "exclude")
    @classmethod
    def _globs(cls, value: list[str] | None) -> list[str] | None:
        for glob in value or []:
            try:
                check_glob(glob)
            except GlobError as exc:
                raise ValueError(f"invalid glob {exc}") from exc
        return value

    @field_validator("include")
    @classmethod
    def _include_not_empty(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and not value:
            raise ValueError("include is empty: omit it to scan the whole target")
        return value

    @field_validator("git_ignored")
    @classmethod
    def _git_ignored(cls, value: str | None) -> str | None:
        if value is not None and value not in GIT_IGNORED_CHOICES:
            raise ValueError(f"must be one of {', '.join(GIT_IGNORED_CHOICES)}")
        return value


LANGS = ("en", "pt-BR")
DEFAULT_MEMORY_CHARS = 4000


class MemoryConfig(BaseModel):
    """The `memory` block (global-config door 1): `enabled` and the brief's size ceiling."""

    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    max_chars: int | None = Field(default=None, gt=0)


WORDLIST_SOURCES = ("none", "curated", "full", "dir", "urls")


class WordlistsConfig(BaseModel):
    """The `wordlists` block of `~/.assay/config.yaml` only (AD-097): where the attack box's
    `/usr/share/wordlists` comes from. `dir` is a host path the box mounts read-only, so a
    scanned repository's `assay.yaml` may never set it."""

    model_config = ConfigDict(extra="forbid")
    source: Literal["none", "curated", "full", "dir", "urls"] | None = None
    dir: str | None = None

    @model_validator(mode="after")
    def _dir_with_source(self) -> WordlistsConfig:
        if (self.source == "dir") != (self.dir is not None):
            raise ValueError("dir is set when, and only when, source is dir")
        if self.dir is not None and not Path(self.dir).expanduser().is_absolute():
            raise ValueError("dir must be an absolute path")
        if self.dir is not None and ":" in self.dir:
            raise ValueError("dir must not contain a colon (it is passed to docker -v)")
        return self


TRIGGER_KINDS = ("hook-pre-push", "hook-post-commit", "hook-manual", "watch", "schedule")
GLOBAL_ONLY_KEYS = ("triggers", "retention")


def trigger_scoped(kind: str) -> bool:
    """A trigger run covers a few files, except a schedule, which is a full static scan."""
    return kind != "schedule"


class TriggersConfig(BaseModel):
    """The `triggers` block of `~/.assay/config.yaml` only (triggers door 5): a repository file
    that could set `block_on` would let a cloned repository block the owner's pushes."""

    model_config = ConfigDict(extra="forbid")
    block_on: Literal["critical", "high", "medium", "low", "info"] | None = None
    timeout: int | None = Field(default=None, ge=5, le=600)
    events: list[Literal["pre-push", "post-commit"]] | None = None


class RetentionConfig(BaseModel):
    """The `retention` block of `~/.assay/config.yaml` only: runs kept per trigger family;
    `null` means never prune by itself."""

    model_config = ConfigDict(extra="forbid")
    scoped: int | None = Field(default=20, ge=1)
    scheduled: int | None = Field(default=30, ge=1)


class IntelConfig(BaseModel):
    """The `intel` block of `~/.assay/config.yaml` only (AD-118): a scanned repository must not
    be able to turn the network on."""

    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    refresh: bool = False
    max_age_days: int = Field(default=7, ge=1, le=90)
    nvd: bool = False


class OsvConfig(BaseModel):
    """The `osv` block of `~/.assay/config.yaml` only (osv-native, AD-466): `offline` makes the
    `osv` tool read the local dumps and open no socket. A scanned repository cannot choose it."""

    model_config = ConfigDict(extra="forbid")
    mode: Literal["online", "offline"] = "online"


class WallConfig(BaseModel):
    """`alerts.wall` (S7, AD-295): how the NOC wall shows itself. Global config only, like the rest
    of `alerts`: a scanned repository cannot hide a label or turn a sound on."""

    model_config = ConfigDict(extra="forbid")
    show_labels: bool = True  # false: the wall says "project 1", "project 2" (a shared screen)
    sound: bool = False  # true: a short beep on a new malware or KEV alert, after a click


class AlertsConfig(BaseModel):
    """The `alerts` block of `~/.assay/config.yaml` only (AD-261): a scanned repository must not
    be able to switch the project registry on or off."""

    model_config = ConfigDict(extra="forbid")
    registry: bool = True
    mode: Literal["local", "api"] = "local"  # AD-262: `api` sends package names to api.osv.dev
    sources: list[Literal["osv", "kev", "epss", "news", "eol"]] = Field(
        default_factory=lambda: ["osv", "kev", "epss", "news", "eol"]
    )
    # S6 (AD-265): `{source id: on|off}`, written by `assay alerts sources enable|disable`
    source_state: dict[str, Literal["on", "off"]] = Field(default_factory=dict, max_length=200)
    wall: WallConfig = Field(default_factory=WallConfig)
    # S5 (AD-289): one desktop notification after a scheduled update that created a malware or
    # KEV alert; the text holds two counts and no name
    notify: bool = False

    @field_validator("source_state", mode="before")
    @classmethod
    def _yaml_booleans(cls, value: Any) -> Any:
        """YAML 1.1 reads a bare `on`/`off` as a boolean: accept it as the string."""
        if isinstance(value, dict):
            return {
                k: ("on" if v else "off") if isinstance(v, bool) else v for k, v in value.items()
            }
        return value


class DependencyPolicyConfig(BaseModel):
    """The `dependency_policy` block of `~/.assay/config.yaml` (AD-227): cooldown and withdrawn
    warnings on locked dependencies. A scanned repository may only raise `cooldown_days`."""

    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    cooldown_days: int = Field(default=7, ge=0, le=365)
    stale_days: int = Field(default=1095, ge=0, le=3650)
    max_lookups: int = Field(default=1000, ge=1, le=2000)
    total_seconds: int = Field(default=120, ge=10, le=3600)
    private_modules: list[str] = Field(default_factory=list, max_length=200)

    @field_validator("private_modules")
    @classmethod
    def _globs(cls, value: list[str]) -> list[str]:
        for glob in value:
            if not glob or len(glob) > 200 or any(c.isspace() or ord(c) < 32 for c in glob):
                raise ValueError("private_modules entries are non-empty globs without spaces")
        return value


class NoiseConfig(BaseModel):
    """The `noise` block of `~/.assay/config.yaml` only (AD-131): a scanned repository must not be
    able to change what the gate counts."""

    model_config = ConfigDict(extra="forbid")
    gate_ignore_below: str | None = None

    @field_validator("gate_ignore_below")
    @classmethod
    def _below(cls, value: str | None) -> str | None:
        from assay.noise.policy import parse

        return value if value is None else parse(value)


class AgentConfigBlock(BaseModel):
    """The `agent_config` block of `~/.assay/config.yaml` only (AD-204): the MCP allowlist a scanned
    repository must not be able to loosen."""

    model_config = ConfigDict(extra="forbid")
    mcp_allow: list[dict[str, Any]] | None = None
    mcp_allow_enforce: bool | None = None

    @field_validator("mcp_allow")
    @classmethod
    def _allow(cls, value: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        from assay.agent_config.policy import PolicyError, parse_entries

        try:
            if value is not None:
                parse_entries(value, "agent_config.mcp_allow")
        except PolicyError as exc:
            raise ValueError(str(exc)) from exc
        return value


class CodeqlConfig(BaseModel):
    """`codeql.suite` (app-controls S1): a repository's value can only broaden the suite."""

    model_config = ConfigDict(extra="forbid")
    suite: str | None = None

    @field_validator("suite")
    @classmethod
    def _suite(cls, value: str | None) -> str | None:
        return None if value is None else rules.check_suite(value)


class SemgrepConfig(BaseModel):
    """`semgrep.rulesets` (app-controls S1): a repository's names can only add."""

    model_config = ConfigDict(extra="forbid")
    rulesets: list[str] | None = None

    @field_validator("rulesets")
    @classmethod
    def _rulesets(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else rules.check_rulesets(value)


class ControlsConfig(BaseModel):
    """`controls.*` (app-controls S3a, criteria 29 and 30). The repository's own file may only add
    to `enabled` and `gate_ids` and turn `gate` on; its `accepted` is never honoured."""

    model_config = ConfigDict(extra="forbid")
    enabled: list[str] | None = None
    gate: bool | None = None
    gate_ids: list[str] | None = None
    accepted: list[dict[str, Any]] | None = None
    probes: bool | None = None  # S3b: the dynamic probes; a repository may only turn them on
    access: bool | None = None  # access-probes (AD-334): a repository may only turn them off

    @field_validator("enabled", "gate_ids")
    @classmethod
    def _ids(cls, value: list[str] | None) -> list[str] | None:
        from assay.controls.catalogue import BY_ID

        for v in value or ():
            if v not in BY_ID:
                raise ValueError(f"unknown control {v!r}")
        return value

    @field_validator("accepted")
    @classmethod
    def _accepted(cls, value: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        from assay.controls.trust import parse_accept

        for i, raw in enumerate(value or ()):
            if parse_accept(raw, "global") is None:
                raise ValueError(
                    f"entry {i + 1} needs a known control id, a reason and an expires date "
                    "(YYYY-MM-DD)"
                )
        return value


class LicensesConfig(BaseModel):
    """`licenses.allow` / `licenses.deny` (sbom-licences S2, AD-313): SPDX ids. Trusted only from
    the user's own config; the repository's `deny` is added and its `allow` is ignored."""

    model_config = ConfigDict(extra="forbid")
    allow: list[str] | None = None
    deny: list[str] | None = None

    @field_validator("allow", "deny")
    @classmethod
    def _ids(cls, value: list[str] | None) -> list[str] | None:
        from assay.tools.licenses import check_ids

        return check_ids(value)


class SharedConfig(BaseModel):
    """The keys the global file and the repository file have in common."""

    model_config = ConfigDict(extra="forbid")
    codeql: CodeqlConfig | None = None
    semgrep: SemgrepConfig | None = None
    controls: ControlsConfig | None = None
    licenses: LicensesConfig | None = None
    paths: PathsConfig | None = None
    fail_on: str | None = None
    tools: list[str] | None = None
    hunt: HuntConfig | None = None
    lang: str | None = None
    memory: MemoryConfig | None = None
    comment: CommentConfig | None = None

    @field_validator("lang")
    @classmethod
    def _lang(cls, value: str | None) -> str | None:
        if value is not None and value not in LANGS:
            raise ValueError(f"must be one of {', '.join(LANGS)}")
        return value

    @field_validator("fail_on")
    @classmethod
    def _fail_on(cls, value: str | None) -> str | None:
        if value is not None and value not in FAIL_ON_CHOICES:
            raise ValueError(f"must be one of {', '.join(FAIL_ON_CHOICES)}")
        return value

    @field_validator("tools")
    @classmethod
    def _tools(cls, value: list[str] | None) -> list[str] | None:
        if value is not None:
            parse_tools(",".join(value))
        return value


class FileConfig(SharedConfig):
    """The repository's `assay.yaml`: the shared keys plus the `run` recipe."""

    run: RunRecipe | None = None
    # AD-227: the raw `dependency_policy` value of the repository file, read by
    # `supply_chain.policy.settings.resolve`; never validated as a block, never a model field
    # (a private attribute, so a repository cannot set it by naming it in the file)
    _repo_dependency_policy: Any = PrivateAttr(default=None)

    @property
    def repo_dependency_policy(self) -> Any:
        return self._repo_dependency_policy


def _first_error(exc: ValidationError) -> str:
    err = exc.errors()[0]
    where = ".".join(str(p) for p in err["loc"]) or "(top level)"
    return f"{where}: {err['msg']}"


MAX_YAML_BYTES = 1024 * 1024  # a real assay.yaml is a few hundred bytes
MAX_YAML_BRACKETS = (
    5_000  # `[` and `{` in a file: more is a nesting bomb (like intel, suppressions)
)


def read_yaml(path: Path) -> Any:
    """The YAML of a config file, for a file a pull request may control: any failure (unreadable,
    over 1 MiB, nested too deep for the parser, not UTF-8, not YAML) is a `UsageError`, never a
    traceback."""
    try:
        with path.open("rb") as handle:
            blob = handle.read(MAX_YAML_BYTES + 1)
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror}") from exc
    if len(blob) > MAX_YAML_BYTES:
        raise UsageError(f"{path} is larger than {MAX_YAML_BYTES // 1024} KiB")
    if blob.count(b"[") + blob.count(b"{") > MAX_YAML_BRACKETS:
        raise UsageError(f"{path} is not valid YAML: nested too deeply")
    try:
        return yaml_load(blob.decode("utf-8"))
    except yaml.YAMLError as exc:
        raise UsageError(f"{path} is not valid YAML: {str(exc).splitlines()[0]}") from exc
    except UnicodeDecodeError as exc:
        raise UsageError(f"{path} is not valid UTF-8") from exc
    except (RecursionError, MemoryError) as exc:
        raise UsageError(f"{path} is not valid YAML: nested too deeply") from exc


def load_config(path: Path) -> FileConfig:
    raw = read_yaml(path)
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise UsageError(f"{path}: must be a mapping")
    if "intel" in raw:  # AD-118: ignored with a warning, never an error and never honoured
        raw = {k: v for k, v in raw.items() if k != "intel"}
        print("ignored: intel in the repository config", file=sys.stderr)
    if "osv" in raw:  # AD-466: online or offline is the operator's choice (AD-092 pattern)
        raw = {k: v for k, v in raw.items() if k != "osv"}
        print(
            f"assay: warning: ignoring osv from {path}: only config.yaml in the assay home may "
            "choose the OSV mode",
            file=sys.stderr,
        )
    if "alerts" in raw:  # AD-261: the project registry is the operator's, like AD-118's keys
        raw = {k: v for k, v in raw.items() if k != "alerts"}
        print("ignored: alerts in the repository config", file=sys.stderr)
    if "agent_config" in raw:  # AD-204: the MCP allowlist is never honoured from a repository
        raw = {k: v for k, v in raw.items() if k != "agent_config"}
        print("ignored: agent_config in the repository config", file=sys.stderr)
    repo_policy = raw.get("dependency_policy")
    if "dependency_policy" in raw:  # AD-227: read apart; only a higher cooldown_days is honoured
        raw = {k: v for k, v in raw.items() if k != "dependency_policy"}
    if "noise" in raw:  # AD-131: the gate policy is never honoured from a repository
        raw = {k: v for k, v in raw.items() if k != "noise"}
        from assay.noise.policy import REPO_WARNING

        print(REPO_WARNING, file=sys.stderr)
    for key in GLOBAL_ONLY_KEYS:
        if key in raw:
            raise UsageError(f"{path}: {key} is only allowed in ~/.assay/config.yaml")
    if "wordlists" in raw:
        # AD-097: a scanned repository never chooses a host path to mount into the attack box
        raw = {k: v for k, v in raw.items() if k != "wordlists"}
        print(
            f"assay: warning: ignoring wordlists from {path}: only config.yaml in the assay "
            "home may choose the wordlists the attack box mounts (AD-097)",
            file=sys.stderr,
        )
    try:
        cfg = FileConfig.model_validate(raw)
    except ValidationError as exc:
        raise UsageError(f"{path}: {_first_error(exc)}") from exc
    cfg._repo_dependency_policy = repo_policy
    return cfg


def parse_recipe(raw: Any, where: str) -> RunRecipe:
    try:
        return RunRecipe.model_validate(raw)
    except ValidationError as exc:
        raise UsageError(f"{where}: run.{_first_error(exc)}") from exc


def parse_tools(value: str) -> list[str]:
    names = [x.strip() for x in value.split(",") if x.strip()]
    unknown = [n for n in names if n not in TOOLS]
    if unknown:
        raise UsageError(f"unknown tool {unknown[0]!r}; valid tools: {', '.join(TOOLS)}")
    if not names:
        raise UsageError("--tools is empty")
    return names


def default_tools() -> list[str]:
    """Every tool but the opt-in ones, or the image's list from ASSAY_DEFAULT_TOOLS. A flag or
    assay.yaml wins."""
    raw = os.environ.get(DEFAULT_TOOLS_ENV)
    if raw is None or not raw.strip():
        return [t for t in TOOLS if t not in OPT_IN_TOOLS]
    return parse_tools(raw)


def parse_kinds(value: str) -> list[str]:
    names = [x.strip() for x in value.split(",") if x.strip()]
    unknown = [n for n in names if n not in KINDS]
    if unknown or not names:
        bad = unknown[0] if unknown else value
        raise UsageError(f"unknown kind {bad!r} for --only; valid kinds: {', '.join(KINDS)}")
    return names


def check_fail_on(value: str) -> str:
    if value not in FAIL_ON_CHOICES:
        raise UsageError(f"invalid --fail-on {value!r}; use one of {', '.join(FAIL_ON_CHOICES)}")
    return value


@dataclass
class ScanOptions:
    """Everything a scan needs, after flags and assay.yaml are merged (a flag wins)."""

    target: str
    ref: str | None = None
    out: Path | None = None  # None: AD-081, a new run folder under the target's .assay/
    sarif: Path | None = None
    rdjson: Path | None = None
    fail_on: str = DEFAULT_FAIL_ON
    config: Path | None = None
    only: list[str] | None = None
    tools: list[str] = field(default_factory=default_tools)
    history: bool = True
    history_refs: str = "all"  # --history-refs: "all" refs (default) or "head" (HEAD ancestry)
    verification: bool = True
    active: bool = False
    recipe: RunRecipe | None = None
    include: list[str] = field(default_factory=list)  # --include globs (add to the file's)
    exclude: list[str] = field(default_factory=list)  # --exclude globs (add to the file's)
    paths: PathsConfig | None = None  # the `paths` block of the repository's assay.yaml
    skip: list[str] = field(default_factory=list)  # --skip presets (override the files)
    scan: list[str] = field(default_factory=list)  # --scan presets (override --skip and the files)
    no_repo_scope: bool = False  # --no-repo-scope: ignore the repository's paths narrowing
    untrusted_repo_config: bool = (
        False  # --untrusted-repo-config: the repo file chooses no scope/tools/gate
    )
    trust_repo_tool_config: bool = False  # --trust-repo-tool-config: honour the repo's tool files
    # the base scan of --baseline-ref: the repository's tool files are off, as in the scan it is for
    harden_tool_config: bool = False
    # --trust-repo-recipe: use the repository's own `run` recipe
    trust_repo_recipe: bool = False
    recipe_untrusted: str | None = None  # the compose path of a recipe that was not used
    static_only: bool = False  # --static-only: never start the target, whatever the recipe says
    recipe_by_flag: bool = False  # the repository's recipe was used on --trust-repo-recipe
    repo_tools: list[str] | None = None  # `tools` as the repository's own file gave it
    repo_fail_on: str | None = None  # `fail_on` as the repository's own file gave it
    include_ignored: bool = False  # --include-ignored: also scan what the repository's git ignores
    # `scan --hunt`: leave the images the dynamic stage built for the hunt; their names
    # go in `kept_images`, which the command's `finally` removes
    keep_target_images: bool = False
    kept_images: list[str] = field(default_factory=list)
    keep_latest: bool = False  # set once `out` is an AD-081 run folder: `.assay/latest` follows it
    recipe_root: Path | None = None  # the directory the recipe's relative paths resolve from
    baseline: Any = (
        None  # a gate.Baseline (--baseline): the exit code covers only what the run adds
    )
    restrict_to: list[str] = field(default_factory=list)  # --restrict-to: intersect the scope
    trigger: str | None = None  # --trigger KIND: recorded as run.trigger
    suppressions: Path | None = None  # --suppressions FILE: outside the target (AD-108)
    intel: bool = False  # --intel: annotate from the vulndb cache, no network (AD-118)
    intel_refresh: bool = False  # --intel-refresh: refresh stale sources first (implies intel)
    noise_gate_ignore_below: str | None = None  # --noise-gate-ignore-below (S7, AD-131)
    mcp_allow: Path | None = None  # --mcp-allow FILE: outside the target (AD-204)
    mcp_allow_enforce: bool = False  # --mcp-allow-enforce: agent-mcp-not-allowed is high
    repo_dependency_policy: Any = None  # the repository's raw `dependency_policy` (AD-227)
    no_registry: bool = False  # --no-registry: leave no snapshot in ~/.assay/projects/ (AD-261)
    # app-controls S1: the trusted layer (flag, global file) and the repository's own value; the
    # scan resolves them (the repository may only broaden) into the effective fields below
    codeql_suite: str | None = None
    semgrep_rulesets: list[str] | None = None
    repo_codeql_suite: str | None = None
    repo_semgrep_rulesets: list[str] | None = None
    # app-controls S3a: `controls.*` from the trusted layer (global config or a --config file) and
    # from the repository's own file (it may only broaden; `accepted` is never honoured)
    controls: ControlsConfig | None = None
    repo_controls: ControlsConfig | None = None
    # sbom-licences S2: same split for `licenses.*` (the repository may only add to `deny`)
    licenses: LicensesConfig | None = None
    repo_licenses: LicensesConfig | None = None
    # scan-speed: --jobs N (None: `max(1, cores - 1)`); --no-cache (S2) skips the result cache
    jobs: int | None = None
    no_cache: bool = False
    # scan-speed S3: Trivy `--offline-scan` (opt-in; it can drop Java transitive findings)
    trivy_offline: bool = False
    # scan-speed S4: --incremental (with --baseline), never the default
    incremental: bool = False

    def as_json(self) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "only": self.only,
            "tools": self.tools,
            "history": self.history,
            "history_refs": self.history_refs,
            "verification": self.verification,
            "active": self.active,
            "recipe": self.recipe is not None,
            "codeql_suite": self.codeql_suite or rules.DEFAULT_SUITE,
            "semgrep_rulesets": self.semgrep_rulesets or list(rules.DEFAULT_RULESETS),
        }
