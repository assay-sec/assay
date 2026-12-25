"""The hunter's sessions (authenticated-target S5, door 3): which variables the attack box gets and
how they reach it without a value ever being in a host argv.

Variables: `ASSAY_AUTH_<IDENTITY>_HEADER` (the ready header, `Name: value`) for every identity
that logged in and, for the `login` method, `ASSAY_AUTH_<IDENTITY>_USERNAME` and `_PASSWORD`.

Mechanism. The long-lived box keeps the values in `/var/tmp/assay-auth.env` (`export NAME='value'`),
copied in with `docker cp` from a file in a private (0700) temp directory that is deleted right
after. `docker cp` keeps the host owner and mode, and the box user (uid 1000) is not that owner, so
the file is mode 0644: the box has no other user and the agent is meant to read these values.
Every `box_exec` sources it first, so a re-login (`target_restart`) only has to replace that
file. A PoC box is a fresh container per run: it gets the values
through `docker create --env-file`, again a 0600 file in a private temp directory deleted right
after the create. Neither path puts a value in a host argv."""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from assay.dynamic.login import LoginOutcome

BOX_ENV_DIR = "/var/tmp"  # noqa: S108 (inside the attack box)
BOX_ENV_FILE = "assay-auth.env"
BOX_ENV_PATH = f"{BOX_ENV_DIR}/{BOX_ENV_FILE}"


def var(identity: str, suffix: str) -> str:
    return f"ASSAY_AUTH_{identity.upper()}_{suffix}"


def _user(auth: Any, identity: str) -> Any:
    """`run.auth.users.<identity>` (`LoginUsers` model or a plain mapping), or None."""
    users = getattr(auth, "users", None)
    if isinstance(users, Mapping):
        return users.get(identity)
    return getattr(users, identity, None)


def _field(entry: Any, name: str) -> str | None:
    value = entry.get(name) if isinstance(entry, Mapping) else getattr(entry, name, None)
    return value if isinstance(value, str) else None


def auth_env(auth: Any, outcome: LoginOutcome) -> dict[str, str]:
    """The variables for the identities that logged in."""
    env: dict[str, str] = {}
    for identity, session in outcome.sessions.items():
        env[var(identity, "HEADER")] = session.header
        if getattr(auth, "method", None) == "login":
            entry = _user(auth, identity)
            for suffix, key in (("USERNAME", "username"), ("PASSWORD", "password")):
                value = _field(entry, key) if entry is not None else None
                if value is not None:
                    env[var(identity, suffix)] = value
    return env


def secret_values(auth: Any, outcome: LoginOutcome) -> list[str]:
    """Everything that must be masked: headers, tokens, credentials."""
    values = [v for s in outcome.sessions.values() for v in (s.header, s.token)]
    return values + list(auth_env(auth, outcome).values())


def brief_note(identities: list[str], method: str | None = None) -> str:
    """For the brief: identities and variable names, never values (criterion 23)."""
    lines = [
        "The target needs a login. The scan's identities are: " + ", ".join(identities) + ".",
        "Their sessions are in environment variables of every box_exec command:",
    ]
    for identity in identities:
        header = var(identity, "HEADER")
        text = (
            f"  {identity}: ${header} holds a ready request header, e.g. "
            f'curl -H "${header}" $TARGET_URL/...'
        )
        if method == "login":
            text += (
                f"; ${var(identity, 'USERNAME')} and ${var(identity, 'PASSWORD')} let you log "
                "in again yourself."
            )
        lines.append(text)
    lines.append(
        "Use the identities to test authorization between users. After target_restart the "
        "variables hold fresh sessions."
    )
    return "\n".join(lines)


def _quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def box_env_text(env: Mapping[str, str]) -> str:
    return "".join(f"export {k}={_quote(v)}\n" for k, v in env.items())


def docker_env_text(env: Mapping[str, str]) -> str:
    return "".join(f"{k}={v}\n" for k, v in env.items())


def check(env: Mapping[str, str]) -> str | None:
    """A reason when a value cannot be carried (one line only)."""
    if any("\n" in v or "\r" in v for v in env.values()):
        return "a session value spans several lines"
    return None


def source_prefix() -> str:
    return f"set -a\n. {BOX_ENV_PATH}\nset +a\n"


@contextlib.contextmanager
def private_file(name: str, text: str, mode: int = 0o600) -> Iterator[Path]:
    """A file in a private (0700) temp directory outside the run directory, deleted on exit."""
    tmp = Path(tempfile.mkdtemp(prefix="assay-auth-"))
    try:
        path = tmp / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        yield path
    finally:
        with contextlib.suppress(OSError):
            shutil.rmtree(tmp)
