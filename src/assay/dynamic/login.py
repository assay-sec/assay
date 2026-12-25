"""The login step (authenticated-target): after `run.ready`, get a session for each identity
(`user`, and `admin` when declared) and prove the target accepts it. Three methods: `log_token`
(the first match of `token_regex` in the service's log), `login` (a POST inside the network) and
`header` (a ready header read from an environment variable). The rules are pure functions; the
Docker calls go through `TargetStack`. Every token, header and password is registered with the
`Redactor` before it is used."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlencode

from assay.config import (
    AUTH_IDENTITIES,
    OTHER_IDENTITY,
    HeaderAuth,
    LoginAuth,
    LogTokenAuth,
    header_values,
)
from assay.dynamic.target import READY_INTERVAL_S, Reply, TargetStack
from assay.jsonguard import loads
from assay.redact import MIN_SECRET_LENGTH, Redactor

AuthSpec = LogTokenAuth | LoginAuth | HeaderAuth
IDENTITIES = AUTH_IDENTITIES


@dataclass(frozen=True)
class Session:
    identity: str
    header: str  # "Name: value", sent on every request
    token: str = field(repr=False)


@dataclass
class LoginOutcome:
    sessions: dict[str, Session] = field(default_factory=dict)
    failure: str | None = None  # the reason, without the "login failed: " prefix

    @property
    def ok(self) -> bool:
        return self.failure is None


def extract_token(log: str, token_regex: str) -> str | None:
    """Group 1 of the first line that matches."""
    pattern = re.compile(token_regex)
    for line in log.splitlines():
        match = pattern.search(line)
        if match and match.group(1):
            return match.group(1)
    return None


def session_header(send: str, token: str) -> str:
    return send.replace("{token}", token)


def is_logged_out(rule: str, status: int | None, body: str) -> bool:
    """`rule` is `status:<code>` or `regex:<pattern>` (run.auth.logged_out)."""
    kind, _, value = rule.partition(":")
    if kind == "status":
        return status == int(value)
    return re.search(value, body) is not None


def identities(auth: AuthSpec) -> list[str]:
    if isinstance(auth, LogTokenAuth):
        return ["user"]
    return [name for name in IDENTITIES if getattr(auth.users, name) is not None]


def ledger_note(auth: AuthSpec) -> str:
    return f"auth: {auth.method}, identities: {', '.join(identities(auth))}"


def default_send(token_from: str) -> str:
    """A cookie token is sent back as a cookie, anything else as a bearer token."""
    kind, _, name = token_from.partition(":")
    return f"Cookie: {name}={{token}}" if kind == "cookie" else "Authorization: Bearer {token}"


def login_body(auth: LoginAuth, username: str, password: str) -> str:
    pairs = {auth.fields.username: username, auth.fields.password: password}
    return json.dumps(pairs) if auth.format == "json" else urlencode(pairs)


def json_path(data: object, path: str) -> str | None:
    """`a.b.0.c` into a parsed JSON value: dict keys and list indexes. Strings and numbers only."""
    for part in path.split("."):
        if isinstance(data, dict) and part in data:
            data = data[part]
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return None
    if isinstance(data, bool) or not isinstance(data, str | int | float):
        return None
    return str(data) or None


def token_from_reply(token_from: str, reply: Reply) -> str | None:
    kind, _, name = token_from.partition(":")
    if kind == "json":
        try:
            return json_path(loads(reply.body), name)
        except ValueError:
            return None
    if kind == "header":
        return next((v for k, v in reply.headers if k.lower() == name.lower() and v), None)
    for key, value in reply.headers:  # cookie
        if key.lower() == "set-cookie":
            cookie, _, _ = value.partition(";")
            cname, eq, cvalue = cookie.partition("=")
            if eq and cname.strip() == name and cvalue.strip():
                return cvalue.strip()
    return None


def _verify(stack: TargetStack, auth: AuthSpec, session: Session, who: str) -> str | None:
    prefix = f"{who}: " if who else ""
    status, body = stack.request(session.header)
    if status is None:
        return f"{prefix}session verification request failed"
    if is_logged_out(auth.logged_out, status, body):
        return f"{prefix}session rejected"
    return None


def _log_token(stack: TargetStack, auth: LogTokenAuth, redactor: Redactor) -> LoginOutcome:
    """Wait up to `ready.timeout_s` for the token, then verify it with one request."""
    deadline = stack.clock.now() + stack.recipe.ready.timeout_s
    token: str | None = None
    while True:
        token = extract_token(stack.service_log(auth.service), auth.token_regex)
        if token is not None or stack.clock.now() >= deadline:
            break
        stack.clock.sleep(READY_INTERVAL_S)
    if token is None:
        return LoginOutcome(failure=f"token not found in {auth.service} log")
    redactor.add(token)
    if len(token) < MIN_SECRET_LENGTH:
        return LoginOutcome(failure="token too short to be masked in the outputs")
    session = Session("user", session_header(auth.send, token), token)
    redactor.add(session.header)
    failure = _verify(stack, auth, session, "")
    return LoginOutcome(failure=failure) if failure else LoginOutcome(sessions={"user": session})


def _login(
    stack: TargetStack, auth: LoginAuth, redactor: Redactor, names: tuple[str, ...] = IDENTITIES
) -> LoginOutcome:
    send = auth.send or default_send(auth.token_from)
    declared = {n: getattr(auth.users, n) for n in names if getattr(auth.users, n)}
    redactor.add(*(c.password for c in declared.values()))  # before any request or write
    for name, creds in declared.items():
        if len(creds.password) < MIN_SECRET_LENGTH:
            return LoginOutcome(failure=f"{name}: password too short to be masked in the outputs")
    outcome = LoginOutcome()
    for name, creds in declared.items():
        reply = stack.post(auth.url, auth.format, login_body(auth, creds.username, creds.password))
        if reply.status is None or not 200 <= reply.status < 400:
            got = f"status {reply.status}" if reply.status is not None else "no answer"
            return LoginOutcome(failure=f"{name}: {got}")
        token = token_from_reply(auth.token_from, reply)
        if token is None:
            return LoginOutcome(failure=f"{name}: missing {auth.token_from}")
        redactor.add(token)
        if len(token) < MIN_SECRET_LENGTH:
            return LoginOutcome(failure=f"{name}: token too short to be masked in the outputs")
        session = Session(name, session_header(send, token), token)
        redactor.add(session.header)
        failure = _verify(stack, auth, session, name)
        if failure:
            return LoginOutcome(failure=failure)
        outcome.sessions[name] = session
    return outcome


def _header(
    stack: TargetStack,
    auth: HeaderAuth,
    redactor: Redactor,
    env: Mapping[str, str],
    names: tuple[str, ...] = IDENTITIES,
) -> LoginOutcome:
    outcome = LoginOutcome()
    values = header_values(auth, env, names)
    for name in names:
        spec = getattr(auth.users, name)
        if spec is not None and name not in values:
            return LoginOutcome(
                failure=f"{name}: environment variable {spec.header_env} is not set"
            )
    for name, header in values.items():
        _, _, value = header.partition(":")
        redactor.add(header, value.strip())
        if len(value.strip()) < MIN_SECRET_LENGTH:
            return LoginOutcome(failure=f"{name}: header value too short to be masked")
        session = Session(name, header, value.strip())
        failure = _verify(stack, auth, session, name)
        if failure:
            return LoginOutcome(failure=failure)
        outcome.sessions[name] = session
    return outcome


def log_in(
    stack: TargetStack,
    auth: AuthSpec,
    redactor: Redactor,
    env: Mapping[str, str] | None = None,
    names: tuple[str, ...] = IDENTITIES,
) -> LoginOutcome:
    """Get and verify the session of every declared identity (of `names`). `env` is where
    `header` reads its variables (the process environment by default)."""
    if isinstance(auth, LogTokenAuth):
        outcome = _log_token(stack, auth, redactor)
    elif isinstance(auth, LoginAuth):
        outcome = _login(stack, auth, redactor, names)
    else:
        outcome = _header(stack, auth, redactor, os.environ if env is None else env, names)
    if outcome.ok:
        wanted = (
            ["user"]
            if isinstance(auth, LogTokenAuth)
            else [n for n in names if getattr(auth.users, n) is not None]
        )
        missing = [n for n in wanted if n not in outcome.sessions]
        if missing:  # never ok with a declared identity dropped (or no session at all)
            return LoginOutcome(failure=f"{missing[0]}: no session")
    return outcome


def declares_other(auth: AuthSpec | None) -> bool:
    """True for a `login` or `header` recipe that names `users.other` (access-probes door 1)."""
    return auth is not None and not isinstance(auth, LogTokenAuth) and auth.users.other is not None


def log_in_other(
    stack: TargetStack,
    auth: AuthSpec,
    redactor: Redactor,
    env: Mapping[str, str] | None = None,
) -> LoginOutcome:
    """Get and verify the session of `users.other` only, with the same token rules, minimum
    length and redaction as `user`. Call it only when `declares_other(auth)`."""
    return log_in(stack, auth, redactor, env, names=(OTHER_IDENTITY,))
