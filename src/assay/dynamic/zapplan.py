"""The ZAP Automation Framework plan Assay generates for each run (authenticated-target door 2).

Every key below was checked against the pinned image (`zap.sh -cmd -autogenmax` lists the keys of
automation add-on 0.62; the authhelper add-on 0.44 docs list `sessionManagement.method: headers`)
and `zap.sh -cmd -autorun <plan>` runs it. Pure: it returns a dict. A session Assay already holds
(`log_token`, `header`) goes in through a `replacer` job (`req_header` rule), which ZAP applies to
every request it sends. For `login` ZAP logs in by itself: the context's `authentication`
(`json`/`form`), `verification` (a logged-out response makes ZAP log in again), `sessionManagement`
and `users`, and the jobs run `user: user`."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import yaml

from assay.config import LOGOUT_PATTERN

CONTEXT = "assay"
WORK_DIR = "/zap/wrk"
PLAN_FILE = "plan.yaml"
REPORT_NAME = "report"  # the `traditional-json` template appends .json
REPORT_FILE = f"{REPORT_NAME}.json"
URLS_FILE = "urls.txt"
USER_NAME = "user"  # the ZAP user the spider jobs and the active scan run as
PLAN_SLACK_MIN = 1  # the plan's maxDuration is a backstop above the sum of the job limits


@dataclass(frozen=True)
class PlanLimits:
    spider_min: int
    passive_wait_min: int
    active_min: int | None  # None: no active scan
    ajax_min: int = 5  # the AJAX spider's own limit, inside the plan's maxDuration

    @property
    def plan_seconds(self) -> int:
        total = self.spider_min + self.ajax_min + self.passive_wait_min + (self.active_min or 0)
        return (total + PLAN_SLACK_MIN) * 60


def scope_url(base_url: str) -> str:
    """`base_url` without its scheme's default port: ZAP writes the links it finds as
    `http://web/about`, so a context of `http://web:80` would leave every one out of scope."""
    parts = urlsplit(base_url)
    default = {"http": 80, "https": 443}.get(parts.scheme)
    if parts.port is None or parts.port != default:
        return base_url
    host = parts.hostname or ""
    return urlunsplit(parts._replace(netloc=f"[{host}]" if ":" in host else host))


def exclude_paths(base_url: str, extra: list[str], authenticated: bool) -> list[str]:
    """ZAP matches `excludePaths` against the whole URL, so a path regex is anchored under
    `base_url`. Logout paths are always excluded when the scan is logged in."""
    patterns = ([LOGOUT_PATTERN] if authenticated else []) + extra
    heads = [re.escape(u) for u in dict.fromkeys((scope_url(base_url), base_url))]
    return [
        f"{head}.*(?:{p}).*" if p == LOGOUT_PATTERN else f"{head}(?:{p}).*"
        for p in patterns
        for head in heads
    ]


def split_header(header: str) -> tuple[str, str]:
    name, _, value = header.partition(":")
    return name.strip(), value.strip()


@dataclass(frozen=True)
class ZapLogin:
    """What ZAP needs to log in by itself (`run.auth.method: login`)."""

    url: str  # the full login URL
    format: str  # json | form
    username_field: str
    password_field: str
    token_from: str
    send: str  # the header, with {token}
    logged_out: str  # status:<code> | regex:<pattern>
    users: dict[str, tuple[str, str]]  # identity -> (username, password)


def logged_out_regex(rule: str) -> str:
    """ZAP matches `loggedOutRegex` against the response header, then the body: a status rule
    matches the status line."""
    kind, _, value = rule.partition(":")
    return rf"^HTTP/\S+ {value}\b" if kind == "status" else value


def login_context(login: ZapLogin) -> dict[str, Any]:
    """The `authentication`, `verification`, `sessionManagement` and `users` of the context."""
    user, password = "{%username%}", "{%password%}"
    if login.format == "json":
        body = json.dumps({login.username_field: user, login.password_field: password})
    else:
        body = f"{login.username_field}={user}&{login.password_field}={password}"
    kind, _, name = login.token_from.partition(":")
    if kind == "cookie":
        session: dict[str, Any] = {"method": "cookie"}
    else:
        token = f"{{%json:{name}%}}" if kind == "json" else f"{{%header:{name}%}}"
        header, value = split_header(login.send)
        session = {"method": "headers", "parameters": {header: value.replace("{token}", token)}}
    return {
        "authentication": {
            "method": login.format,
            "parameters": {"loginRequestUrl": login.url, "loginRequestBody": body},
            "verification": {
                "method": "response",
                "loggedOutRegex": logged_out_regex(login.logged_out),
            },
        },
        "sessionManagement": session,
        "users": [
            {"name": name, "credentials": {"username": u, "password": p}}
            for name, (u, p) in login.users.items()
        ],
    }


def build_plan(
    base_url: str,
    limits: PlanLimits,
    session_header: str | None = None,
    excludes: list[str] | None = None,
    login: ZapLogin | None = None,
    visit: list[str] | None = None,
    openapi: tuple[str, str] | None = None,
) -> dict[str, Any]:
    base_url = scope_url(base_url)
    # a trailing slash bounds ZAP's include prefix: http://web/ never matches web-admin or web:3000
    root = base_url if urlsplit(base_url).path else base_url + "/"
    context: dict[str, Any] = {"name": CONTEXT, "urls": [root]}
    if excludes:
        context["excludePaths"] = list(excludes)
    if login is not None:
        context.update(login_context(login))
    as_user: dict[str, Any] = {"user": USER_NAME} if login is not None else {}
    logged_in = session_header is not None or login is not None
    jobs: list[dict[str, Any]] = []
    if session_header is not None:
        name, value = split_header(session_header)
        jobs.append(
            {
                "type": "replacer",
                "parameters": {"deleteAllRules": True},
                "rules": [
                    {
                        "description": "assay session",
                        "matchType": "req_header",
                        "matchString": name,
                        "matchRegex": False,
                        "replacementString": value,
                    }
                ],
            }
        )
    if openapi is not None:
        # openapi-dast (AD-315): the `openapi` job of the OpenAPI add-on imports the document
        # (`apiUrl` inside the container network, or `apiFile` copied into WORK_DIR) so the spiders
        # and the URL export see the API (docs: zaproxy.org, openapi-support, automation)
        key = "apiFile" if openapi[0] == "file" else "apiUrl"
        jobs.append(
            {
                "type": "openapi",
                "parameters": {
                    "context": CONTEXT,
                    "targetUrl": base_url,
                    key: openapi[1],
                    **as_user,
                },
            }
        )
    if visit:
        # A single-page app keeps its token in browser storage, so neither spider ever follows a
        # link to its logged-in API. `run.auth.visit` paths are requested once, as `user`, and ZAP
        # logs a warning (zap.log) for any that does not answer 200.
        jobs.append(
            {
                "type": "requestor",
                "parameters": dict(as_user),
                "requests": [
                    {"url": base_url + path, "method": "GET", "responseCode": 200} for path in visit
                ],
            }
        )
    spider: dict[str, Any] = {"context": CONTEXT, **as_user, "maxDuration": limits.spider_min}
    ajax: dict[str, Any] = {"context": CONTEXT, **as_user, "maxDuration": limits.ajax_min}
    if logged_in:
        spider["logoutAvoidance"] = ajax["logoutAvoidance"] = True
    jobs.append({"type": "spider", "parameters": spider})
    jobs.append({"type": "spiderAjax", "parameters": ajax})
    jobs.append(
        {"type": "passiveScan-wait", "parameters": {"maxDuration": limits.passive_wait_min}}
    )
    if limits.active_min is not None:
        jobs.append(
            {
                "type": "activeScan",
                "parameters": {
                    "context": CONTEXT,
                    **as_user,
                    "maxScanDurationInMins": limits.active_min,
                },
            }
        )
    jobs.append(
        {
            "type": "export",
            "parameters": {
                "context": CONTEXT,
                "type": "url",
                "source": "all",
                "fileName": f"{WORK_DIR}/{URLS_FILE}",
            },
        }
    )
    jobs.append(
        {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": WORK_DIR,
                "reportFile": REPORT_NAME,
            },
        }
    )
    return {
        "env": {
            "contexts": [context],
            "parameters": {
                "failOnError": True,
                "failOnWarning": False,
                "progressToStdout": True,
                "maxDuration": limits.plan_seconds,
            },
        },
        "jobs": jobs,
    }


def plan_text(plan: dict[str, Any]) -> str:
    return yaml.safe_dump(plan, sort_keys=False)


def unique_urls(text: str) -> str:
    """The export lists a URL once per message: keep each once, sorted."""
    return "\n".join(sorted({line.strip() for line in text.splitlines() if line.strip()})) + "\n"
