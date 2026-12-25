"""The probe sequence (criteria 31 to 35, 37, 38): builds the closed plans, hands each to an
injected `execute` (a container on the run's internal network, or the probe program in-process in
tests), and judges the ledger with `assay.controls.probes.judge`. No model is involved.

Budgets: 60 seconds per probe and 3 minutes in all (the clock is injected); a probe that crashes
becomes an `unknown` result plus an incomplete-analysis line, never a silent gap."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from assay.controls.probes import discover, judge
from assay.controls.probes import shapes as S

Execute = Callable[[dict[str, Any], int], dict[str, Any]]
"""`execute(plan, timeout_s)` returns the probe program's document, or `{"error": reason}`."""

LEDGER_KEYS = (
    "i",
    "op",
    "label",
    "method",
    "path",
    "form",
    "body_template",
    "status",
    "ms",
    "hash",
    "snippet",
)


@dataclass
class Creds:
    """Throwaway values of one run: random, never real, registered with the redactor."""

    user: str
    password: str
    ghost: str
    wrong: str
    existing: str | None = None  # the recipe's `run.auth` user NAME, only when the recipe has one
    burst: str = ""  # a fresh ghost user name for the login burst (the enumeration has its own)

    def values(self) -> list[str]:
        return [
            v
            for v in (self.user, self.password, self.ghost, self.wrong, self.existing, self.burst)
            if v
        ]

    def plan_vars(self) -> dict[str, str]:
        out = {
            "user": self.user,
            "password": self.password,
            "ghost": self.ghost,
            "wrong": self.wrong,
            "burst": self.burst or self.ghost,
        }
        if self.existing:
            out["existing"] = self.existing
        return out


def new_creds(existing: str | None = None) -> Creds:
    return Creds(
        f"assay_{secrets.token_hex(4)}",
        f"Aa1!{secrets.token_hex(8)}",
        f"assay_{secrets.token_hex(4)}",
        f"Zz9#{secrets.token_hex(8)}",
        existing or None,
        f"assay_{secrets.token_hex(4)}",
    )


def check_target(base_url: str, services: Sequence[str]) -> str | None:
    """None when `base_url` is a container of the recipe's compose file on the internal network
    (the host is a service name, no IP address, no published port story); else why not."""
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https"):
        return "the target URL is not http or https"
    if host not in {s.lower() for s in services}:
        return f"the target host {host!r} is not a service of the recipe's compose file"
    return None


@dataclass
class ProbeOutcome:
    results: list[judge.ProbeResult] = field(default_factory=list)
    ledger: list[dict[str, Any]] = field(default_factory=list)  # every request, no secret
    notes: list[str] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)
    skipped: str | None = None  # why no probe ran (the same reason for every control)
    endpoints: list[discover.Endpoint] = field(default_factory=list)
    responses: list[dict[str, Any]] = field(default_factory=list)  # for the HSTS observation


def _shape_dicts(items: Sequence[tuple[str, str, Sequence[tuple[str, str]]]]) -> list[dict]:
    return [{"name": n, "form": f, "fields": [list(p) for p in fs]} for n, f, fs in items]


def _req(shape: Mapping[str, Any], path: str, **extra: Any) -> dict[str, Any]:
    return {
        "method": "POST",
        "path": path,
        "form": shape["form"],
        "fields": shape["fields"],
        "label": shape["name"],
        **extra,
    }


class Prober:
    def __init__(
        self,
        execute: Execute,
        base_url: str,
        creds: Creds,
        clock: Callable[[], float],
        zap_urls: str | None = None,
        static_notes: Sequence[str] = (),
    ) -> None:
        self.execute = execute
        self.base_url = base_url
        self.creds = creds
        self.clock = clock
        self.zap_urls = zap_urls
        self.static_notes = list(static_notes)
        self.started = clock()
        self.out = ProbeOutcome()

    # -- plumbing ----------------------------------------------------------------------------
    def left(self) -> float:
        return S.TOTAL_BUDGET_S - (self.clock() - self.started)

    def call(self, ops: list[dict[str, Any]], timeout: int = S.PROBE_TIMEOUT_S) -> list[dict]:
        """Run the operations in one container; raise `Unknown` with the reason on any failure."""
        if self.left() <= 0:
            raise Unknown(judge.REASON_TIMEOUT + " (3 minute budget spent)")
        plan = {
            "base_url": self.base_url,
            "vars": self.creds.plan_vars(),
            "request_timeout": S.REQUEST_TIMEOUT_S,
            "lockout_texts": list(S.LOCKOUT_TEXTS),
            "not_there": list(S.NOT_THERE),
            "ops": ops,
        }
        doc = self.execute(plan, int(min(timeout, max(1.0, self.left()))))
        err = doc.get("error")
        if err:
            raise Unknown(str(err))
        results = doc.get("results") or []
        for res in results:
            if res.get("error"):
                raise Unknown(f"probe step failed: {res['error']}")
            for rec in res.get("records", []):
                self.out.ledger.append({k: rec.get(k) for k in LEDGER_KEYS})
                if rec.get("status") is not None:
                    self.out.responses.append(rec)
        return results

    def guarded(self, name: str, controls: Sequence[str], fn: Callable[[], None]) -> None:
        try:
            fn()
        except Unknown as exc:
            for c in controls:
                self.add(judge.ProbeResult(c, "unknown", str(exc)))
        except Exception as exc:  # a probe that crashes is unknown plus an incomplete line
            reason = f"probe {name} crashed: {type(exc).__name__}"
            self.out.incomplete.append(reason)
            for c in controls:
                self.add(judge.ProbeResult(c, "unknown", reason))

    def add(self, result: judge.ProbeResult) -> None:
        self.out.results.append(result)

    # -- the sequence ------------------------------------------------------------------------
    def run(self) -> ProbeOutcome:
        out = self.out
        openapi: dict[str, Any] | None = None

        def fetch_openapi() -> None:
            nonlocal openapi
            res = self.call([{"op": "get_json", "id": "openapi", "paths": list(S.OPENAPI_PATHS)}])
            recs = res[0].get("records", [])
            openapi = next((r["json"] for r in recs if isinstance(r.get("json"), dict)), None)

        try:
            fetch_openapi()
        except Unknown as exc:
            out.notes.append(f"probes: openapi not read ({exc})")
        except Exception as exc:
            out.incomplete.append(f"probe openapi crashed: {type(exc).__name__}")
        endpoints = discover.discover(openapi, self.zap_urls, self.static_notes)
        out.endpoints = endpoints
        out.notes.append(
            "probes: endpoints "
            + (", ".join(f"{e.role} {e.path} ({e.source})" for e in endpoints) or "none")
        )
        logins = [e for e in endpoints if e.role == "login"]
        registers = [e for e in endpoints if e.role == "register"][: S.MAX_REGISTER_ENDPOINTS]
        resets = [e for e in endpoints if e.role == "reset"][: S.MAX_RESET_ENDPOINTS]
        state: dict[str, Any] = {"login": None, "registered": False, "register_rec": None}

        self.guarded("git", [judge.GIT], self.git)
        self.guarded("login-shape", [judge.RATE], lambda: self.login_shape(logins, state))
        if registers:
            for k, ep in enumerate(registers):
                self.guarded(
                    f"weak-password {ep.path}",
                    [judge.PASSWORD],
                    lambda ep=ep, k=k: self.weak(ep, state, k),
                )
        else:
            self.add(judge.ProbeResult(judge.PASSWORD, "unknown", "no register endpoint detected"))
        for ep in resets:
            self.guarded(f"reset {ep.path}", [], lambda ep=ep: self.reset(ep, state))
        # order: enumeration (a few requests), then the 30-attempt burst, then logout. A limiter
        # that the burst trips must not hide the enumeration, and the burst does not spend the
        # enumeration's samples.
        if state["login"]:
            self.guarded("enumeration", [], lambda: self.enumerate(state))
            self.guarded("rate-limit", [judge.RATE], lambda: self.rate(state))
        else:
            self.add(
                judge.ProbeResult(
                    judge.RATE,
                    "unknown",
                    judge.REASON_NO_LOGIN
                    if not logins
                    else state.get("login_reason", "no request shape reached the login endpoint"),
                )
            )
        if state["login"] and state.get("limited"):
            # the limiter answers this client now: a login for the logout probe would be limited
            out.notes.append("probes: logout not run: the login is limited")
            self.add(
                judge.ProbeResult(judge.LOGOUT, "unknown", "the login endpoint limited this client")
            )
        else:
            self.guarded("logout", [judge.LOGOUT], lambda: self.logout(state))
        self.add(judge.hsts(out.responses, self.base_url.lower().startswith("https://")))
        return out

    def git(self) -> None:
        res = self.call(
            [{"op": "sequence", "id": "git", "requests": [{"method": "GET", "path": S.GIT_PATH}]}]
        )
        recs = res[0]["records"]
        self.add(judge.git_folder(recs[0] if recs else None))

    def login_shape(self, logins: list[discover.Endpoint], state: dict[str, Any]) -> None:
        if not logins:
            return
        for ep in logins:
            res = self.call(
                [
                    {
                        "op": "find_shape",
                        "id": f"shape{ep.path}",
                        "path": ep.path,
                        "shapes": _shape_dicts(S.LOGIN_SHAPES),
                        "prefer_not": list(S.PREFER_NOT),
                    }
                ]
            )
            recs = res[0]["records"]
            name = res[0].get("shape")
            if name is not None:
                shape = next(s for s in _shape_dicts(S.LOGIN_SHAPES) if s["name"] == name)
                state["login"] = {"path": ep.path, "shape": shape, "tried": recs}
                self.out.notes.append(f"probes: login shape {name} on {ep.path}")
                return
            if all(r.get("status") is None for r in recs):
                state["login_reason"] = judge.REASON_UNREACHABLE
        state.setdefault("login_reason", "no request shape reached the login endpoint")

    def rate(self, state: dict[str, Any]) -> None:
        login = state["login"]
        shape, path = login["shape"], login["path"]
        tried = login["tried"]
        used = len(tried)
        n = max(1, S.MAX_LOGIN_ATTEMPTS - used)
        req = _req(shape, path, use={"user": "burst", "password": "wrong"})
        res = self.call(
            [
                {
                    "op": "sequence",
                    "id": "rate",
                    "requests": [req] * n,
                    "stop_on_limit": True,
                    "window_s": S.LOGIN_WINDOW_S,
                }
            ],
        )
        burst = res[0]["records"]
        working = [r for r in tried if r.get("label") == shape["name"]][-1:]
        attempts = [*working, *burst]
        result = judge.rate_limit(path, shape["name"], attempts)
        if result.status == "unknown" and "only" in result.reason:
            # the shape probe used `used` of the 30 attempts: count the failed shapes as attempts
            result = judge.rate_limit(path, shape["name"], [*tried, *burst])
        state["limited"] = result.status == "passed"
        self.add(result)

    def weak(self, ep: discover.Endpoint, state: dict[str, Any], k: int = 0) -> None:
        shapes = _shape_dicts(S.REGISTER_SHAPES)
        c = self.creds
        # one throwaway user per register endpoint (`e<k>` after the first), so two endpoints of
        # one app never meet on "user exists". A shape that failed created nothing, so the same
        # name is tried on every shape until one is accepted
        tag = f"e{k}" if k else ""
        own = {"vars": {"user": f"{c.user}{tag}"}} if k else {}
        plan_reqs = [_req(s, ep.path, label=s["name"], **own) for s in shapes]
        res = self.call(
            [
                {
                    "op": "sequence",
                    "id": f"register{ep.path}",
                    "requests": plan_reqs,
                    "stop_on_ok": True,
                }
            ]
        )
        recs = res[0]["records"]
        strong = recs[-1] if recs else None
        shape = next((s for s in shapes if strong and s["name"] == strong.get("label")), None)
        if shape is None or judge.password_outcome(strong or {}) != "accepted":
            self.add(judge.weak_password(ep.path, strong, []))
            return
        weak_reqs = [
            _req(shape, ep.path, vars={"user": f"{c.user}{tag}w{i}", "password": w}, label=w)
            for i, w in enumerate(S.WEAK_PASSWORDS)
        ]
        # a weak value is a closed public list, recorded as written; the user name is a placeholder
        res = self.call([{"op": "sequence", "id": f"weak{ep.path}", "requests": weak_reqs}])
        weak = res[0]["records"]
        if not state["registered"]:
            state["registered"] = True
            state["register"] = {"path": ep.path, "shape": shape, "record": strong, "n": recs}
        self.add(judge.weak_password(ep.path, strong, weak))

    def _enum_calls(
        self, path: str, shape: Mapping[str, Any], existing_var: str, op_id: str
    ) -> tuple[list[dict], list[dict]]:
        reqs = []
        for _ in range(S.TIMING_SAMPLES):
            reqs.append(
                _req(shape, path, use={"user": existing_var, "password": "wrong"}, label="existing")
            )
            reqs.append(
                _req(shape, path, use={"user": "ghost", "password": "wrong"}, label="ghost")
            )
        res = self.call([{"op": "sequence", "id": op_id, "requests": reqs, "stop_on_limit": True}])
        recs = res[0]["records"]
        return (
            [r for r in recs if r.get("label") == "existing"],
            [r for r in recs if r.get("label") == "ghost"],
        )

    def _judge_enum(
        self, path: str, ex: list[dict], gh: list[dict], state: dict[str, Any], setup: bool
    ) -> None:
        hit = judge.limiter_at([*ex, *gh])
        if hit is not None:
            self.out.notes.append(
                f"probes: user enumeration on {path} not judged: a limiter answered ({hit[1]})"
            )
            return
        result = judge.enumeration(path, ex, gh)
        if result is None or result.status != "failed":
            return
        reg = state.get("register") if setup else None
        if setup and reg:
            result.records = [reg["record"], *result.records]
            result.expected = [reg["record"].get("status"), *result.expected]
            result.extra["register_path"] = reg["path"]
        else:
            # the existing user comes from the recipe and cannot be made again in a fresh
            # target: a replay would die on the missing user, so none is attempted
            result.needs_replay = False
            result.extra["no_replay"] = NO_REPLAY_EXISTING
        self.add(result)

    def enumerate(self, state: dict[str, Any]) -> None:
        login = state["login"]
        shape, path = login["shape"], login["path"]
        if state["registered"]:
            existing_var, setup = "user", True
        elif self.creds.existing:
            existing_var, setup = "existing", False
        else:
            self.out.notes.append(
                "probes: user enumeration not run: no account (register probe failed and the "
                "recipe has no auth user)"
            )
            return
        ex, gh = self._enum_calls(path, shape, existing_var, "enum")
        self._judge_enum(path, ex, gh, state, setup)

    def reset(self, ep: discover.Endpoint, state: dict[str, Any]) -> None:
        """Criterion 35 on a reset endpoint: an e-mail that has an account against one that has
        none. The weak password of a reset-confirm needs a token this probe cannot know."""
        self.out.notes.append(
            f"probes: reset {ep.path}: unknown: reset flow needs a token (a weak password "
            "through the reset-confirm step is out of scope)"
        )
        reg = state.get("register")
        if not reg or not any(name == "email" for name, _v in reg["shape"]["fields"]):
            self.out.notes.append(
                f"probes: user enumeration on {ep.path} not run: no registered account with "
                "an e-mail address"
            )
            return
        res = self.call(
            [
                {
                    "op": "find_shape",
                    "id": f"shape{ep.path}",
                    "path": ep.path,
                    "shapes": _shape_dicts(S.RESET_SHAPES),
                    "prefer_not": list(S.PREFER_NOT),
                }
            ]
        )
        name = res[0].get("shape")
        if name is None:
            self.out.notes.append(
                f"probes: reset {ep.path}: no request shape reached it (user enumeration not run)"
            )
            return
        shape = next(s for s in _shape_dicts(S.RESET_SHAPES) if s["name"] == name)
        ex, gh = self._enum_calls(ep.path, shape, "user", f"enum{ep.path}")
        self._judge_enum(ep.path, ex, gh, state, True)

    def logout(self, state: dict[str, Any]) -> None:
        if not state["registered"] or not state["login"]:
            self.add(
                judge.logout(None, [], None, None, None, None)
                if not state["login"]
                else judge.ProbeResult(
                    judge.LOGOUT, "unknown", "no account could be created to log in with"
                )
            )
            return
        login, reg = state["login"], state["register"]
        outs = discover.logout_candidates(self.zap_urls)
        who = list(S.WHOAMI_PATHS)
        login_req = _req(login["shape"], login["path"], capture=True, label="login")
        ops: list[dict[str, Any]] = [
            {"op": "sequence", "id": "li", "requests": [login_req], "stop_on_ok": True},
            {
                "op": "sequence",
                "id": "with",
                "requests": [
                    {"method": "GET", "path": p, "send_session": True, "label": p} for p in who
                ],
            },
            {
                "op": "sequence",
                "id": "anon",
                "requests": [{"method": "GET", "path": p, "label": p} for p in who],
            },
            {
                "op": "sequence",
                "id": "out",
                "stop_not_in": list(S.NOT_THERE),
                "requests": [
                    {"method": "POST", "path": p, "send_session": True, "label": p} for p in outs
                ],
            },
            {
                "op": "sequence",
                "id": "after",
                "requests": [
                    {"method": "GET", "path": p, "send_session": True, "label": p} for p in who
                ],
            },
        ]
        del reg
        res = {r["id"]: r["records"] for r in self.call(ops)}
        cookies = (res["li"][0].get("cookies") if res["li"] else None) or []
        out_rec = next((r for r in res["out"] if r["status"] not in S.NOT_THERE), None)
        logout_path = out_rec["path"] if out_rec else None
        pick = None
        for p in who:
            b = next((r for r in res["with"] if r["path"] == p), None)
            n = next((r for r in res["anon"] if r["path"] == p), None)
            a = next((r for r in res["after"] if r["path"] == p), None)
            if (
                b
                and n
                and b["status"] is not None
                and 200 <= b["status"] < 300
                and n["status"] is not None
                and n["status"] != b["status"]
            ):
                pick = (p, b, n, a)
                break
        if pick is None:
            self.add(judge.logout(logout_path, cookies, None, None, None, None))
            return
        p, b, n, a = pick
        self.add(judge.logout(logout_path, cookies, p, b, n, a))


NO_REPLAY_EXISTING = "the existing user comes from the recipe; not replayable"


class Unknown(Exception):
    """A probe could not decide: the message is the reason of the `unknown` control."""


def run_probes(
    execute: Execute,
    base_url: str,
    creds: Creds,
    clock: Callable[[], float],
    zap_urls: str | None = None,
    static_notes: Sequence[str] = (),
    services: Sequence[str] | None = None,
) -> ProbeOutcome:
    """The whole probe sequence. `services` (the compose service names) makes the target check of
    criterion 37 hold: a base URL whose host is not one of them is refused before any request."""
    if services is not None:
        why = check_target(base_url, services)
        if why is not None:
            out = ProbeOutcome()
            out.skipped = f"refused: {why}"
            return out
    return Prober(execute, base_url, creds, clock, zap_urls, static_notes).run()
