"""The controls probes in the DAST stage (app-controls S3b, AD-306): after ZAP, Nuclei and sqlmap,
one throwaway container per probe step on the run's internal network runs the closed probe program
(`assay.controls.probes.agent`) against `run.base_url` only; the findings it makes are replayed
through `assay.hunt.replay` with no model. The pulls happen before the network exists."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from assay import runlog
from assay.config import LoginAuth, RunRecipe
from assay.controls.probes import access as access_mod
from assay.controls.probes import accesslib, runner
from assay.controls.probes import replay as replay_mod
from assay.controls.probes import shapes as S
from assay.controls.probes.replay import Replayed
from assay.controls.probes.runner import Execute, ProbeOutcome
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.dynamic.target import TargetStack
from assay.redact import Redactor

BOX_LIMITS = ("--cpus", "1", "--memory", "256m", "--pids-limit", "64")
SECURITY = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges")
PROGRAM_FILE = "agent.py"
LIB_FILE = "accesslib.py"
PLAN_FILE = "plan.json"
TIMEOUT_CODES = (124, 137)


@dataclass
class ProbesResult:
    outcome: ProbeOutcome | None = None
    replayed: Replayed | None = None
    skipped: str | None = None
    notes: list[str] = field(default_factory=list)  # access-probes lines (reasons, counts)


def program_text() -> str:
    return resources.files("assay.controls.probes").joinpath("agent.py").read_text("utf-8")


def lib_text() -> str:
    return resources.files("assay.controls.probes").joinpath(LIB_FILE).read_text("utf-8")


@dataclass
class AccessSetup:
    """What the access probes need from the stage (AD-327): the session headers of `user` and
    `other` (secrets: they travel only in the plan file), which probes run, why the others do not,
    and the login block the replay uses to log both identities in again on the clean target."""

    headers: dict[str, str] = field(default_factory=dict, repr=False)
    bola: bool = False
    jwt_cors: bool = False
    notes: list[str] = field(default_factory=list)
    login: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def runs(self) -> bool:
        return self.bola or self.jwt_cors


def login_block(auth: LoginAuth, names: tuple[str, ...]) -> dict[str, Any]:
    """The `login` block of a replay plan: the recipe's login request and the accounts to use."""
    return {
        "url": auth.url,
        "format": auth.format,
        "username_field": auth.fields.username,
        "password_field": auth.fields.password,
        "token_from": auth.token_from,
        "send": auth.send or _default_send(auth.token_from),
        "users": {
            n: [getattr(auth.users, n).username, getattr(auth.users, n).password]
            for n in names
            if getattr(auth.users, n) is not None
        },
    }


def _default_send(token_from: str) -> str:
    from assay.dynamic.login import default_send

    return default_send(token_from)


def replay_plan(base_url: str, setup: AccessSetup, spec: dict[str, Any]) -> dict[str, Any]:
    """The plan of one access replay: the same op as the probe on one path, and the verdict the
    program checks. With a `login` recipe both identities log in again; with `header` the headers
    of the plan are the sessions (a private file, never argv)."""
    rule, path = spec["rule"], spec["paths"][0]
    op: dict[str, Any] = {"id": "replay", "paths": [path]}
    if rule == accesslib.RULE_BOLA:
        op |= {"op": "access", "budget_s": 30}
    elif rule in (accesslib.RULE_JWT_NONE, accesslib.RULE_JWT_SIGNATURE):
        op |= {"op": "jwt"}
    else:
        op |= {"op": "cors", "max": 1}
    plan: dict[str, Any] = {
        "base_url": base_url,
        "request_timeout": S.REQUEST_TIMEOUT_S,
        "login_words": list(S.ROLE_WORDS["login"]),
        "ops": [op],
        "replay": {"rule": rule, "login_words": list(S.ROLE_WORDS["login"])},
    }
    if setup.login is not None:
        plan["login"] = setup.login
    else:
        plan["sessions"] = dict(setup.headers)
    return plan


def container_execute(ops: DockerOps, network: str, redactor: Redactor) -> Execute:
    """`execute(plan, timeout)`: the probe program in a fresh container on the internal network.
    The plan holds the throwaway password, so it travels as a private file copied in with `docker
    cp`, never in argv; whatever the program prints is run through the redactor."""
    program = program_text()

    def execute(plan: dict[str, Any], timeout_s: int) -> dict[str, Any]:
        argv = [
            "--network",
            network,
            "--user",
            "root",
            *SECURITY,
            *BOX_LIMITS,
            images.SQLMAP_IMAGE,
            "timeout",
            "-k",
            "5",
            str(timeout_s),
            "python",
            "-B",
            f"{images.HEADER_DIR}/{PROGRAM_FILE}",
            f"{images.HEADER_DIR}/{PLAN_FILE}",
        ]
        out = images.run_with_files(
            ops,
            argv,
            {PROGRAM_FILE: program, LIB_FILE: lib_text(), PLAN_FILE: json.dumps(plan)},
            timeout=timeout_s + 60,
        )
        if out.timed_out or out.rc in TIMEOUT_CODES:
            return {"error": "probe timed out"}
        # docker could not start the container, or python the program: both say why on stderr
        if out.rc not in (0, 1) or (out.rc == 1 and out.stderr.strip()):
            return {"error": f"the probe program did not run (exit {out.rc})"}
        if out.rc != 0:
            return {"error": "target not reachable"}
        try:
            return json.loads(redactor.text(out.stdout))
        except ValueError:
            return {"error": "target not reachable"}

    return execute


class StackReplay:
    """The hunter's `ReplaySession` over the dynamic stage's own target stack."""

    def __init__(
        self,
        stack: TargetStack,
        ops: DockerOps,
        network: str,
        base_url: str,
        access_plans: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.stack, self.ops, self.network, self.base_url = stack, ops, network, base_url
        self.access_plans = access_plans or {}  # finding id -> plan (secrets: never argv)

    def stop_target(self) -> None:
        self.stack.stop()

    def restart(self) -> str:
        return self.stack.restart()

    def _run_access(
        self, plan: dict[str, Any], script: str, timeout_s: int
    ) -> tuple[int, str, bool]:
        """An access PoC: the program, its rule file and the plan (the logins) are copied in with
        `docker cp` from a private file, so no credential is ever in an argv (AD-333)."""
        argv = [
            "--network",
            self.network,
            "--user",
            "root",
            *SECURITY,
            *BOX_LIMITS,
            images.SQLMAP_IMAGE,
            "timeout",
            "-k",
            "5",
            str(timeout_s),
            "sh",
            "-c",
            script,
        ]
        out = images.run_with_files(
            self.ops,
            argv,
            {PROGRAM_FILE: program_text(), LIB_FILE: lib_text(), PLAN_FILE: json.dumps(plan)},
            timeout=timeout_s + 60,
        )
        timed_out = out.timed_out or out.rc in TIMEOUT_CODES
        return out.rc, out.stdout + out.stderr, timed_out

    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]:
        # a controls PoC reads no `ASSAY_NONCE` (only the hunter's XSS oracle uses it, AD-323)
        mark = replay_mod.ACCESS_PLAN_MARK
        for line in script.splitlines():
            if line.startswith(mark) and line[len(mark) :].strip() in self.access_plans:
                plan = self.access_plans[line[len(mark) :].strip()]
                return self._run_access(plan, script, timeout_s)
        box = f"{self.stack.project}-probe-poc-{name}"
        argv = [
            "run",
            "--rm",
            "--name",
            box,
            "--network",
            self.network,
            *SECURITY,
            *BOX_LIMITS,
            "-e",
            f"TARGET_URL={self.base_url}",
            images.SQLMAP_IMAGE,
            "timeout",
            "-k",
            "5",
            str(timeout_s),
            "sh",
            "-c",
            script,
        ]
        try:
            out = self.ops.container(*argv, timeout=timeout_s + 30)
        finally:
            self.ops.container("rm", "-f", box, timeout=60)
        timed_out = out.timed_out or out.rc in TIMEOUT_CODES
        return out.rc, out.stdout + out.stderr, timed_out


def wanted(ctx: Any) -> tuple[bool, list[str]]:
    """Do the probes run in this stage, and the static controls ledger lines they may reuse
    (criterion 31: auth routes found by the static check). On by default exactly when the
    controls stage ran in this scan; `controls.probes: false` turns them off."""
    settings = getattr(ctx, "controls", None)
    flag = getattr(settings, "probes", None)
    ctl = next(
        (r for r in getattr(ctx, "prior_runs", []) if getattr(r, "tool", None) == "controls"),
        None,
    )
    ran = ctl is not None and getattr(ctl, "status", None) == "ran" and ctl.controls is not None
    if flag is False or not ran:
        return False, []
    return True, list(ctl.notes)


def existing_user(recipe: RunRecipe) -> str | None:
    """The `run.auth` user NAME when the recipe provides one (never its password, never made up)."""
    auth = recipe.auth
    if isinstance(auth, LoginAuth) and auth.users.user is not None:
        return auth.users.user.username
    return None


def run(
    ops: DockerOps,
    stack: TargetStack,
    recipe: RunRecipe,
    network: str,
    redactor: Redactor,
    zap_urls: str | None,
    static_notes: list[str],
    work: Path,
    now: Callable[[], float],
    execute: Execute | None = None,
    access: AccessSetup | None = None,
) -> ProbesResult:
    """Probe, then replay each finding. Never raises: a failure is a skipped or unknown result."""
    creds = runner.new_creds(existing_user(recipe))
    redactor.add(*creds.values())
    runlog.emit("controls", "probes started", event="start")
    run_exec = execute or container_execute(ops, network, redactor)
    try:
        outcome = runner.run_probes(
            run_exec,
            recipe.base_url,
            creds,
            now,
            zap_urls,
            static_notes,
            services=list(stack.compose.services),
        )
    except Exception as exc:  # the stage stays up: the controls are `unknown`, not lost
        return ProbesResult(skipped=f"probes crashed: {type(exc).__name__}")
    if outcome.skipped:
        return ProbesResult(outcome, None, outcome.skipped)
    plans: dict[str, dict[str, Any]] = {}
    notes: list[str] = list(access.notes) if access else []
    if access is not None and access.runs:
        notes += _access(outcome, access, run_exec, recipe, stack, zap_urls, redactor, plans)
    replayed = None
    items = _candidates(outcome)
    if items:
        session = StackReplay(stack, ops, network, recipe.base_url, plans)
        try:
            replayed = replay_mod.replay_findings(session, items, work / "replay", redactor)
        except Exception as exc:
            outcome.incomplete.append(f"replay crashed: {type(exc).__name__}")
    runlog.emit("controls", "probes finished", event="end", rc=0)
    return ProbesResult(outcome, replayed, None, notes)


def _access(
    outcome: ProbeOutcome,
    access: AccessSetup,
    execute: Execute,
    recipe: RunRecipe,
    stack: TargetStack,
    zap_urls: str | None,
    redactor: Redactor,
    plans: dict[str, dict[str, Any]],
) -> list[str]:
    """The access probes (BOLA, JWT, CORS) after the controls probes; their results join the same
    outcome, so the merge, the replay and the ledger are the existing ones."""
    from assay.controls.probes.merge import fid_of

    try:
        got = access_mod.AccessProber(
            execute, recipe.base_url, access.headers, zap_urls, redactor.add
        ).run(bola=access.bola, jwt_cors=access.jwt_cors)
    except Exception as exc:
        outcome.incomplete.append(f"access probes crashed: {type(exc).__name__}")
        return [f"access-probes: crashed: {type(exc).__name__}"]
    outcome.results.extend(got.results)
    outcome.ledger.extend(got.ledger)
    for res in got.results:
        spec = res.extra.get("access_replay")
        if spec and res.status == "failed":
            plans[fid_of(res)] = replay_plan(recipe.base_url, access, spec)
    return got.notes


def _candidates(outcome: ProbeOutcome) -> list[tuple[str, Any, str]]:
    from assay.controls.probes.merge import fid_of

    return [
        (fid_of(r), r, r.severity or "medium")
        for r in outcome.results
        if r.status == "failed" and r.rule and r.needs_replay
    ]
