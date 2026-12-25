"""Step 4: the dynamic stage. Pull everything, create the run's internal network (door 3), start
the target on it alone, wait until it answers, run Trivy on its images, ZAP and Nuclei against
`run.base_url` only, keep the target's logs, and remove containers, network and volumes - also
when something fails."""

from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import yaml

from assay import runlog
from assay.config import AUTH_IDENTITIES, LoginAuth, RunRecipe
from assay.dynamic import (
    canary_stage,
    dalfox_stage,
    login,
    params_stage,
    probes_stage,
    sqlmap_stage,
    zapplan,
)
from assay.dynamic import docker as images
from assay.dynamic.docker import DockerOps
from assay.dynamic.images import StageImages, build_digest
from assay.dynamic.recipe import Compose, isolated
from assay.dynamic.target import TargetStack
from assay.tools import nuclei as nuclei_parser
from assay.tools import trivy as trivy_tool
from assay.tools import zap as zap_parser
from assay.tools.base import ToolContext, ToolRun, failure_reason, version_of

DYNAMIC_TOOLS: list[tuple[str, list[str]]] = [
    ("trivy", ["image"]),
    ("zap", ["dast"]),
    ("nuclei", ["dast"]),
]
# opt-in tools (AD-188): in the stage only when named, so a default scan is unchanged
OPT_IN_DYNAMIC: list[tuple[str, list[str]]] = [
    ("params", ["dast"]),
    ("sqlmap", ["dast"]),
    ("dalfox", ["dast"]),
    ("canary", ["dast"]),
]
# ZAP's own limits, in minutes: the spider, the wait for the passive scan, the active scan, and the
# grace the `docker start -a` call gets on top of the plan's `maxDuration`.
ZAP_SPIDER_MIN = {"baseline": 1, "active": 2}
ZAP_AJAX_MIN = 5
ZAP_PASSIVE_WAIT_MIN = 5
ZAP_ACTIVE_MIN = 20
ZAP_GRACE_MIN = 5
# The AJAX spider drives Firefox, which refuses to run as root. `docker cp` leaves the plan owned
# by the host user, so the container starts as root, hands the work directory to `zap` and drops to
# it (`setpriv` is in the image) before ZAP starts.
ZAP_COMMAND = (
    f"chown -R zap:zap {zapplan.WORK_DIR} && exec setpriv --reuid=zap --regid=zap --init-groups "
    f"env HOME=/home/zap zap.sh -cmd -silent -autorun {zapplan.WORK_DIR}/{zapplan.PLAN_FILE}"
)


def tools_for(named: Iterable[str]) -> list[tuple[str, list[str]]]:
    """The dynamic tools of a scan: the default ones, then the opt-in ones that were named."""
    named = set(named)
    return DYNAMIC_TOOLS + [t for t in OPT_IN_DYNAMIC if t[0] in named]


@dataclass
class DynamicResult:
    runs: list[ToolRun]
    target_logs: dict[str, str] = field(default_factory=dict)
    zap_urls: str | None = None
    probes: probes_stage.ProbesResult | None = None  # app-controls S3b
    # hunt-target-reuse: service -> `assay-target:<run_id>-<service>` and the digest of the
    # `build:` sections they were built from; empty when nothing was built (in memory only)
    target_images: dict[str, str] = field(default_factory=dict)
    build_digest: str | None = None


@dataclass
class Clock:
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep


def _no_probes(ctx: ToolContext, result: DynamicResult, reason: str) -> None:
    """Controls probes were wanted but cannot run: the rows carry this exact reason (criterion 38)
    instead of the generic one. A reason set earlier stays."""
    if result.probes is None and probes_stage.wanted(ctx)[0]:
        result.probes = probes_stage.ProbesResult(skipped=reason)


def _all(runs: list[ToolRun], status: str, reason: str) -> None:
    for run in runs:
        if run.status == "ran":
            run.status, run.reason = status, reason


def run_stage(
    ctx: ToolContext,
    recipe: RunRecipe,
    compose: Compose,
    selected: dict[str, str | None],
    ops: DockerOps,
    clock: Clock | None = None,
    keep: list[str] | None = None,
) -> DynamicResult:
    """`selected`: tool -> None when it runs, else why it is skipped. `keep`: the images stay for
    a hunt and their names go here; without it they are removed when the stage ends (AD-416)."""
    owned = StageImages(ops, compose, keep)
    try:
        return _run_logged(ctx, recipe, compose, selected, ops, clock, owned)
    finally:
        owned.finish()


def _run_logged(
    ctx: ToolContext,
    recipe: RunRecipe,
    compose: Compose,
    selected: dict[str, str | None],
    ops: DockerOps,
    clock: Clock | None,
    owned: StageImages,
) -> DynamicResult:
    if all(selected.get(name) is not None for name, _kinds in tools_for(selected)):
        return _run_stage(ctx, recipe, compose, selected, ops, clock, owned)
    runlog.emit("docker", "dynamic stage started", event="start")
    result: DynamicResult | None = None
    try:
        result = _run_stage(ctx, recipe, compose, selected, ops, clock, owned)
        return result
    finally:
        failed = result is None
        runlog.emit(
            "docker",
            "dynamic stage finished" if not failed else "dynamic stage raised",
            event="fail" if failed else "end",
            rc=None if failed else 0,
            level="error" if failed else "info",
        )


def _run_stage(
    ctx: ToolContext,
    recipe: RunRecipe,
    compose: Compose,
    selected: dict[str, str | None],
    ops: DockerOps,
    clock: Clock | None,
    owned: StageImages,
) -> DynamicResult:
    clock = clock or Clock()
    runs = [ToolRun(name, list(kinds)) for name, kinds in tools_for(selected)]
    for run in runs:
        why = selected.get(run.tool)
        if why is not None:
            run.skip(why)
    active = [r for r in runs if r.status == "ran"]
    result = DynamicResult(runs)
    if not active:
        _no_probes(ctx, result, "no endpoint detected")
        return result
    if not ops.daemon_ok():
        _all(active, "failed", "docker daemon not reachable")
        _no_probes(ctx, result, "target not reachable")
        return result
    by_name = {r.tool: r for r in runs}
    run_id, project = owned.run_id, owned.project
    network = f"assay-{run_id}-net"
    volume = f"assay-{run_id}-nuclei"
    zap_container = f"assay-{run_id}-zap"
    work = ctx.workdir / "dynamic"
    work.mkdir(parents=True, exist_ok=True)
    compose_file = work / "compose.assay.yaml"
    compose_file.write_text(yaml.safe_dump(isolated(compose, network, project), sort_keys=False))
    service_images = compose.images()
    stack = TargetStack(ops, compose, recipe, project, network, compose_file, clock)

    # 1. everything that needs the internet happens before the internal network exists
    pulled_target = stack.pull()
    if pulled_target is not None:
        _all(active, "failed", pulled_target)
        _no_probes(ctx, result, "target not reachable")
        return result
    if compose.built():
        owned.tag_built()  # the second tag the hunt can find (door 1)
        result.target_images = dict(owned.tags)
        result.build_digest = build_digest(compose)
    if ops.pull(images.CURL_IMAGE).rc != 0:
        _all(active, "failed", f"cannot pull {images.CURL_IMAGE} (readiness probe)")
        _no_probes(ctx, result, "target not reachable")
        return result
    zap_run, nuclei_run = by_name["zap"], by_name["nuclei"]
    if zap_run.status == "ran":
        out = ops.pull(images.ZAP_IMAGE)
        if out.rc != 0:
            zap_run.fail(f"cannot pull {images.ZAP_IMAGE}: " + failure_reason("docker", out))
    params_run = by_name.get("params")
    if params_run is not None:
        params_stage.prepare(ops, params_run)
    sqlmap_run = by_name.get("sqlmap")
    sqlmap_tree = None
    if sqlmap_run is not None and sqlmap_run.status == "ran":
        sqlmap_tree = sqlmap_stage.find_tree(sqlmap_stage.sm.PINNED_VERSION)
        sqlmap_stage.prepare(ops, sqlmap_run, sqlmap_tree)
    dalfox_run = by_name.get("dalfox")
    dalfox_binary = None
    if dalfox_run is not None and dalfox_run.status == "ran":
        dalfox_binary = dalfox_stage.find_binary(dalfox_stage.dx.PINNED_VERSION)
        dalfox_stage.prepare(ops, dalfox_run, dalfox_binary)
    canary_run = by_name.get("canary")
    if canary_run is not None:
        canary_stage.prepare(ops, canary_run, compose)
    want_probes, probe_notes = probes_stage.wanted(ctx)
    if want_probes:
        pulled_py = ops.pull(images.SQLMAP_IMAGE)
        if pulled_py.rc != 0:
            result.probes = probes_stage.ProbesResult(
                skipped=f"cannot pull {images.SQLMAP_IMAGE} (probe image)"
            )
            want_probes = False
    created_volume = False
    try:
        if nuclei_run.status == "ran":
            created_volume = True
            _prepare_nuclei(ops, nuclei_run, volume)
        created_network = ops.network_create(network)
        if created_network.rc != 0:
            _all(
                active,
                "failed",
                "cannot create the internal network: " + failure_reason("docker", created_network),
            )
            _no_probes(ctx, result, "target not reachable")
            return result
        try:
            up = stack.up()
            if up.rc != 0:
                _all(active, "failed", "target failed to start: " + failure_reason("docker", up))
                _no_probes(ctx, result, "target not reachable")
            elif not stack.wait_ready():
                _all(active, "failed", "target not ready")
                _no_probes(ctx, result, "target not reachable")
            else:
                local = {**compose.built_tags(project), **stack.local_images}
                pulled_images = [i for n, i in service_images.items() if n not in local]
                _trivy_images(
                    ctx, by_name["trivy"], pulled_images, local, compose.image_names(project)
                )
                by_name["trivy"].notes.extend(stack.notes)
                dast = [zap_run, nuclei_run] + [
                    r for r in (params_run, sqlmap_run, dalfox_run, canary_run) if r
                ]
                session = _log_in(stack, recipe, ctx, dast)
                _zap(ops, ctx, zap_run, recipe, network, zap_container, result, session)
                _nuclei(ops, nuclei_run, recipe, network, volume, session)
                discovery = params_stage.Discovery()
                if params_run is not None:
                    discovery = params_stage.run_discovery(
                        ops, params_run, recipe, network, run_id, result.zap_urls, session,
                        clock.now, ctx.redactor.text,
                    )  # fmt: skip
                if sqlmap_run is not None:
                    sqlmap_stage.run_targets(
                        ops, sqlmap_run, recipe, network, run_id, result.zap_urls, session,
                        sqlmap_tree, clock.now, ctx.redactor.text, discovery.names,
                    )  # fmt: skip
                if dalfox_run is not None:
                    dalfox_stage.run_targets(
                        ops, dalfox_run, recipe, network, run_id, result.zap_urls, session,
                        dalfox_binary, clock.now, ctx.redactor.text, discovery.names,
                    )  # fmt: skip
                if canary_run is not None:
                    canary_stage.run(
                        ops, stack, recipe, network, project, run_id, canary_run,
                        result.zap_urls, session,
                        canary_stage.Clock(clock.now, clock.sleep), ctx.redactor.text,
                    )  # fmt: skip
                if want_probes:
                    result.probes = probes_stage.run(
                        ops, stack, recipe, network, ctx.redactor, result.zap_urls, probe_notes,
                        work / "probes", clock.now,
                        access=_access_setup(stack, recipe, ctx, session),
                    )  # fmt: skip
            result.target_logs.update(stack.logs())
        finally:
            ops.container("rm", "-f", zap_container, timeout=120)
            stack.down()
            ops.network_rm(network)
    finally:
        if created_volume:
            ops.volume_rm(volume)
    return result


def _trivy_images(
    ctx: ToolContext,
    run: ToolRun,
    pulled: list[str],
    built: dict[str, str],
    names: dict[str, str],
) -> None:
    """`pulled` images come from a registry; `built` images exist only in the local Docker daemon
    (Compose built them), so Trivy reads them from there and never tries a registry. `names`: what
    the recipe calls a built image, for the findings."""
    if run.status != "ran":
        return
    outs: list[str] = []
    local_tags = set(built.values())
    image_names = list(dict.fromkeys([*pulled, *built.values()]))
    for image in image_names:
        source = ["--image-src", "docker"] if image in local_tags else []
        out = ctx.runner(
            [
                "trivy",
                "image",
                "--format",
                "json",
                "--skip-version-check",
                "--quiet",
                "--exit-code",
                "0",
                *source,
                image,
            ],
            timeout=1800,
        )
        outs.append(out.stdout)
        run.raw_err += out.stderr
        if out.rc != 0:
            run.raw_out = "\n".join(outs)
            run.fail(failure_reason("trivy", out))
            return
        try:
            run.findings.extend(trivy_tool.parse_image(out.stdout, names.get(image, image), image))
        except ValueError as exc:
            run.fail(f"trivy image output unreadable: {exc}")
            return
    run.raw_out = "\n".join(outs)
    run.notes.append(f"images: {', '.join(names.get(i, i) for i in image_names)}")
    run.version = version_of(ctx.runner, ["trivy", "--version"])


def _log_in(
    stack: TargetStack, recipe: RunRecipe, ctx: ToolContext, dast: list[ToolRun]
) -> login.Session | None:
    """The `user` session for ZAP and Nuclei, or None: no `run.auth`, or the login failed (then
    both tools are marked `failed: login failed: <reason>`)."""
    if recipe.auth is None or not [r for r in dast if r.status == "ran"]:
        return None
    outcome = login.log_in(stack, recipe.auth, ctx.redactor)
    if not outcome.ok:
        for run in dast:
            if run.status == "ran":
                run.fail(f"login failed: {outcome.failure}")
        return None
    for run in dast:
        if run.status == "ran":
            run.notes.append(login.ledger_note(recipe.auth))
    return outcome.sessions["user"]  # the DAST runs as `user`; `admin` is for the hunter


def _access_setup(
    stack: TargetStack, recipe: RunRecipe, ctx: ToolContext, session: login.Session | None
) -> probes_stage.AccessSetup:
    """Who the access probes may act as (access-probes criteria 4 to 6): `user` is the session ZAP
    used, `other` is logged in here, after the DAST tools, with the same token rules. A failed
    login of `other` skips the access probes and nothing else."""
    from assay.controls.probes import access

    settings = getattr(ctx, "controls", None)
    auth = recipe.auth
    declared = login.declares_other(auth)
    failure: str | None = None
    other: login.Session | None = None
    if declared and session is not None and getattr(settings, "access", True):
        got = login.log_in_other(stack, auth, ctx.redactor)  # type: ignore[arg-type]
        failure = got.failure
        other = got.sessions.get("other")
    bola, jwt_cors, notes = access.skip_notes(
        access_on=getattr(settings, "access", True) is not False,
        has_user=session is not None,
        declares_other=declared,
        other_failure=failure,
        same_session=other is not None and session is not None and other.token == session.token,
    )
    headers = {}
    if session is not None:
        headers["user"] = session.header
    if other is not None and bola:
        headers["other"] = other.header
    setup = probes_stage.AccessSetup(headers, bola, jwt_cors, notes)
    if (bola or jwt_cors) and isinstance(auth, LoginAuth):
        names = ("user", "other") if declared else ("user",)
        setup.login = probes_stage.login_block(auth, names)
    return setup


def zap_recipe_notes(auth: Any) -> list[str]:
    """FN-10 (dynamic-trust): what the recipe's `auth.exclude` and `auth.visit` take out of or add
    to the ZAP scan, in the run's notes: `auth.exclude: [".*"]` is then visible."""
    notes: list[str] = []
    if auth is not None and auth.exclude:
        notes.append(f"zap: auth.exclude {len(auth.exclude)} pattern(s): {'; '.join(auth.exclude)}")
    if auth is not None and auth.visit:
        notes.append(f"zap: auth.visit {len(auth.visit)} path(s)")
    return notes


def _zap_login(base_url: str, auth: LoginAuth) -> zapplan.ZapLogin:
    users = {
        name: (creds.username, creds.password)
        for name in AUTH_IDENTITIES
        if (creds := getattr(auth.users, name)) is not None
    }
    return zapplan.ZapLogin(
        url=zapplan.scope_url(base_url) + auth.url,
        format=auth.format,
        username_field=auth.fields.username,
        password_field=auth.fields.password,
        token_from=auth.token_from,
        send=auth.send or login.default_send(auth.token_from),
        logged_out=auth.logged_out,
        users=users,
    )


def _zap_plan(
    ctx: ToolContext, recipe: RunRecipe, session: login.Session | None
) -> tuple[str, int]:
    """The plan text and the minutes `docker start -a` may take."""
    mode = "active" if ctx.active else "baseline"
    limits = zapplan.PlanLimits(
        ZAP_SPIDER_MIN[mode],
        ZAP_PASSIVE_WAIT_MIN,
        ZAP_ACTIVE_MIN if ctx.active else None,
        ZAP_AJAX_MIN,
    )
    auth = recipe.auth
    excludes = None
    if auth is not None:
        excludes = zapplan.exclude_paths(recipe.base_url, list(auth.exclude), authenticated=True)
    zap_login = None
    if isinstance(auth, LoginAuth) and session is not None:
        zap_login = _zap_login(recipe.base_url, auth)
    plan = zapplan.build_plan(
        recipe.base_url,
        limits,
        session.header if session and zap_login is None else None,
        excludes,
        zap_login,
        list(auth.visit) if auth is not None else None,
    )

    return zapplan.plan_text(plan), limits.plan_seconds // 60 + ZAP_GRACE_MIN


def _zap(
    ops: DockerOps,
    ctx: ToolContext,
    run: ToolRun,
    recipe: RunRecipe,
    network: str,
    container: str,
    result: DynamicResult,
    session: login.Session | None = None,
) -> None:
    if run.status != "ran":
        return
    mode = "active" if ctx.active else "baseline"
    plan, timeout_min = _zap_plan(ctx, recipe, session)
    run.notes.append(f"zap: {mode}")
    run.notes.append("zap: ajax spider")
    run.notes.extend(zap_recipe_notes(recipe.auth))
    # the plan holds the session header: it lives in the work directory (outside the run
    # directory, removed with it) and is deleted as soon as it is copied into the container
    wrk = ctx.workdir / "dynamic" / "zap"
    wrk.mkdir(parents=True, exist_ok=True)
    plan_path = wrk / zapplan.PLAN_FILE
    plan_path.touch(mode=0o600)
    plan_path.write_text(plan)
    created = ops.container(
        "create",
        "--name",
        container,
        "--network",
        network,
        "--user",
        "root",
        images.ZAP_IMAGE,
        "sh",
        "-c",
        ZAP_COMMAND,
        timeout=120,
    )
    if created.rc != 0:
        plan_path.unlink(missing_ok=True)
        run.fail("cannot create the ZAP container: " + failure_reason("docker", created))
        return
    copied = ops.container("cp", f"{wrk}/.", f"{container}:{zapplan.WORK_DIR}", timeout=120)
    plan_path.unlink(missing_ok=True)
    if copied.rc != 0:
        run.fail("cannot copy into the ZAP container: " + failure_reason("docker", copied))
        return
    runlog.emit("zap", f"zap {mode} scan started", event="start")
    with runlog.log_source("zap"):
        started = ops.container("start", "-a", container, timeout=timeout_min * 60)
    run.raw_err = started.stdout + started.stderr
    if started.timed_out:
        ops.container("rm", "-f", container, timeout=120)
        run.fail(f"zap timed out after {timeout_min} min")
        return
    report = wrk / zapplan.REPORT_FILE
    urls = wrk / zapplan.URLS_FILE
    ops.container("cp", f"{container}:{zapplan.WORK_DIR}/{zapplan.REPORT_FILE}", str(report))
    ops.container("cp", f"{container}:{zapplan.WORK_DIR}/{zapplan.URLS_FILE}", str(urls))
    if urls.exists():
        result.zap_urls = zapplan.unique_urls(urls.read_text(encoding="utf-8", errors="replace"))
    # 0: ok; 2: the plan finished with warnings; 1: a job failed (the AF's own exit codes)
    if started.rc not in (0, 2) or not report.exists():
        run.fail(failure_reason("zap", started))
        return
    text = report.read_text(encoding="utf-8", errors="replace")
    run.raw_out = text
    try:
        run.findings = zap_parser.parse_report(text)
    except ValueError as exc:
        run.fail(f"ZAP report unreadable: {exc}")
        return
    run.version = _zap_version(text)


def _zap_version(report: str) -> str | None:
    with contextlib.suppress(json.JSONDecodeError, AttributeError):
        return json.loads(report).get("@version")
    return None


NUCLEI_HOME = "/root"


def _prepare_nuclei(ops: DockerOps, run: ToolRun, volume: str) -> None:
    pulled = ops.pull(images.NUCLEI_IMAGE)
    if pulled.rc != 0:
        run.fail(f"cannot pull {images.NUCLEI_IMAGE}: " + failure_reason("docker", pulled))
        return
    ops.volume_create(volume)
    with runlog.log_source("nuclei"):
        update = ops.container(
            "run",
            "--rm",
            "-v",
            f"{volume}:{NUCLEI_HOME}",
            images.NUCLEI_IMAGE,
            "-update-templates",  # not with -duc: it also blocks the template download
            timeout=900,
        )
    if update.rc != 0:
        run.fail("cannot download the Nuclei templates: " + failure_reason("nuclei", update))


def _nuclei(
    ops: DockerOps,
    run: ToolRun,
    recipe: RunRecipe,
    network: str,
    volume: str,
    session: login.Session | None = None,
) -> None:
    if run.status != "ran":
        return
    # nuclei: -H, -header takes "(cli, file)": with a header the value is a file path, so the
    # token is copied in (docker cp) and never appears in a host argv
    header = ["-H", images.HEADER_PATH] if session else []
    argv = [
        "--network",
        network,
        "-v",
        f"{volume}:{NUCLEI_HOME}",
        images.NUCLEI_IMAGE,
        "-u",
        recipe.base_url,
        "-jsonl",
        "-silent",
        "-duc",
        "-ni",
        "-nc",
        "-timeout",
        "5",
        "-rl",
        "150",
        *header,
    ]
    runlog.emit("nuclei", "nuclei scan started", event="start")
    with runlog.log_source("nuclei"):
        if session:
            out = images.run_with_header(ops, argv, session.header)
        else:
            out = ops.container("run", "--rm", *argv)
    run.raw_out, run.raw_err = out.stdout, out.stderr
    if out.rc != 0:
        run.fail(failure_reason("nuclei", out))
        return
    try:
        run.findings = nuclei_parser.parse_jsonl(out.stdout)
    except ValueError as exc:
        run.fail(f"nuclei output unreadable: {exc}")
        return
    version = ops.container("run", "--rm", images.NUCLEI_IMAGE, "-version", timeout=120)
    from assay.tools.base import parse_version

    run.version = parse_version(version.stdout + version.stderr)
