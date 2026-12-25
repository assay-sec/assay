"""`assay doctor` (global-config criteria 27 and 31): what is installed, from where, and whether
Assay is ready. The report is plain data (`collect`), printed as text or as JSON (AD-089).

Exit 0 when every required tool is found, 1 when one is missing. CodeQL and Docker are reported
but optional (CodeQL is installed on request, Docker is for the dynamic stage and the hunter).
A loose `~/.assay/` is a warning, not a failure."""

from __future__ import annotations

import json
import shutil
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from assay import container_tools, rules
from assay.dynamic.docker import DockerOps
from assay.home import assay_home, permission_warning, repaired_from
from assay.installer import Manifest, load_manifest
from assay.runner import Runner, docker_host_warning, run_binary
from assay.tools.base import version_of
from assay.tools.locate import ORIGIN_ASSAY, locate
from assay.wordlists import describe

ASSAY_ONLY = frozenset({"sqlmap", "dalfox"})  # only the hash-verified copy of `assay install`
# a Linux binary that only runs in a container: the host never executes it, the version shown is the
# manifest's (param-xss, AD-344)
CONTAINER_ONLY = frozenset({"dalfox"})
VERSION_ARGS: dict[str, list[str]] = {
    "trivy": ["--version"],
    "gitleaks": ["version"],
    "trufflehog": ["--version"],
    "semgrep": ["--version"],
    "opengrep": ["--version"],
    "guarddog": ["--version"],
    "codeql": ["version", "--format=terse"],
    "zizmor": ["--version"],
    "checkov": ["--version"],
    "kube-linter": ["version"],
}


# The LLM runtimes `--fix-guide` can use (cli-runtimes): reported, never required.
RUNTIMES = ("claude", "codex", "cursor-agent")


def alerts_schedule_status() -> dict[str, Any]:
    """The alerts schedule, read-only (a plist file or `crontab -l`; never `launchctl`)."""
    from assay.triggers import schedule, schedule_alerts

    try:
        return schedule_alerts.status(schedule.Env())
    except (OSError, schedule.ScheduleError):
        return {"installed": False}


def _read_alerts_schedule() -> dict[str, Any]:
    return alerts_schedule_status()  # looked up by name when called, so a test can replace it


@dataclass
class DoctorDeps:
    manifest: Manifest = field(default_factory=load_manifest)
    runner: Runner = run_binary
    which: Callable[[str], str | None] = shutil.which
    docker: Callable[[Runner], DockerOps] = DockerOps
    alerts_schedule: Callable[[], dict[str, Any]] = _read_alerts_schedule


def default_deps() -> DoctorDeps:
    return DoctorDeps()


def collect(deps: DoctorDeps) -> dict[str, Any]:
    """Pure over the injected seams: the whole report."""
    tools: list[dict[str, Any]] = []
    for name, spec in deps.manifest.tools.items():
        found = locate(name, deps.which)
        if name in ASSAY_ONLY and found and found[1] != ORIGIN_ASSAY:
            found = None  # a copy the scan would not use (AD-188)
        version = None
        if found and name in CONTAINER_ONLY:
            version = spec["version"]
        elif found:
            version = version_of(deps.runner, [found[0], *VERSION_ARGS.get(name, ["--version"])])
        tools.append(
            {
                "name": name,
                "required": not spec.get("optional", False),
                "version": version,
                "origin": found[1] if found else None,
                "path": found[0] if found else None,
                "manifest_version": spec["version"],
                "status": "ok" if found else "missing",
            }
        )
    runtimes: list[dict[str, Any]] = []
    for name in RUNTIMES:
        path = deps.which(name)
        runtimes.append(
            {
                "name": name,
                "version": version_of(deps.runner, [path, "--version"]) if path else None,
                "path": path,
                "status": "ok" if path else "missing",
            }
        )
    docker_path = deps.which("docker")
    daemon = False
    found_images: dict[str, dict] | None = None
    if docker_path:
        ops = deps.docker(deps.runner)
        daemon = ops.daemon_ok()
        if daemon:
            found_images = container_tools.inspect(ops)
    sqlmap_tree = any(t["name"] == "sqlmap" and t["status"] == "ok" for t in tools)
    home = assay_home()
    home_exists = False
    mode = None
    warnings = [w for w in (docker_host_warning(),) if w]
    try:
        home_exists = home.exists()
        if home_exists:
            mode = f"{stat.S_IMODE(home.stat().st_mode):04o}"
        perm_warn = permission_warning(home)
        if perm_warn:
            warnings.insert(0, perm_warn)
        was = repaired_from(home)
        if was is not None:  # the command's own start-up put it back to 0700 before this ran
            warnings.append(
                f"{home} had mode {was:04o}: group or others could read it; it was set to 0700 now"
            )
    except OSError as exc:
        warnings.append(f"{home} is not accessible: {exc.strerror or exc}")
    missing = [t["name"] for t in tools if t["required"] and t["status"] == "missing"]
    scheduled = deps.alerts_schedule()
    if scheduled.get("damaged"):
        warnings.append(
            f"alerts schedule is damaged: {scheduled['damaged']} (assay schedule install-alerts "
            "--yes writes it again)"
        )
    try:
        wordlists = describe()
    except OSError:
        wordlists = {"present": False}
    try:
        semgrep_rules = rules.doctor_rows()
    except OSError:
        semgrep_rules = []
    return {
        **({"alerts_schedule": scheduled} if scheduled.get("installed") else {}),
        "ready": not missing,
        "missing": missing,
        "tools": tools,
        "runtimes": runtimes,
        "container_tools": container_tools.doctor_rows(found_images, sqlmap_tree),
        "docker": {"installed": docker_path is not None, "daemon": daemon, "required": False},
        "home": {"path": str(home), "exists": home_exists, "mode": mode},
        "wordlists": wordlists,
        "semgrep_rules": semgrep_rules,
        "warnings": warnings,
    }


def render_text(report: dict[str, Any]) -> str:
    rows = [f"{'tool':<12}{'version':<12}{'from':<8}path"]
    for t in report["tools"]:
        if t["status"] == "missing":
            hint = f"assay install --tools {t['name']}" if not t["required"] else "assay install"
            note = "optional, " if not t["required"] else ""
            only = "; only the copy from assay install is used" if t["name"] in ASSAY_ONLY else ""
            rows.append(f"{t['name']:<12}{'missing':<12}{'-':<8}({note}run: {hint}{only})")
        else:
            version = t["version"] or "unknown"
            rows.append(f"{t['name']:<12}{version:<12}{t['origin']:<8}{t['path']}")
    for r in report["runtimes"]:
        shown = (r["version"] or "unknown") if r["status"] == "ok" else "missing"
        rows.append(f"{r['name']:<12}{shown:<12}{'-':<8}{r['path'] or '(optional: LLM runtime)'}")
    d = report["docker"]
    if not d["installed"]:
        docker = "missing (optional: needed for the dynamic stage and the hunter)"
    else:
        docker = "installed, daemon " + ("running" if d["daemon"] else "not reachable")
    rows.append(f"{'docker':<12}{docker}")
    rows.append("container tools (optional; the pinned images, checked locally, never pulled)")
    for c in report["container_tools"]:
        rows.append(f"  {c['name']:<12}{_container_line(c)}")
    h = report["home"]
    rows.append(f"{'~/.assay':<12}{h['path']} (mode {h['mode'] or 'not created yet'})")
    w = report["wordlists"]
    if w["present"]:
        rows.append(
            f"{'wordlists':<12}{w['source']}, {w['files']} files, "
            f"{w['bytes'] / 1024**2:.1f} MB ({w['path']})"
        )
    else:
        rows.append(f"{'wordlists':<12}none (optional: assay install --wordlists curated)")
    rows.extend(_rules_lines(report.get("semgrep_rules") or []))
    a = report.get("alerts_schedule")
    if a:
        when = f"{a['every']} {a['at']}" + (f" {a['weekday']}" if a["weekday"] else "")
        rows.append(f"{'alerts':<12}scheduled {when} ({a['backend']}): assay alerts update")
    rows.extend(f"warning: {w}" for w in report["warnings"])
    if report["ready"]:
        rows.append("ready: every required tool is installed")
    else:
        rows.append("not ready: missing " + ", ".join(report["missing"]) + " (run: assay install)")
    return "\n".join(rows)


def _rules_lines(pins: list[dict[str, Any]]) -> list[str]:
    """The Semgrep ruleset pins (app-controls S1): name, sha256 prefix, date, rule count, and
    whether the file still matches the lock; nothing pinned says how to pin."""
    if not pins:
        return [f"{'semgrep rules':<14}not pinned (run: assay install --tools semgrep)"]
    out = [f"{'semgrep rules':<14}pinned in semgrep-rules.lock"]
    for p in pins:
        if p.get("status") == "damaged":
            out.append(f"  {p['name']:<18}DAMAGED: {p['detail']}")
            continue
        flag = (
            ""
            if p["status"] == "ok"
            else f"  {p['status'].upper()}: run assay install --refresh-rules"
        )
        out.append(f"  {p['name']:<18}{p['sha256']}  {p['fetched']}  {p['rules']} rules{flag}")
    return out


def _box_detail(c: dict[str, Any]) -> str:
    """The attack box's pinned tools and template release, from its image labels."""
    if c["name"] != "attack-box" or not c.get("tools"):
        return ""
    parts = []
    for t in c["tools"]:
        note = (
            f" (templates {c['templates']})" if t["name"] == "nuclei" and c.get("templates") else ""
        )
        parts.append(f"{t['name']} {t['version']}{note}")
    return "; " + ", ".join(parts)


def _container_line(c: dict[str, Any]) -> str:
    ref = c["image"]
    if c["status"] == "unknown":
        return f"unknown, Docker daemon not reachable ({ref})"
    if c["status"] == "stale":
        return f"stale ({ref}); run: {container_tools.IMAGES_HINT}"
    if c["status"] == "ok":
        tree = "; installed tree present" if c["name"] == "sqlmap" else ""
        recipe = (
            "; recipe unknown" if c["name"] == "attack-box" and c.get("recipe") == "unknown" else ""
        )
        return f"{c['version']} present locally ({ref}){tree}{_box_detail(c)}{recipe}"
    return f"missing ({ref}); run: {c['hint']}"


def run_doctor(as_json: bool, deps: DoctorDeps | None = None) -> tuple[int, str]:
    """`(exit code, output)`: 0 ready, 1 something required is missing."""
    report = collect(deps or default_deps())
    text = json.dumps(report, indent=2) if as_json else render_text(report)
    return (0 if report["ready"] else 1), text
