"""The canary step of the dynamic stage (oob-canary, AD-335..AD-339). One receiver container of
Assay's own, on the run's `--internal` network from the pinned runner image, is proven with a
self-test, then one GET per URL-like parameter carries its address with a fresh token; a hit
whose source is one of the target's services is a finding. The receiver is read only through
`docker logs` and `docker network inspect`, never through the network. Everything that decides
an outcome is in `assay.tools.canary` (pure); this module runs the containers and keeps the
ledger honest: a parameter that was not tested to an answer is never counted as clean."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from assay import runlog
from assay.config import CanaryConfig, RunRecipe
from assay.dynamic import docker as images
from assay.dynamic.canary_agent import SCRIPT
from assay.dynamic.docker import DockerOps
from assay.dynamic.login import Session
from assay.dynamic.recipe import Compose
from assay.dynamic.target import TargetStack
from assay.tools import canary as cy
from assay.tools.base import ToolRun, failure_reason

POLL_S = 0.5
MIN_SLICE_S = 1.0
HITS_ARTIFACT = "dast/canary/hits.jsonl"


def prepare(ops: DockerOps, run: ToolRun, compose: Compose) -> None:
    """Before the internal network exists: the recipe must not use the receiver's name and the
    image must be local (criteria 3 and 4)."""
    if run.status != "ran":
        return
    clash = cy.reserved_name(compose.services)
    if clash is not None:
        run.fail(f"recipe uses the reserved name {cy.ALIAS} ({clash})")
        return
    out = ops.pull(images.SQLMAP_IMAGE)
    if out.rc != 0:
        run.fail(f"cannot pull {images.SQLMAP_IMAGE}: " + failure_reason("docker", out))


@dataclass
class Clock:
    now: Callable[[], float]
    sleep: Callable[[float], None]


@dataclass
class Report:
    answered: int = 0
    no_callback: list[cy.Candidate] = field(default_factory=list)
    foreign: list[cy.Candidate] = field(default_factory=list)
    not_tested: list[cy.Candidate] = field(default_factory=list)  # the receiver's log was full
    send_failed: list[cy.Candidate] = field(default_factory=list)
    skipped_time: list[cy.Candidate] = field(default_factory=list)
    died: list[cy.Candidate] = field(default_factory=list)
    no_addresses: list[cy.Candidate] = field(default_factory=list)  # docker gave no target address
    lines: list[str] = field(default_factory=list)  # tools/canary.out


class Receiver:
    """The receiver container of one run, started on `network` and read through Docker."""

    def __init__(self, ops: DockerOps, network: str, name: str, clock: Clock) -> None:
        self.ops, self.network, self.name, self.clock = ops, network, name, clock
        self.last_log = ""
        self.notes: list[str] = []

    def start(self) -> str | None:
        argv = cy.receiver_argv(self.name, self.network, images.SQLMAP_IMAGE, SCRIPT)
        out = self.ops.container(*argv, timeout=120)
        if out.rc != 0:
            return "cannot start the canary receiver: " + failure_reason("docker", out)
        return None

    def read(self) -> cy.Hits:
        out = self.ops.container_logs(self.name)
        self.last_log = out.stdout + out.stderr
        hits = cy.parse_hits(self.last_log)
        self.notes.extend(n for n in hits.notes if n not in self.notes)
        return hits

    def alive(self) -> bool:
        return self.ops.is_running(self.name)

    def remove(self) -> None:
        self.ops.container("rm", "-f", self.name, timeout=120)

    def self_test(self, wait: float) -> str | None:
        """One GET from a pinned curl container on the same network, then read the log until its
        hit appears or `wait` seconds pass. Returns why it failed, or None."""
        token = cy.mint_token()
        self.ops.container(
            "run", "--rm", "--network", self.network, images.CURL_IMAGE, "-s", "-o", "/dev/null",
            "-w", "%{http_code}", "--max-time", "10", cy.canary_url(token),
            timeout=60,
        )  # fmt: skip
        deadline = self.clock.now() + wait
        while True:
            if any(cy.path_carries(h.path, token) for h in self.read().hits):
                return None
            if not self.alive():
                return "canary receiver exited before the self-test"
            if self.clock.now() >= deadline:
                return "canary receiver did not answer the self-test"
            self.clock.sleep(POLL_S)


def run(
    ops: DockerOps,
    stack: TargetStack,
    recipe: RunRecipe,
    network: str,
    project: str,
    run_id: str,
    tool: ToolRun,
    zap_urls: str | None,
    session: Session | None,
    clock: Clock,
    mask: Callable[[str], str] = lambda text: text,
) -> None:
    """Fills `tool` (status, reason, notes, findings, artifacts, raw output). The receiver is
    removed whatever happens."""
    if tool.status != "ran":
        return
    cfg = recipe.canary
    tool.notes.append(cy.MEANING_NOTE)
    tool.notes.append(cy.caps_note(cfg))
    if zap_urls is None:
        tool.notes.append(cy.count_note(0, 0))
        tool.fail("no endpoints: zap produced no URL list")
        return
    selection = cy.select_params(zap_urls, recipe.base_url, cfg.max_params)
    if selection.skipped:
        tool.notes.append(
            "canary: skipped, by reason: "
            + ", ".join(f"{k} {v}" for k, v in sorted(selection.skipped.items()))
        )
    total = len(selection.candidates) + len(selection.skipped_cap)
    if not selection.candidates:
        tool.notes.append(cy.count_note(0, total))
        tool.skip("no URL parameter that looks like a URL or host in the ZAP list (0 parameters)")
        return
    receiver = Receiver(ops, network, f"assay-{run_id}-canary", clock)
    runlog.emit("canary", "canary receiver starting", event="start")
    try:
        why = receiver.start()
        if why is None:
            why = receiver.self_test(float(cfg.wait_seconds))
        if why is not None:
            tool.notes.append(cy.count_note(0, total))
            tool.fail(why)
            return
        tool.notes.append(f"canary: receiver reachable at {cy.ALIAS}:{cy.PORT} (self-test ok)")
        names = list(stack.compose.services)
        if not _addresses(ops, network, names):
            tool.notes.append(cy.count_note(0, total))
            tool.fail(
                "cannot read the target's addresses from docker network inspect and docker ps: "
                "no hit could be attributed"
            )
            return
        report = _probe(stack, cfg, selection, receiver, network, names, session, clock, tool)
        tool.raw_out = mask("\n".join(report.lines))
        _verdict(tool, report, selection)
    finally:
        tool.notes.extend(n for n in receiver.notes if n not in tool.notes)
        if receiver.last_log:
            hits = cy.parse_hits(receiver.last_log).hits
            tool.artifacts[HITS_ARTIFACT] = cy.hits_jsonl(hits, mask)
        receiver.remove()
        runlog.emit("canary", "canary receiver removed", event="end", rc=0)


def _addresses(ops: DockerOps, network: str, services: list[str]) -> dict[str, str]:
    """The target's own addresses, read from Docker at the time of the hit (AD-336): addresses
    from `network inspect`, services from the Compose label (AD-359). A failed call is {}."""
    inspected = ops.network_containers(network)
    labelled = ops.network_services(network)
    if inspected.rc != 0 or labelled.rc != 0:
        return {}
    return cy.parse_addresses(inspected.stdout, labelled.stdout, services)


def _check(
    stack: TargetStack,
    receiver: Receiver,
    candidate: cy.Candidate,
    token: str,
    wait: float,
    addresses: Callable[[], dict[str, str]],
    header: str | None,
    clock: Clock,
) -> tuple[str, cy.Attribution]:
    """One GET and the wait for its callback: hit | foreign | not_tested | send_failed | none."""
    status, _ = stack.request(header, cy.request_path(candidate, token))
    deadline = clock.now() + wait
    while True:
        hits = receiver.read()
        carried = [h for h in hits.hits if cy.path_carries(h.path, token)]
        known = addresses() if carried else {}
        if carried and not known:
            return "no_addresses", cy.Attribution("none")
        att = cy.attribute(carried, token, known) if carried else cy.Attribution("none")
        if att.verdict == "target":
            return "hit", att
        if clock.now() >= deadline:
            break
        clock.sleep(POLL_S)
    if att.verdict == "foreign":
        return "foreign", att
    if hits.receiver_dropped > 0:
        return "not_tested", att
    return ("send_failed" if status is None else "none"), att


def _probe(
    stack: TargetStack,
    cfg: CanaryConfig,
    selection: cy.Selection,
    receiver: Receiver,
    network: str,
    services: list[str],
    session: Session | None,
    clock: Clock,
    tool: ToolRun,
) -> Report:
    report = Report()
    header = session.header if session is not None else None

    def addresses() -> dict[str, str]:
        return _addresses(receiver.ops, network, services)

    start = clock.now()
    candidates = selection.candidates
    for index, cand in enumerate(candidates):
        left = cfg.total_seconds - (clock.now() - start)
        if left < MIN_SLICE_S:
            report.skipped_time = candidates[index:]
            break
        if not receiver.alive():
            report.died = candidates[index:]
            break
        wait = min(float(cfg.wait_seconds), left)
        token = cy.mint_token()
        runlog.emit("canary", f"canary {cand.label()} started", event="start")
        outcome, att = _check(stack, receiver, cand, token, wait, addresses, header, clock)
        if outcome in ("none", "send_failed") and not receiver.alive():
            report.died = candidates[index:]
            break
        report.lines.append(f"GET {cand.label()}: {outcome}")
        if outcome == "hit" and att.hit is not None:
            report.answered += 1
            replay_wait = min(
                float(cfg.wait_seconds), max(cfg.total_seconds - (clock.now() - start), 0.0)
            )
            second, _ = _check(
                stack, receiver, cand, cy.mint_token(), replay_wait, addresses, header, clock
            )
            report.lines.append(f"GET {cand.label()} replay: {second}")
            tool.findings.append(
                cy.to_finding(
                    cand, att.hit, att.service or "", confirmed=second == "hit",
                    replay_missed=second != "hit",
                )
            )  # fmt: skip
        elif outcome == "foreign":
            report.answered += 1
            report.foreign.append(cand)
        elif outcome == "none":
            report.answered += 1
            report.no_callback.append(cand)
        elif outcome == "not_tested":
            report.not_tested.append(cand)
        elif outcome == "no_addresses":
            report.no_addresses.append(cand)
        else:
            report.send_failed.append(cand)
    return report


def _names(candidates: list[cy.Candidate]) -> str:
    return ", ".join(c.label() for c in candidates)


def _verdict(tool: ToolRun, report: Report, selection: cy.Selection) -> None:
    """`ran` only when every selected parameter was tested to an answer (a hit or no callback)
    and none was skipped; else `failed: incomplete`, naming what was not (criteria 20-24)."""
    total = len(selection.candidates) + len(selection.skipped_cap)
    tool.notes.append(
        f"canary: tested {report.answered} of {total} parameters (GET query parameters only; "
        "request bodies and headers are not tested)"
    )
    tool.notes.append(cy.count_note(report.answered, total - report.answered))
    unreached = len(report.not_tested) + len(report.send_failed) + len(report.no_addresses)
    if unreached:
        tool.notes.append(
            f"canary: of the skipped, {unreached} were not tested (log full, request failed to "
            "send or target addresses unreadable)"
        )
    tool.notes.append("canary: HTTP callbacks only; DNS-only callbacks are not seen")
    if report.no_callback:
        tool.notes.append(f"canary: no callback: {_names(report.no_callback)}")
    for cand in report.foreign:
        tool.notes.append(
            f"canary: hit for {cand.name} came from an address that is not a target service"
        )
    if selection.skipped_cap:
        tool.notes.append(f"canary: skipped by cap: {_names(selection.skipped_cap)}")
    parts = []
    if report.died:
        parts.append(f"receiver died mid-run, not tested: {_names(report.died)}")
    if report.no_addresses:
        parts.append(
            f"not tested: the target's addresses could not be read: {_names(report.no_addresses)}"
        )
    if report.not_tested:
        parts.append(f"not tested: canary log full: {_names(report.not_tested)}")
    if report.send_failed:
        parts.append(f"request failed to send: {_names(report.send_failed)}")
    if report.skipped_time:
        parts.append(f"skipped by the total time cap: {_names(report.skipped_time)}")
    if selection.skipped_cap:
        parts.append(f"skipped by cap: {_names(selection.skipped_cap)}")
    if not parts:
        return
    tool.status = "failed"
    tool.reason = f"incomplete: tested {report.answered} of {total} parameters; " + "; ".join(parts)
    tool.keep_findings = True


class HuntCanary:
    """The receiver of one hunt session (S3, AD-340). The hunter never reads it: the model sees
    only `CANARY_URL`, and the replay asks `oracle(token)` for an answer it cannot shape. The
    target's addresses are read from Docker on every call, so a restart (new addresses) is
    always seen (criterion 34)."""

    def __init__(
        self,
        ops: DockerOps,
        network: str,
        name: str,
        services: list[str],
        wait_seconds: float,
        clock: Clock,
    ) -> None:
        self.receiver = Receiver(ops, network, name, clock)
        self.network, self.services = network, services
        self.wait, self.clock = wait_seconds, clock
        self.started = False

    @property
    def url(self) -> str:
        return cy.base_url()

    def start(self) -> str | None:
        """None when the receiver is up and proven by the self-test, else why not (criterion 30);
        a receiver that failed is removed at once."""
        why = self.receiver.start()
        if why is None:
            why = self.receiver.self_test(self.wait)
        if why is not None:
            self.receiver.remove()
            return why
        self.started = True
        return None

    def oracle(self, token: str, max_wait: float | None = None) -> str:
        """Criterion 31: `hit`, `no_hit` (nothing attributed within `wait_seconds`) or
        `unavailable` (receiver off, dead, its log full, or the target's addresses unreadable).
        `max_wait` is what is left of the hunt's `max_minutes`: the wait never passes it, and a
        wait cut short by it is `unavailable`, not `no_hit` (the full wait never ran)."""
        if not self.started or not self.receiver.alive():
            return cy.OOB_UNAVAILABLE
        wait = self.wait if max_wait is None else min(self.wait, max(max_wait, 0.0))
        cut = wait < self.wait
        deadline = self.clock.now() + wait
        while True:
            hits = self.receiver.read()
            carried = [h for h in hits.hits if cy.path_carries(h.path, token)]
            if carried:
                known = _addresses(self.receiver.ops, self.network, self.services)
                if not known:
                    return cy.OOB_UNAVAILABLE
                if cy.oob_result(carried, token, known) == cy.OOB_HIT:
                    return cy.OOB_HIT
            if not self.receiver.alive():
                return cy.OOB_UNAVAILABLE
            if self.clock.now() >= deadline:
                if hits.receiver_dropped > 0 or cut:
                    return cy.OOB_UNAVAILABLE
                return cy.OOB_NO_HIT
            self.clock.sleep(POLL_S)

    def stopped_hit(self, token: str) -> str | None:
        """Criterion 33: one read, no wait, of a run made while the target was stopped. The note
        (None: no hit) says who sent the callback: a target service by name, or a source that is
        not one (a PoC box calling the receiver itself is not the target)."""
        if not self.started:
            return None
        hits = self.receiver.read().hits
        if not cy.hit_while_stopped(hits, token):
            return None
        known = _addresses(self.receiver.ops, self.network, self.services)
        seen = cy.attribute(hits, token, known)
        if seen.verdict == "target":
            return f"{cy.STOPPED_NOTE} (sent by target service {seen.service})"
        return f"{cy.STOPPED_NOTE} (sent by a non-target source)"

    def remove(self) -> None:
        self.receiver.remove()
        self.started = False


def oracle(canary: HuntCanary | None, token: str) -> str:
    """`canary_stage.oracle(token)` of the plan: `unavailable` when the session has no receiver."""
    return cy.OOB_UNAVAILABLE if canary is None else canary.oracle(token)
