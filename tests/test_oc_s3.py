"""oob-canary S3 (criteria 28-34): the hunter's callback oracle. Written from the plan's criteria
and their values, against hunt-proof's shipped shape (AD-360). Fake Docker, fake driver; no
model, no network."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from assay.dynamic import canary_stage
from assay.dynamic import docker as images
from assay.dynamic.canary_stage import Clock, HuntCanary
from assay.hunt import oracles
from assay.hunt.candidate import Candidate
from assay.hunt.replay import replay_all
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools import canary as cy
from tests.test_h1_hunt_session import deps_for, hunt, ledger
from tests.test_h1_hunt_session import scan as scan
from tests.test_h2_hunt_replay import PocDocker, args, doc, report_all

TARGET_IP = "172.20.0.3"
BOX_IP = "172.20.0.50"
NEW_TARGET_IP = "172.20.0.77"


# -- fakes -----------------------------------------------------------------------------------


class Time:
    def __init__(self) -> None:
        self.t = 0.0

    def clock(self) -> Clock:
        return Clock(lambda: self.t, self._sleep)

    def _sleep(self, s: float) -> None:
        self.t += s


class ReceiverFake:
    """The receiver of the hunt as Docker shows it: a started container, its hit log, the
    network's addresses and the Compose labels."""

    def __init__(self) -> None:
        self.log_lines: list[str] = []
        self.alive = True
        self.run_rc = 0
        self.selftest = True
        self.dropped = 0
        self.targets = {"web": TARGET_IP}
        self.inspect_rc = 0
        self.started: list[tuple[str, ...]] = []
        self.removed: list[str] = []

    def hit(self, ip: str, path: str) -> None:
        self.log_lines.append(
            json.dumps({"t": 1.0, "ip": ip, "m": "GET", "p": path, "h": {"user-agent": "ua"}})
        )

    def serve(self, args: tuple[str, ...]) -> Outcome | None:
        """The receiver-shaped `docker` calls; None for anything else."""
        if args[0] == "run" and "-d" in args and images.SQLMAP_IMAGE in args:
            self.started.append(args)
            return Outcome(125, "", "no space left") if self.run_rc else Outcome(0, "cid")
        if args[0] == "run" and images.CURL_IMAGE in args and args[-1].startswith("http://assay-"):
            if self.selftest:
                self.hit("172.20.0.9", args[-1].split(f"{cy.ALIAS}:{cy.PORT}", 1)[1])
            return Outcome(0, "200")
        if args[0] == "rm" and args[-1].endswith("-canary"):
            self.removed.append(args[-1])
            return Outcome(0)
        return None

    def logs(self) -> Outcome:
        lines = "".join(x + "\n" for x in self.log_lines)
        if self.dropped:
            lines += json.dumps({"dropped": self.dropped}) + "\n"
        return Outcome(0, lines)

    def inspect(self) -> Outcome:
        if self.inspect_rc:
            return Outcome(1, "", "Error: No such network")
        data = {
            f"id{i}": {"Name": f"c-{s}", "IPv4Address": f"{ip}/16"}
            for i, (s, ip) in enumerate(self.targets.items())
        }
        data["idbox"] = {"Name": "poc-box", "IPv4Address": f"{BOX_IP}/16"}
        return Outcome(0, json.dumps(data))

    def services(self) -> Outcome:
        if self.inspect_rc:
            return Outcome(1, "", "Error: No such network")
        rows = [f"id{i}\t{s}" for i, s in enumerate(self.targets)] + ["idbox\t"]
        return Outcome(0, "\n".join(rows) + "\n")


class BareOps:
    """What `HuntCanary` needs from `DockerOps`, over a `ReceiverFake`."""

    def __init__(self, fake: ReceiverFake) -> None:
        self.fake = fake

    def container(self, *a: str, timeout: float = 0.0) -> Outcome:
        return self.fake.serve(a) or Outcome(0)

    def container_logs(self, name: str) -> Outcome:
        return self.fake.logs()

    def is_running(self, name: str) -> bool:
        return self.fake.alive and not self.fake.removed

    def network_containers(self, name: str) -> Outcome:
        return self.fake.inspect()

    def network_services(self, name: str) -> Outcome:
        return self.fake.services()


def canary(fake: ReceiverFake, t: Time, wait: float = 5.0) -> HuntCanary:
    return HuntCanary(BareOps(fake), "net", "assay-x-canary", ["web"], wait, t.clock())  # type: ignore[arg-type]


class HuntReceiverDocker(PocDocker):
    """A hunt's Docker that also plays the receiver. `callbacks(stopped, token, env)` says which
    source address (or None) calls the receiver for one PoC run."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(lambda script, stopped: Outcome(1 if stopped else 0), **kw)
        self.rx = ReceiverFake()
        self.callbacks: Any = lambda stopped, token: None if stopped else TARGET_IP
        self.tokens: list[tuple[bool, str]] = []

    def container(self, *a: str, timeout: float = 0.0) -> Outcome:
        if a[0] == "run" and "--name" in a and "-poc-" in a[a.index("--name") + 1]:
            token = next((x[13:] for x in a if x.startswith("CANARY_TOKEN=")), "")
            if token:
                self.tokens.append((self.target_stopped, token))
                src = self.callbacks(self.target_stopped, token)
                if src:
                    self.rx.hit(src, f"{cy.PATH_PREFIX}{token}")
        served = self.rx.serve(a)
        if served is not None:
            self.calls.append(("container", *a))
            return served
        return super().container(*a, timeout=timeout)

    def container_logs(self, name: str) -> Outcome:
        return self.rx.logs()

    def is_running(self, name: str) -> bool:
        return self.rx.alive and not self.rx.removed

    def network_containers(self, name: str) -> Outcome:
        return self.rx.inspect()

    def network_services(self, name: str) -> Outcome:
        return self.rx.services()


@pytest.fixture
def hscan(scan: Path) -> Path:
    """The hunt scan with `run.canary.hunt: true`."""
    src = Path(doc(scan)["target"]["source"])
    yaml = src / "assay.yaml"
    yaml.write_text(yaml.read_text().replace("run:\n", "run:\n  canary: {hunt: true}\n", 1))
    return scan


def oob_args(**over: Any) -> dict[str, Any]:
    return args(**{"cwe": "CWE-918", "oob_claim": True, **over})


def candidate_hunt(scan: Path, docker: HuntReceiverDocker, **payload: Any):  # type: ignore[no-untyped-def]
    deps, made = deps_for(docker, report_all(oob_args(**payload)))
    code, out, _ = hunt(scan, deps)
    return code, made, out


def poc_oracle(scan: Path) -> dict[str, Any]:
    found = [f for f in doc(scan)["findings"] if f.get("poc")]
    assert len(found) == 1
    return found[0]["poc"]["oracle"]


# -- criterion 28 ----------------------------------------------------------------------------


def test_c28_hunt_true_starts_the_receiver_on_the_session_network_and_gives_the_box_the_url(
    hscan: Path,
) -> None:
    docker = HuntReceiverDocker()
    deps, made = deps_for(docker, report_all(oob_args()))
    hunt(hscan, deps)
    (argv,) = docker.rx.started
    network = next(c[1] for c in docker.calls if c[0] == "network-create")
    assert argv[argv.index("--network") + 1] == network
    assert argv[argv.index("--network-alias") + 1] == cy.ALIAS
    assert "-p" not in argv and "--read-only" in argv
    box = docker.box_run()
    assert "CANARY_URL=http://assay-canary:8080" in box
    assert [x for x in box if x.startswith("TARGET_URL=")]
    assert any(
        c[:2] == ("container", "run")
        and images.CURL_IMAGE in c
        and c[-1].startswith("http://assay-canary:8080/c/")
        for c in docker.calls
    )  # self-test
    assert ("pull", images.SQLMAP_IMAGE) in docker.calls
    assert docker.rx.removed  # the receiver goes with the session
    assert "$CANARY_URL" in made[0].brief and "oob_claim" in made[0].brief


def test_c28_default_has_no_receiver_and_the_box_env_is_todays(scan: Path) -> None:
    docker = HuntReceiverDocker()
    deps, made = deps_for(docker, report_all(oob_args()))
    hunt(scan, deps)
    assert not docker.rx.started
    assert ("pull", images.SQLMAP_IMAGE) not in docker.calls
    box = docker.box_run()
    assert [x for x in box if x.startswith("TARGET_URL=")]
    assert not [x for x in box if "CANARY" in x]
    assert "CANARY" not in made[0].brief


# -- criterion 29 ----------------------------------------------------------------------------


def test_c29_every_run_gets_url_and_its_own_token_never_in_the_hunt_files(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    deps, made = deps_for(docker, report_all(oob_args()))
    hunt(hscan, deps)
    runs = [r for r in docker.poc_runs]
    assert len(runs) == 4  # the stopped run and three clean runs
    for _, _, argv in runs:
        assert "CANARY_URL=http://assay-canary:8080" in argv
    tokens = [t for _, t in docker.tokens]
    assert len(tokens) == 4 and len(set(tokens)) == 4
    assert all(len(t) == 22 for t in tokens)
    assert [s for s, _ in docker.tokens] == [True, False, False, False]
    out_dir = run_dir_for(hscan) / "hunt"
    texts = "".join(p.read_text(errors="ignore") for p in out_dir.rglob("*") if p.is_file())
    assert texts, "the hunt wrote no files"
    for token in tokens:
        assert token not in texts
        assert token not in made[0].brief


def test_c29_without_the_receiver_there_is_no_canary_env_in_a_replay(scan: Path) -> None:
    docker = HuntReceiverDocker()
    deps, _ = deps_for(docker, report_all(oob_args()))
    hunt(scan, deps)
    assert docker.poc_runs
    assert not [x for _, _, a in docker.poc_runs for x in a if "CANARY" in x]


# -- criterion 30 ----------------------------------------------------------------------------


@pytest.mark.parametrize("failure", ["run", "selftest"])
def test_c30_receiver_failure_carries_on_and_an_oob_claim_gets_no_oracle(
    hscan: Path, failure: str
) -> None:
    docker = HuntReceiverDocker()
    if failure == "run":
        docker.rx.run_rc = 125
    else:
        docker.rx.selftest = False
    deps, _ = deps_for(docker, report_all(oob_args()))
    code, _, _ = hunt(hscan, deps)
    assert code in (0, 1)
    assert ledger(hscan)["status"] == "ran"
    box = docker.box_run()
    assert not [x for x in box if "CANARY" in x]
    assert not [x for _, _, a in docker.poc_runs for x in a if "CANARY" in x]
    assert poc_oracle(hscan) == {
        "result": "no_oracle",
        "check": "canary_callback",
        "detail": "canary_unavailable",
    }
    assert "canary: unavailable" in json.dumps(doc(hscan)["coverage"])
    assert docker.rx.removed or failure == "run"  # a receiver that failed its test is removed


# -- criterion 31 ----------------------------------------------------------------------------


def test_c31_the_target_calling_the_receiver_is_a_hit_corroborated(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    candidate_hunt(hscan, docker)
    assert poc_oracle(hscan) == {
        "result": "corroborated",
        "check": "canary_callback",
        "detail": None,
    }


def test_c31_the_poc_box_calling_the_receiver_itself_is_no_hit(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    docker.callbacks = lambda stopped, token: None if stopped else BOX_IP
    candidate_hunt(hscan, docker)
    assert poc_oracle(hscan) == {
        "result": "not_corroborated",
        "check": "canary_callback",
        "detail": "no_callback",
    }


def test_c31_oracle_hit_no_hit_and_unavailable_by_hand() -> None:
    fake, t = ReceiverFake(), Time()
    c = canary(fake, t)
    assert c.start() is None
    fake.hit(TARGET_IP, "/c/tokA")
    fake.hit(BOX_IP, "/c/tokB")
    fake.hit(TARGET_IP, "/c/tokC/deeper")
    assert c.oracle("tokA") == "hit"
    assert c.oracle("tokC") == "hit"
    before = t.t
    assert c.oracle("tokB") == "no_hit"  # a hit with the token, from the box
    assert t.t - before >= 5  # it waited `wait_seconds`
    assert c.oracle("tokD") == "no_hit"
    fake.alive = False
    assert c.oracle("tokA") == "unavailable"


def test_c31_a_receiver_that_died_while_waiting_is_unavailable() -> None:
    fake, t = ReceiverFake(), Time()
    c = canary(fake, t)
    assert c.start() is None
    fake.alive = False
    assert c.oracle("tokA") == "unavailable"
    assert canary_stage.oracle(None, "x") == "unavailable"


def test_c31_unreadable_addresses_or_a_full_log_are_unavailable_never_no_hit() -> None:
    fake, t = ReceiverFake(), Time()
    c = canary(fake, t)
    assert c.start() is None
    fake.hit(TARGET_IP, "/c/tokA")
    fake.inspect_rc = 1
    assert c.oracle("tokA") == "unavailable"
    fake.inspect_rc = 0
    fake.dropped = 3
    assert c.oracle("tokNone") == "unavailable"


def test_c31_pure_rule_needs_the_token_and_a_target_address() -> None:
    hit = cy.Hit(1.0, TARGET_IP, "GET", "/c/abc", {})
    other = cy.Hit(1.0, BOX_IP, "GET", "/c/abc", {})
    assert cy.oob_result([hit], "abc", {TARGET_IP: "web"}) == "hit"
    assert cy.oob_result([other], "abc", {TARGET_IP: "web"}) == "no_hit"
    assert cy.oob_result([hit], "abd", {TARGET_IP: "web"}) == "no_hit"
    assert cy.oob_result([], "abc", {TARGET_IP: "web"}) == "no_hit"
    assert cy.oob_result([hit], "abc", {}) == "no_hit"


# -- criterion 32 (AD-360) -------------------------------------------------------------------


def test_c32_the_exit_code_verdict_is_unchanged_and_the_oracle_labels_never_drops(
    hscan: Path,
) -> None:
    docker = HuntReceiverDocker()
    docker.callbacks = lambda stopped, token: None  # the target never calls back
    candidate_hunt(hscan, docker)
    found = [f for f in doc(hscan)["findings"] if f.get("poc")]
    assert len(found) == 1  # still reproduced by the exit code (hunt-proof criterion 46)
    assert found[0]["poc"]["oracle"]["result"] == "not_corroborated"
    assert found[0]["poc"]["passed"] == 3


@pytest.mark.parametrize(
    ("results", "expected"),
    [
        (["hit", "hit", "hit"], ("corroborated", None)),
        (["hit", "no_hit", "hit"], ("not_corroborated", "no_callback")),
        (["no_hit"], ("not_corroborated", "no_callback")),
        (["hit", "unavailable"], ("no_oracle", "canary_unavailable")),
        ([None], ("no_oracle", "canary_unavailable")),
        ([], ("no_oracle", "canary_unavailable")),
    ],
)
def test_c32_evaluate_oob(results: list[str | None], expected: tuple[str, str | None]) -> None:
    got = oracles.evaluate_oob(results)
    assert (got.result, got.detail) == expected
    assert got.check == "canary_callback"
    assert (oracles.CANARY_CALLBACK, oracles.NO_CALLBACK, oracles.CANARY_UNAVAILABLE) == (
        "canary_callback",
        "no_callback",
        "canary_unavailable",
    )


def test_c32_a_candidate_without_oob_claim_keeps_its_cwe_oracle(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    deps, _ = deps_for(docker, report_all(args()))  # CWE-89, no claim
    hunt(hscan, deps)
    assert poc_oracle(hscan)["check"] == "sql_error_signature"
    assert "oob" not in json.dumps(poc_oracle(hscan))


def test_c32_the_words_next_to_the_finding() -> None:
    assert oracles.note(oracles.evaluate_oob(["hit"]).json()) == (
        "corroborated: callback from the target seen"
    )
    assert oracles.note(oracles.evaluate_oob(["no_hit"]).json()) == "not corroborated"
    assert "receiver was not available" in oracles.note(oracles.evaluate_oob([None]).json())


# -- criterion 33 ----------------------------------------------------------------------------


def test_c33_a_hit_while_the_target_is_stopped_is_ignored_and_noted(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    # only the stopped run reaches the receiver (from the target's old address)
    docker.callbacks = lambda stopped, token: TARGET_IP if stopped else None
    candidate_hunt(hscan, docker)
    assert poc_oracle(hscan)["result"] == "not_corroborated"  # the stopped hit did not count
    log = next((run_dir_for(hscan) / "hunt" / "replays").glob("*.log"))
    assert "canary: hit while the target was stopped" in log.read_text()
    assert "canary: hit while the target was stopped" in json.dumps(doc(hscan)["coverage"])


def test_c33_pure_rule() -> None:
    hit = cy.Hit(1.0, TARGET_IP, "GET", "/c/abc", {})
    assert cy.hit_while_stopped([hit], "abc")
    assert not cy.hit_while_stopped([hit], "abd")
    assert cy.STOPPED_NOTE == "canary: hit while the target was stopped"


# -- criterion 34 ----------------------------------------------------------------------------


def test_c34_the_target_addresses_are_read_again_after_a_restart() -> None:
    fake, t = ReceiverFake(), Time()
    c = canary(fake, t)
    assert c.start() is None
    fake.hit(TARGET_IP, "/c/before")
    assert c.oracle("before") == "hit"
    fake.targets = {"web": NEW_TARGET_IP}  # the restart gave the containers new addresses
    fake.hit(NEW_TARGET_IP, "/c/after")
    fake.hit(TARGET_IP, "/c/late")  # an address nobody has any more
    assert c.oracle("after") == "hit"
    assert c.oracle("late") == "no_hit"


def test_c34_a_replay_that_restarts_between_rounds_attributes_each_round(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    state = {"n": 0}

    def callbacks(stopped: bool, token: str) -> str | None:
        if stopped:
            return None
        state["n"] += 1
        ip = f"172.20.1.{state['n']}"
        docker.rx.targets = {"web": ip}  # the recreated target has a new address each round
        return ip

    docker.callbacks = callbacks
    candidate_hunt(hscan, docker)
    assert poc_oracle(hscan)["result"] == "corroborated"
    assert state["n"] == 3


# -- replay_all with a fake session: the wiring on its own -----------------------------------


class Session:
    canary_on = True

    def __init__(self, answers: list[str]) -> None:
        self.answers, self.tokens, self.asked, self.stopped_asked = answers, [], [], []

    def stop_target(self) -> None: ...

    def restart(self) -> str:
        return "ready"

    def run_poc(self, script, timeout_s, name, nonce=None, token=None):  # type: ignore[no-untyped-def]
        self.tokens.append((name, token))
        return (1, "", False) if name.endswith("-off") else (0, "", False)

    def canary_oracle(self, token: str) -> str:
        self.asked.append(token)
        return self.answers.pop(0)

    def canary_stopped_hit(self, token: str) -> bool:
        self.stopped_asked.append(token)
        return False


def test_replay_asks_only_for_oob_claims_and_masks_the_tokens(tmp_path: Path) -> None:
    claim = Candidate("c1", "t", "dast", "high", "CWE-918", {}, "d", "x", oob_claim=True)
    plain = Candidate("c2", "t", "dast", "high", "CWE-89", {}, "d", "x")
    session = Session(["hit", "no_hit"])
    redactor = Redactor()
    result = replay_all(session, [claim, plain], tmp_path / "hunt", "run", redactor, runs=2)  # type: ignore[arg-type]
    assert len(session.asked) == 2  # two clean runs of the claim; none for the plain candidate
    assert [r.oob for r in result.records["c1"]] == ["hit", "no_hit"]
    assert all(r.oob is None for r in result.records["c2"])
    tokens = [t for _, t in session.tokens]
    assert len(tokens) == 6 and len(set(tokens)) == 6
    assert len(session.stopped_asked) == 1  # the claim's control run only
    for t in tokens:
        assert redactor.text(f"saw {t}") != f"saw {t}"
    assert result.stats["c1"].reproduced  # the exit code decided; the oracle did not


def test_replay_without_a_canary_session_marks_a_claim_unavailable(tmp_path: Path) -> None:
    class Plain(Session):
        canary_on = False

        def run_poc(self, script, timeout_s, name, nonce=None):  # type: ignore[no-untyped-def]
            return (1, "", False) if name.endswith("-off") else (0, "", False)

    claim = Candidate("c1", "t", "dast", "high", "CWE-918", {}, "d", "x", oob_claim=True)
    result = replay_all(Plain([]), [claim], tmp_path / "hunt", "run", Redactor(), runs=2)  # type: ignore[arg-type]
    assert [r.oob for r in result.records["c1"]] == ["unavailable", "unavailable"]


def test_report_finding_takes_oob_claim_and_only_true_counts(scan: Path) -> None:
    seen: list[Any] = []

    def script(t: HuntTools) -> None:
        t.report_finding(**args(oob_claim=True))
        t.report_finding(**args(location={**args()["location"], "param": "r"}, oob_claim="yes"))
        t.report_finding(**args(location={**args()["location"], "param": "s"}))
        seen.extend(c.oob_claim for c in t.candidates)

    deps, _ = deps_for(PocDocker(lambda s, st: Outcome(1)), script)
    hunt(scan, deps)
    assert seen == [True, False, False]


# -- review fix pass: the wait inside max_minutes, who sent the stopped hit, the tool text -----


def test_review_oracle_wait_stops_at_the_hunt_deadline_and_is_unavailable() -> None:
    fake, t = ReceiverFake(), Time()
    c = canary(fake, t, wait=20.0)
    assert c.start() is None
    before = t.t
    assert c.oracle("tokA", max_wait=3.0) == "unavailable"  # cut by the deadline, not no_hit
    assert t.t - before < 20 and t.t - before <= 3.0 + 1.0
    before = t.t
    assert c.oracle("tokA", max_wait=0.0) == "unavailable"
    assert t.t - before <= 1.0
    fake.hit(TARGET_IP, "/c/tokB")
    assert c.oracle("tokB", max_wait=0.0) == "hit"  # a hit already logged still counts
    assert c.oracle("tokC") == "no_hit"  # no deadline: the full wait ran
    assert t.clock().now() >= 20


def test_review_replay_hands_the_oracle_what_is_left_of_max_minutes(tmp_path: Path) -> None:
    class Left(Session):
        def canary_oracle(self, token, max_wait=None):  # type: ignore[no-untyped-def]
            self.waits = [*getattr(self, "waits", []), max_wait]
            return "hit"

    claim = Candidate("c1", "t", "dast", "high", "CWE-918", {}, "d", "x", oob_claim=True)
    session = Left([])
    replay_all(
        session,  # type: ignore[arg-type]
        [claim],
        tmp_path / "hunt",
        "run",
        Redactor(),
        runs=2,
        remaining_s=lambda: 7.5,
    )
    assert session.waits == [7.5, 7.5]


def test_review_stopped_hit_note_names_the_target_service(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    docker.callbacks = lambda stopped, token: TARGET_IP if stopped else None
    candidate_hunt(hscan, docker)
    log = next((run_dir_for(hscan) / "hunt" / "replays").glob("*.log")).read_text()
    assert "canary: hit while the target was stopped (sent by target service web)" in log
    assert "target service web" in json.dumps(doc(hscan)["coverage"])


def test_review_stopped_hit_note_from_a_non_target_source(hscan: Path) -> None:
    docker = HuntReceiverDocker()
    docker.callbacks = lambda stopped, token: BOX_IP if stopped else None
    candidate_hunt(hscan, docker)
    log = next((run_dir_for(hscan) / "hunt" / "replays").glob("*.log")).read_text()
    assert "canary: hit while the target was stopped (sent by a non-target source)" in log
    assert "target service" not in log
    assert "non-target source" in json.dumps(doc(hscan)["coverage"])


def test_review_report_finding_text_mentions_oob_claim_only_with_the_receiver_up() -> None:
    from assay.hunt.endpoint import build_mcp

    class Up:
        canary_on = True

    class Down:
        canary_on = False

    def text(session: Any) -> str:
        tools = type("T", (), {"session": session})()
        server = build_mcp(tools)  # type: ignore[arg-type]
        import asyncio

        listed = asyncio.run(server.list_tools())
        return next(x.description for x in listed if x.name == "report_finding")

    assert "oob_claim" in text(Up())
    assert "oob_claim" not in text(Down())
    assert "oob_claim" not in text(None)
    assert "oob_claim" not in text(type("N", (), {})())
