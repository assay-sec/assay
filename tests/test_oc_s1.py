"""oob-canary S1 (criteria 1-12): the receiver starts with the target, logs a hit and is removed.
Written from the plan's criteria and their concrete values. The receiver's own program is run
in-process over a socket pair (no Docker, no port); everything Docker is the fake."""

from __future__ import annotations

import io
import json
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from assay.config import (
    OPT_IN_TOOLS,
    TOOLS,
    CanaryConfig,
    RunRecipe,
    UsageError,
    default_tools,
    parse_tools,
)
from assay.dynamic import canary_stage
from assay.dynamic import docker as images
from assay.dynamic.canary_agent import SCRIPT
from assay.redact import REPLACEMENT, Redactor
from assay.runner import Outcome
from assay.tools import canary as cy
from assay.tools.base import ToolRun
from tests.test_s5_dynamic import FakeClock, FakeDocker, entry, scan

URLS = "http://web:80/\nhttp://web:80/fetch?url=http%3A%2F%2Fa.example\nhttp://web:80/a?x=1\n"
PROBE_IP = "172.20.0.9"


class CanaryDocker(FakeDocker):
    """A FakeDocker that also plays the receiver: it records the `docker run -d`, serves a hit
    log through `logs`, and answers the self-test curl by logging a hit from the curl container."""

    def __init__(self, *args, urls: str = URLS, **kw) -> None:
        super().__init__(*args, **kw)
        self.urls = urls
        self.receivers: dict[str, tuple[str, ...]] = {}
        self.log_lines: list[str] = []
        self.removed: list[str] = []
        self.alive = True
        self.run_rc = 0
        self.selftest = True
        self.probe_ip = PROBE_IP
        self.targets = {"web": "172.20.0.3"}
        # S2: for each path, the source address of the callback each request to it triggers (None:
        # no callback); `fail_send` paths get no answer from curl at all
        self.ssrf: dict[str, list[str | None]] = {}
        self.fail_send: set[str] = set()
        self.requests: list[tuple[str, str | None]] = []
        self.inspected = 0
        self.inspect_rc = 0
        self.lookalike_ip = "172.20.0.99"

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        if args[0] == "cp" and args[1].endswith(":/zap/wrk/urls.txt"):
            Path(args[2]).write_text(self.urls)
            return Outcome(0)
        if args[0] == "run" and "-d" in args and images.SQLMAP_IMAGE in args:
            self.calls.append(("container", *args))
            if self.run_rc:
                return Outcome(125, "", "docker: Error response from daemon: no space left")
            self.receivers[args[args.index("--name") + 1]] = args
            return Outcome(0, "deadbeef")
        if args[0] == "run" and images.CURL_IMAGE in args and args[-1].startswith("http://assay-"):
            self.calls.append(("container", *args))
            if self.selftest:
                path = args[-1].split(f"{cy.ALIAS}:{cy.PORT}", 1)[1]
                self.hit(self.probe_ip, path)
            return Outcome(0, "200")
        if args[0] == "run" and images.CURL_IMAGE in args and "assay-canary" in args[-1]:
            return self.serve(args[-1], None)
        if args[0] == "rm" and args[-1] in self.receivers:
            self.removed.append(args[-1])
            self.calls.append(("container", *args))
            return Outcome(0)
        return super().container(*args, timeout=timeout)

    def header_probe(self, name: str) -> Outcome:
        return self.serve(self.created[name][-1], self.header_files.get(name))

    def serve(self, url: str, header: str | None) -> Outcome:
        """The target answering one GET of the canary stage, calling back as `ssrf` says."""
        from urllib.parse import parse_qsl

        rest = url.removeprefix("http://web:80")
        path, _, query = rest.partition("?")
        self.requests.append((rest, header))
        for _name, value in parse_qsl(query):
            if value.startswith("http://assay-canary:8080/c/"):
                queue = self.ssrf.get(path) or []
                ip = queue.pop(0) if queue else None
                if ip is not None:
                    self.hit(ip, "/c/" + value.rsplit("/c/", 1)[1], **{"user-agent": "target-ua"})
        if path in self.fail_send:
            return Outcome(28, "", "curl: (28) timed out")
        return Outcome(0, "ok\n200")

    def hit(self, ip: str, path: str, **headers: str) -> None:
        self.log_lines.append(json.dumps({"t": 1.0, "ip": ip, "m": "GET", "p": path, "h": headers}))

    def container_logs(self, name: str) -> Outcome:
        self.calls.append(("logs", name))
        return Outcome(0, "".join(line + "\n" for line in self.log_lines))

    def is_running(self, name: str) -> bool:
        return self.alive and name not in self.removed

    def network_containers(self, name: str) -> Outcome:
        self.inspected += 1
        if self.inspect_rc:
            return Outcome(1, "", "Error: No such network")
        # names are deliberately not `<project>-<service>-<n>`: a `container_name` service
        data = {
            f"id{i}": {"Name": f"custom-{svc}", "IPv4Address": f"{ip}/16"}
            for i, (svc, ip) in enumerate(self.targets.items())
        }
        data["idp"] = {"Name": "assay-curl-probe", "IPv4Address": f"{self.probe_ip}/16"}
        data["idx"] = {"Name": "lookalike-web-1", "IPv4Address": f"{self.lookalike_ip}/16"}
        return Outcome(0, json.dumps(data))

    def network_services(self, name: str) -> Outcome:
        if self.inspect_rc:
            return Outcome(1, "", "Error: No such network")
        rows = [f"id{i}\t{svc}" for i, svc in enumerate(self.targets)]
        rows.append("idp\t")  # no compose label
        rows.append("idx\tnot-a-target-service")  # labelled, but not one of the target's services
        return Outcome(0, "\n".join(rows) + "\n")


@pytest.fixture
def oc_recipe(sq_recipe: Path) -> Path:
    return sq_recipe


def _scan(recipe: Path, tmp: Path, docker: CanaryDocker, tools=("zap", "canary"), **kw):
    return scan(recipe, tmp, docker, tools=tools, clock=docker.clock or FakeClock(), **kw)


# -- criterion 1: opt-in ------------------------------------------------------------------------


def test_c1_canary_is_opt_in_and_a_known_tool() -> None:
    assert "canary" in TOOLS and "canary" in OPT_IN_TOOLS
    assert "canary" not in default_tools()
    assert parse_tools("canary") == ["canary"]
    with pytest.raises(UsageError, match="bogus"):
        parse_tools("canary,bogus")


def test_c1_a_default_scan_has_no_canary_anywhere(oc_recipe: Path, tmp_path: Path) -> None:
    docker = CanaryDocker()
    doc, _ = _scan(oc_recipe, tmp_path, docker, tools=("zap", "nuclei"))
    assert not [c for c in doc["coverage"] if c["tool"] == "canary"]
    assert "canary" not in [t["name"] for t in doc["tools"]]
    assert "canary" not in json.dumps(doc["run"]["options"]["tools"])
    assert not docker.receivers
    assert ("pull", images.SQLMAP_IMAGE) not in docker.calls


# -- criterion 2: the config block ---------------------------------------------------------------


@pytest.mark.parametrize(
    "block",
    [
        {"max_params": 0},
        {"max_params": 101},
        {"wait_seconds": 0},
        {"wait_seconds": 31},
        {"total_seconds": 29},
        {"total_seconds": 1801},
        {"extra_key": 1},
    ],
)
def test_c2_a_bad_run_canary_is_refused(block: dict) -> None:
    with pytest.raises(ValidationError):
        CanaryConfig(**block)


def test_c2_the_limits_are_accepted_and_the_defaults_are_the_plans() -> None:
    assert CanaryConfig(max_params=100, wait_seconds=30, total_seconds=1800).max_params == 100
    assert CanaryConfig(max_params=1, wait_seconds=1, total_seconds=30).wait_seconds == 1
    d = CanaryConfig()
    assert (d.max_params, d.wait_seconds, d.total_seconds, d.hunt) == (30, 5, 300, False)
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    assert recipe.canary == d


def test_c2_a_bad_recipe_is_exit_2_before_any_container(oc_recipe: Path, tmp_path: Path) -> None:
    yaml_path = oc_recipe / "assay.yaml"
    yaml_path.write_text(yaml_path.read_text() + "  canary: {max_params: 0}\n")
    docker = CanaryDocker()
    doc, result = _scan(oc_recipe, tmp_path, docker)
    assert result.code == 2 and doc is None
    assert docker.calls == []


# -- criterion 3: pull, then the argv -----------------------------------------------------------


def test_c3_pull_before_the_network_then_the_exact_receiver(
    oc_recipe: Path, tmp_path: Path
) -> None:
    docker = CanaryDocker()
    _scan(oc_recipe, tmp_path, docker)
    names = docker.names()
    pull = docker.calls.index(("pull", images.SQLMAP_IMAGE))
    assert pull < names.index("network-create")
    ((name, args),) = docker.receivers.items()
    assert name.startswith("assay-") and name.endswith("-canary")
    assert args == tuple(cy.receiver_argv(name, docker.network, images.SQLMAP_IMAGE, SCRIPT))
    assert args[args.index("--network-alias") + 1] == "assay-canary"
    assert args[args.index("--user") + 1] == "65534:65534"
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert args[args.index("--memory") + 1] == "128m"
    assert args[args.index("--cpus") + 1] == "0.5"
    assert args[args.index("--pids-limit") + 1] == "64"
    assert "--read-only" in args and "no-new-privileges" in args
    head = args[: args.index(images.SQLMAP_IMAGE)]
    for banned in ("-p", "--publish", "-v", "--volume", "--mount", "--privileged"):
        assert banned not in head
    assert head.count("--network") == 1
    assert args[args.index("--log-opt") + 1] == "max-size=2m"
    assert args[-4:-2] == ("python", "-I")


# -- criterion 4: the reserved name -------------------------------------------------------------


def _with_service(recipe: Path, name: str, svc: dict) -> None:
    import yaml

    data = yaml.safe_load((recipe / "compose.yaml").read_text())
    data["services"][name] = svc
    (recipe / "compose.yaml").write_text(yaml.safe_dump(data))


def test_c4_a_service_named_assay_canary_fails_the_tool_and_no_receiver_starts(
    oc_recipe: Path, tmp_path: Path
) -> None:
    _with_service(oc_recipe, "assay-canary", {"image": "busybox"})
    docker = CanaryDocker()
    doc, _ = _scan(oc_recipe, tmp_path, docker)
    row = entry(doc, "canary", "dast")
    assert row["status"] == "failed"
    assert row["reason"].startswith("recipe uses the reserved name assay-canary")
    assert not docker.receivers


def test_c4_an_alias_is_refused_and_the_name_canary_is_accepted(
    oc_recipe: Path, tmp_path: Path
) -> None:
    assert cy.reserved_name({"web": {"networks": {"n": {"aliases": ["assay-canary"]}}}})
    assert cy.reserved_name({"web": {"container_name": "assay-canary"}})
    assert cy.reserved_name({"canary": {"image": "x"}}) is None
    _with_service(oc_recipe, "canary", {"image": "busybox"})
    docker = CanaryDocker()
    doc, _ = _scan(oc_recipe, tmp_path, docker)
    assert entry(doc, "canary", "dast")["status"] == "ran"
    assert docker.receivers


# -- criteria 5 and 6: the self-test ------------------------------------------------------------


def test_c5_the_self_test_hit_read_through_docker_logs_is_ok(
    oc_recipe: Path, tmp_path: Path
) -> None:
    docker = CanaryDocker()
    doc, _ = _scan(oc_recipe, tmp_path, docker)
    row = entry(doc, "canary", "dast")
    assert row["status"] == "ran"
    assert "canary: receiver reachable at assay-canary:8080 (self-test ok)" in row["notes"]
    curl = [c for c in docker.calls if len(c) > 1 and cy.ALIAS in c[-1]]
    assert len(curl) == 1 and images.CURL_IMAGE in curl[0]
    assert docker.network in curl[0]
    assert ("logs", next(iter(docker.receivers))) in docker.calls
    token = curl[0][-1].rsplit("/", 1)[1]
    assert len(token) == 22


def test_c6_no_self_test_hit_is_failed_and_exit_3(oc_recipe: Path, tmp_path: Path) -> None:
    docker = CanaryDocker()
    docker.selftest = False
    doc, result = _scan(oc_recipe, tmp_path, docker)
    row = entry(doc, "canary", "dast")
    assert row["status"] == "failed"
    assert row["reason"] == "canary receiver did not answer the self-test"
    assert result.code == 3
    assert docker.removed


def test_c6_a_receiver_that_exited_and_a_docker_run_error_are_failed(
    oc_recipe: Path, tmp_path: Path
) -> None:
    docker = CanaryDocker()
    docker.selftest = False
    docker.alive = False
    doc, _ = _scan(oc_recipe, tmp_path, docker)
    assert entry(doc, "canary", "dast")["status"] == "failed"
    assert "exited" in entry(doc, "canary", "dast")["reason"]
    docker = CanaryDocker()
    docker.run_rc = 125
    doc, _ = _scan(oc_recipe, tmp_path / "b", docker)
    row = entry(doc, "canary", "dast")
    assert row["status"] == "failed" and "no space left" in row["reason"]
    assert not any(c for c in docker.calls if len(c) > 1 and cy.ALIAS in c[-1])  # no curl


# -- criterion 7: always removed ----------------------------------------------------------------


def test_c7_the_receiver_is_removed_before_the_network_also_when_it_raises(
    oc_recipe: Path, tmp_path: Path
) -> None:
    docker = CanaryDocker()
    doc, _ = _scan(oc_recipe, tmp_path, docker)
    names = docker.names()
    rm = [i for i, c in enumerate(docker.calls) if c[:2] == ("container", "rm")]
    assert docker.removed and max(rm) < names.index("network-rm")

    class Boom(CanaryDocker):
        def container_logs(self, name: str) -> Outcome:
            raise RuntimeError("boom")

    boom = Boom()
    doc, _ = _scan(oc_recipe, tmp_path / "b", boom)
    assert boom.removed  # the finally ran
    assert "network-rm" in boom.names()
    assert entry(doc, "canary", "dast")["status"] == "failed"


# -- criteria 8-10: the receiver's own program --------------------------------------------------


def _program() -> dict:
    ns: dict = {"__name__": "canary_under_test"}
    exec(compile(SCRIPT, "<canary>", "exec"), ns)
    ns["RECORDER"] = ns["Recorder"](io.StringIO())
    return ns


def _serve(ns: dict, request: bytes, ip: str = "172.20.0.3") -> bytes:
    client, server = socket.socketpair()
    try:
        client.sendall(request)
        ns["Handler"](server, (ip, 40000), None)
        client.shutdown(socket.SHUT_WR)
        client.settimeout(2)
        return client.recv(65536)
    finally:
        client.close()
        server.close()


def _lines(ns: dict) -> list[dict]:
    return [json.loads(x) for x in ns["RECORDER"].out.getvalue().splitlines()]


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def test_c8_every_method_gets_200_with_an_empty_body(method: str) -> None:
    ns = _program()
    reply = _serve(ns, f"{method} /c/abc HTTP/1.0\r\nHost: assay-canary:8080\r\n\r\n".encode())
    assert reply.startswith(b"HTTP/1.0 200")
    assert reply.endswith(b"\r\n\r\n")  # no body after the headers
    assert len(_lines(ns)) == 1 and _lines(ns)[0]["m"] == method


def test_c8_a_10_mb_post_is_200_and_its_body_is_never_read() -> None:
    ns = _program()
    request = b"POST /c/x HTTP/1.0\r\nContent-Type: text/plain\r\nContent-Length: 10485760\r\n\r\n"
    reply = _serve(ns, request + b"A" * 2000)
    assert reply.startswith(b"HTTP/1.0 200")
    (hit,) = _lines(ns)
    assert hit["h"]["content-length"] == "10485760"
    assert "AAAA" not in json.dumps(hit)


def test_c8_there_is_no_route_that_returns_hits() -> None:
    ns = _program()
    _serve(ns, b"GET /c/first HTTP/1.0\r\n\r\n")
    reply = _serve(ns, b"GET /hits HTTP/1.0\r\n\r\n")
    assert reply.startswith(b"HTTP/1.0 200") and reply.endswith(b"\r\n\r\n")
    assert b"first" not in reply
    assert [h["p"] for h in _lines(ns)] == ["/c/first", "/hits"]  # /hits is just a hit


def test_c8_a_request_line_of_5000_bytes_is_414() -> None:
    ns = _program()
    reply = _serve(ns, b"GET /" + b"a" * 5000 + b" HTTP/1.0\r\n\r\n")
    assert reply.startswith(b"HTTP/1.0 414")
    assert _lines(ns) == []


def test_c8_another_method_is_501_and_not_recorded() -> None:
    ns = _program()
    assert _serve(ns, b"PATCH /c/x HTTP/1.0\r\n\r\n").startswith(b"HTTP/1.0 501")
    assert _lines(ns) == []


def test_c9_one_json_line_with_the_closed_header_list_and_no_injection() -> None:
    ns = _program()
    path = '/c/abc%0a{"ip":"10.0.0.1"}'
    request = (
        f"GET {path} HTTP/1.0\r\nHost: assay-canary:8080\r\nAuthorization: Bearer x\r\n"
        "Cookie: s=1\r\nUser-Agent: curl/8\r\nX-Forwarded-For: 1.2.3.4\r\n"
        f"Referer: {'r' * 500}\r\n\r\n"
    ).encode()
    _serve(ns, request)
    raw = ns["RECORDER"].out.getvalue()
    assert raw.count("\n") == 1 and raw.endswith("\n")
    (hit,) = _lines(ns)
    assert set(hit) == {"t", "ip", "m", "p", "h"}
    assert hit["p"] == path and hit["ip"] == "172.20.0.3" and hit["m"] == "GET"
    assert set(hit["h"]) <= set(cy.HEADER_NAMES)
    assert "authorization" not in hit["h"] and "cookie" not in hit["h"]
    assert "Bearer" not in raw and "s=1" not in raw
    assert len(hit["h"]["referer"]) == 200
    assert hit["h"]["user-agent"] == "curl/8" and hit["h"]["x-forwarded-for"] == "1.2.3.4"


def test_c9_a_control_character_in_a_header_cannot_start_a_second_record() -> None:
    ns = _program()
    ns["RECORDER"].hit("10.0.0.2", "GET", "/c/x" + chr(0x2028) + "y\x00z", {"user-agent": "a\nb"})
    raw = ns["RECORDER"].out.getvalue()
    assert raw.count("\n") == 1


def test_c10_at_most_1000_hits_then_a_dropped_count() -> None:
    ns = _program()
    rec = ns["RECORDER"]
    for i in range(1500):
        rec.hit("10.0.0.2", "GET", f"/c/{i}", {})
    rec.flush()
    lines = _lines(ns)
    hits = [x for x in lines if "ip" in x]
    assert len(hits) == 1000
    assert lines[-1] == {"dropped": 500}
    assert len(rec.per_path) == 1000  # memory is bounded by the counts


def test_c10_at_most_20_for_one_path() -> None:
    ns = _program()
    rec = ns["RECORDER"]
    for _ in range(50):
        rec.hit("10.0.0.2", "GET", "/c/same", {})
    rec.flush()
    lines = _lines(ns)
    assert len([x for x in lines if "ip" in x]) == 20
    assert lines[-1] == {"dropped": 30}


def test_c10_a_flood_prints_a_dropped_line_once_not_per_request() -> None:
    ns = _program()
    rec = ns["RECORDER"]
    for _ in range(500):
        rec.hit("10.0.0.2", "GET", "/c/same", {})
    assert len([x for x in _lines(ns) if "dropped" in x]) == 1  # the rest waits for the ticker


# -- criterion 11: parse_hits -------------------------------------------------------------------


def _line(**over: object) -> str:
    rec: dict = {"t": 1.5, "ip": "172.20.0.9", "m": "GET", "p": "/c/tok", "h": {}}
    rec.update(over)
    return json.dumps(rec)


def test_c11_valid_lines_are_kept_and_everything_else_is_dropped_and_counted() -> None:
    text = "\n".join(
        [
            _line(),
            _line(ip="not-an-ip"),
            "[1,2]",
            "not json",
            _line(t="x"),
            _line(h=[]),
            _line(p=5),
            _line(ip="::1"),
            '{"dropped": 7}',
            '{"dropped": "x"}',
        ]
    )
    hits = cy.parse_hits(text)
    assert [h.ip for h in hits.hits] == ["172.20.0.9", "::1"]
    assert hits.dropped_lines == 7
    assert hits.receiver_dropped == 7


def test_c11_a_3_mib_log_is_read_to_2_mib_with_a_note() -> None:
    big = (_line() + "\n") * 80_000  # about 5 MB
    assert len(big) > 3 * 1024 * 1024
    hits = cy.parse_hits(big)
    assert "canary: hit log cut at 2 MiB" in hits.notes
    assert len(hits.hits) <= cy.LINES_MAX


def test_c11_a_line_over_4096_bytes_and_a_line_count_over_2000_are_dropped() -> None:
    long_line = _line(h={"user-agent": "u" * 5000})
    hits = cy.parse_hits(long_line + "\n" + _line())
    assert len(hits.hits) == 1 and hits.dropped_lines == 1
    many = cy.parse_hits("\n".join(_line() for _ in range(2500)))
    assert len(many.hits) == 2000 and any("2000 lines" in n for n in many.notes)


def test_c11_the_record_is_rebuilt_from_the_known_keys_only() -> None:
    hit = cy.parse_hits(_line(h={"authorization": "Bearer x", "host": "h" * 300}, extra=1)).hits[0]
    assert hit.headers == {"host": "h" * 200}


# -- criterion 12: masking ----------------------------------------------------------------------


def test_c12_a_registered_value_is_masked_in_hits_jsonl() -> None:
    secret = "tok-0123456789abcdef-secret"
    docker = CanaryDocker()
    docker.selftest = False
    docker.hit(PROBE_IP, "/c/self", referer=f"http://x/?t={secret}")
    run = ToolRun("canary", ["dast"])
    clock = FakeClock()
    recipe = RunRecipe(compose="c.yaml", base_url="http://web:80")
    stack = SimpleNamespace(
        compose=SimpleNamespace(services={"web": {}}), request=lambda *a: (200, "")
    )
    import re

    docker.selftest = True  # the self-test token is minted inside the stage
    canary_stage.run(
        docker, stack, recipe, "net", "assay-r1", "r1", run, URLS, None,
        canary_stage.Clock(lambda: clock.t, clock._sleep), Redactor([secret]).text,
    )  # fmt: skip
    text = run.artifacts[canary_stage.HITS_ARTIFACT]
    assert secret not in text and REPLACEMENT in text
    assert re.search(r'"p": "/c/self"', text)
    assert run.status == "ran"


def test_c12_hits_jsonl_reaches_the_run_directory_masked(oc_recipe: Path, tmp_path: Path) -> None:
    docker = CanaryDocker()
    _scan(oc_recipe, tmp_path, docker)
    path = tmp_path / "f.run" / "dast" / "canary" / "hits.jsonl"
    (line,) = path.read_text().splitlines()
    assert json.loads(line)["ip"] == PROBE_IP
    assert (tmp_path / "f.run" / "tools" / "canary.log").exists()
