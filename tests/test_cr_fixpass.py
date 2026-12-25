"""cli-runtimes fix pass (review P1b-P5, P7): the egress allow-list, Codex and Cursor without their
own sandbox inside the box, the labels and the reaper, the Cursor brief cap and the masked
group id. Fakes only: no Docker daemon, no runtime, no model."""

from __future__ import annotations

import json
import os
import socket
import threading
from pathlib import Path

import pytest

from assay.hunt import egress_proxy, runtime_box
from assay.hunt.runtime_box import EGRESS_ALLOW
from assay.redact import Redactor
from assay.report import guide as guide_mod
from assay.report.guide import GuideTools
from assay.runner import Outcome
from tests.test_cr_s2 import TOKEN, Box, FakeDocker, all_ids, good, guides
from tests.test_report_s1 import finding
from tests.test_report_s3 import three_groups

SRC = Path(__file__).parent.parent / "src" / "assay"


# --- P1b: the allow-list rule -------------------------------------------------------------


ALLOW = egress_proxy.parse_allow("api.example.com, Other.Example.com:8443")


@pytest.mark.parametrize(
    ("host", "port", "ok"),
    [
        ("api.example.com", 443, True),
        ("API.EXAMPLE.COM.", 443, True),  # case and a trailing dot do not matter
        ("api.example.com", 8443, False),  # a bare entry is port 443 only
        ("other.example.com", 8443, True),
        ("other.example.com", 443, False),  # an entry with a port is that port only
        ("evil.api.example.com", 443, False),  # exact match, no suffix match
        ("example.com", 443, False),
        ("api.example.com.evil.net", 443, False),
        ("169.254.169.254", 80, False),
        ("", 443, False),
    ],
)
def test_p1b_allow_rule(host: str, port: int, ok: bool) -> None:
    assert egress_proxy.is_allowed(host, port, ALLOW) is ok


def test_p1b_an_empty_allow_list_denies_everything() -> None:
    assert not egress_proxy.is_allowed("api.example.com", 443, egress_proxy.parse_allow(""))


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("a.example:443", ("a.example", 443)),
        ("A.example", ("a.example", 443)),
        ("[::1]:8443", ("[::1]", 8443)),
        ("a.example:notaport", None),
        ("a.example:0", None),
        ("a.example:70000", None),
        ("", None),
    ],
)
def test_p1b_connect_target_parsing(target: str, expected: tuple[str, int] | None) -> None:
    assert egress_proxy.split_target(target) == expected


def test_p1b_log_lines_carry_the_host_only() -> None:
    assert egress_proxy.deny_line("example.com/secret?token=abc") == "DENY example.com"
    assert egress_proxy.deny_line("a b\r\nDENY x") == "DENY abDENYx"
    log = "assay-egress-proxy listening\nDENY example.com\nDENY example.com\nDENY b.test\nnoise\n"
    assert runtime_box.denied_hosts(log) == ["example.com", "b.test"]


def test_p1b_the_allowed_hosts_per_runtime() -> None:
    assert EGRESS_ALLOW["codex"] == ("api.openai.com", "chatgpt.com", "auth.openai.com")
    assert EGRESS_ALLOW["cursor"] == ("api2.cursor.sh", "api3.cursor.sh", "cursor.com")


def _roundtrip(allow: str, request: bytes) -> bytes:
    """Run the real proxy handler on a loopback port and send one raw request."""
    server = egress_proxy.Server(
        ("127.0.0.1", 0), egress_proxy.make_handler(egress_proxy.parse_allow(allow))
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(server.server_address, timeout=5) as conn:
            conn.sendall(request)
            return conn.recv(4096)
    finally:
        server.shutdown()
        server.server_close()


def test_p1b_the_proxy_answers_403_to_a_host_that_is_not_listed(
    capfd: pytest.CaptureFixture[str],
) -> None:
    got = _roundtrip("api.example.com", b"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n")
    assert got.startswith(b"HTTP/1.1 403")
    assert "DENY example.com" in capfd.readouterr().err


def test_p1b_the_proxy_never_forwards_plain_http(capfd: pytest.CaptureFixture[str]) -> None:
    got = _roundtrip(
        "api.example.com", b"GET http://api.example.com/x HTTP/1.1\r\nHost: api.example.com\r\n\r\n"
    )
    assert got.startswith(b"HTTP/1.1 403")
    assert "DENY api.example.com" in capfd.readouterr().err


def test_p1b_the_proxy_tunnels_an_allowed_host() -> None:
    upstream = socket.socket()
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(1)
    port = upstream.getsockname()[1]
    threading.Thread(target=lambda: upstream.accept()[0].sendall(b"hello"), daemon=True).start()
    try:
        got = _roundtrip(f"127.0.0.1:{port}", f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
        assert got.startswith(b"HTTP/1.1 200 Connection established")
    finally:
        upstream.close()


def test_p1b_the_box_joins_only_the_internal_network_and_the_proxy_is_hardened() -> None:
    args = runtime_box.create_args("n", 1700000000, "net-x")
    joined = " ".join(args)
    assert args[args.index("--network") + 1] == "net-x" and args.count("--network") == 1
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"):
        assert f"{var}=" in joined
    assert f"HTTPS_PROXY={runtime_box.PROXY_URL}" in joined
    proxy = runtime_box.proxy_create_args("p", 1700000000, 1700000600, ("a.test",))
    for member in ("--cap-drop ALL", "no-new-privileges", "--read-only", "--user 65534:65534"):
        assert member in " ".join(proxy)
    assert "ASSAY_EGRESS_ALLOW=a.test" in proxy and "--network" not in proxy  # default bridge
    assert "-v" not in proxy and "--mount" not in proxy


def test_p1b_every_run_creates_the_network_and_the_proxy_and_removes_them(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good)
    s.run(s.deps_for(docker))
    infra = [" ".join(c[:4]) for c in docker.infra]
    nets = [c for c in docker.infra if c[:2] == ("network", "create")]
    assert len(nets) == 1 and "--internal" in nets[0]
    connect = next(c for c in docker.infra if c[:2] == ("network", "connect"))
    assert "--alias" in connect and runtime_box.PROXY_ALIAS in connect
    proxy_create = next(c for c in docker.infra if c[0] == "create")
    assert "ASSAY_EGRESS_ALLOW=api.openai.com,chatgpt.com,auth.openai.com" in proxy_create
    assert any(i.startswith("rm -f -v assay-rtproxy-") for i in infra)
    assert any(i.startswith("network rm assay-rtnet-") for i in infra)
    assert sum(1 for c in docker.infra if c[:3] == ("volume", "rm", "-f")) == 3


def test_p1b_denied_hosts_go_to_the_ledger(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good)
    docker.proxy_log = "assay-egress-proxy listening\nDENY telemetry.example\n"
    _code, out, _err, _html = s.run(s.deps_for(docker))
    assert "ledger: egress denied: telemetry.example" in out
    assert "egress allow-list (codex): api.openai.com, chatgpt.com, auth.openai.com" in out


# --- P2 and P3: no runtime sandbox, only inside the box ---------------------------------------


def test_p2_the_bypass_flag_exists_only_in_the_box_path() -> None:
    flag = "--dangerously-bypass-approvals-and-sandbox"
    holders = [
        p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py") if flag in p.read_text("utf-8")
    ]
    assert holders == ["hunt/runtime_box.py"]
    line = runtime_box.runtime_script("codex", "m", False)
    assert flag in line and "--sandbox" not in line
    cursor = runtime_box.runtime_script("cursor", "m", False)
    assert "--mode ask" in cursor and "--sandbox disabled" in cursor and flag not in cursor


def test_p2_the_host_driver_for_codex_never_runs_it() -> None:
    assert "dangerously" not in (SRC / "hunt" / "codex.py").read_text("utf-8")


def test_p2_p3_codex_web_search_key_cites_its_docs() -> None:
    source = (SRC / "hunt" / "runtime_box.py").read_text("utf-8")
    assert "https://developers.openai.com/codex/config-reference" in source
    assert 'web_search=\\"disabled\\"' in source


def test_p2_the_drivers_are_announced_as_experimental(tmp_path: Path) -> None:
    for driver in ("codex", "cursor"):
        s = Box(tmp_path / driver, driver)
        s.tmp.mkdir(parents=True, exist_ok=True)
        s.write(three_groups())
        _code, _out, err, _html = s.run(s.deps_for(FakeDocker(good)))
        assert f"driver {driver} is experimental" in err


# --- P4: labels and the reaper --------------------------------------------------------------


def test_p4_every_object_of_a_run_is_labelled(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good)
    s.run(s.deps_for(docker))
    creating = [c for c in (*docker.calls, *docker.infra) if c[0] == "create"]
    creating += [c for c in docker.infra if c[:2] in (("network", "create"), ("volume", "create"))]
    assert len(creating) == 2 + 1 + 3  # box, proxy, network, three volumes
    for args in creating:
        assert "assay.runtime-box=1" in args
        assert any(a.startswith("assay.created=") and a[14:].isdigit() for a in args)
        assert any(a.startswith("assay.expires=") and a[14:].isdigit() for a in args)


class ReaperDocker:
    """Listings are `<id>|<expires>|<created>`; `now` is 1_800_000_000."""

    def __init__(self, now: int) -> None:
        past, future = now - 60, now + 3600
        self.calls: list[tuple[str, ...]] = []
        self.listings = {
            "ps": f"c-old|{past}|{now - 3600}\nc-live|{future}|{now - 60}\n",
            "network": f"n-old|{past}|{now - 3600}\nn-live|{future}|{now - 60}\n",
            "volume": (
                f"v-old|{past}|{now - 3600}\nv-live|{future}|{now - 60}\n"
                f"v-legacy-old||{now - 25 * 3600}\nv-legacy-new||{now - 3600}\nv-nolabel||\n"
            ),
        }

    def container(self, *args: str, timeout: float = 0) -> Outcome:
        self.calls.append(args)
        if args[0] == "logs":
            return Outcome(0, "", "assay-egress-proxy listening\n")
        if args[0] == "ps":
            return Outcome(0, self.listings["ps"])
        if args[:2] == ("network", "ls"):
            return Outcome(0, self.listings["network"])
        if args[:2] == ("volume", "ls"):
            return Outcome(0, self.listings["volume"])
        return Outcome(0)


def test_p4_the_reaper_removes_only_expired_objects(tmp_path: Path) -> None:
    now = 1_800_000_000
    docker = ReaperDocker(now)
    stages = {n: tmp_path / f"{runtime_box.STAGE_PREFIX}{n}" for n in ("old", "live", "legacy")}
    other = tmp_path / "unrelated-dir"
    for d in (*stages.values(), other):
        d.mkdir()
    (stages["old"] / "expires").write_text(str(now - 1))
    (stages["live"] / "expires").write_text(str(now + 3600))
    os.utime(stages["legacy"], (now - 3600, now - 3600))  # no expires file: mtime + 24 h
    os.utime(other, (now - 90 * 3600, now - 90 * 3600))
    removed = runtime_box.reap(docker, now, tmp_path)  # type: ignore[arg-type]
    assert removed == [
        "ps:c-old",
        "network:n-old",
        "volume:v-old",
        "volume:v-legacy-old",
        f"stage:{stages['old'].name}",
    ]
    assert stages["live"].exists() and stages["legacy"].exists() and other.exists()
    assert ("rm", "-f", "-v", "c-old") in docker.calls  # containers go with their volumes
    assert ("network", "rm", "n-old") in docker.calls
    listings = [
        c for c in docker.calls if c[0] in ("ps",) or c[:2] in (("network", "ls"), ("volume", "ls"))
    ]
    assert len(listings) == 3 and all("label=assay.runtime-box=1" in c for c in listings)


def test_p4_a_short_cap_run_does_not_reap_a_concurrent_long_cap_box(tmp_path: Path) -> None:
    now = 1_800_000_000
    # a live box of another run: started 30 min ago with a 60 min cap (expires in 35 min)
    live = f"c-long|{now + 35 * 60}|{now - 30 * 60}\n"
    docker = ReaperDocker(now)
    docker.listings = {"ps": live, "network": "", "volume": ""}
    box = runtime_box.RuntimeBox(
        docker,  # type: ignore[arg-type]
        Redactor(),
        max_minutes=1,
        now=lambda: now,
        tmp_root=tmp_path,
    )
    box.run("codex", "m", "b", [], None, 5, script="true")
    assert not [c for c in docker.calls if "c-long" in c]
    # once its own deadline has passed, a later run reaps it
    later = now + 36 * 60
    box2 = runtime_box.RuntimeBox(
        docker,  # type: ignore[arg-type]
        Redactor(),
        max_minutes=1,
        now=lambda: later,
        tmp_root=tmp_path,
    )
    box2.run("codex", "m", "b", [], None, 5, script="true")
    assert ("rm", "-f", "-v", "c-long") in docker.calls


def test_p4_a_box_run_reaps_once_and_labels_its_own_deadline(tmp_path: Path) -> None:
    now = 1_800_000_000
    docker = ReaperDocker(now)
    box = runtime_box.RuntimeBox(
        docker,  # type: ignore[arg-type]
        Redactor(),
        max_minutes=2,
        now=lambda: now,
        tmp_root=tmp_path,
    )
    box.run("codex", "m", "b", [], None, 5, script="true")
    box.run("codex", "m", "b", [], None, 5, script="true")
    removals = [c for c in docker.calls if c[:3] == ("rm", "-f", "-v") and c[3] == "c-old"]
    assert len(removals) == 1  # the second run does not list again
    assert not [c for c in docker.calls if "c-live" in c]
    assert f"assay.expires={now + 2 * 60 + 300}" in next(
        c for c in docker.calls if c[:2] == ("network", "create")
    )


def test_p4_stage_dirs_use_the_fixed_prefix(tmp_path: Path) -> None:
    docker = FakeDocker(good)
    box = runtime_box.RuntimeBox(docker, Redactor(), tmp_root=tmp_path)  # type: ignore[arg-type]
    seen: list[str] = []
    orig = docker.container

    def spy(*args: str, timeout: float = 0) -> Outcome:
        seen.extend(p.name for p in tmp_path.iterdir())
        return orig(*args, timeout=timeout)

    docker.container = spy  # type: ignore[method-assign]
    box.run("codex", "m", "b", [], None, 5, script="true")
    assert seen and all(n.startswith(runtime_box.STAGE_PREFIX) for n in seen)
    assert list(tmp_path.iterdir()) == []  # removed at the end


# --- P5: the Cursor brief cap ---------------------------------------------------------------


def test_p5_the_cap_is_100_kb() -> None:
    assert guide_mod.CURSOR_BRIEF_LIMIT == 100_000


def test_p5_a_cursor_batch_over_the_cap_is_split(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(guide_mod, "CURSOR_BRIEF_LIMIT", 2500)  # a few groups do not fit
    s = Box(tmp_path, "cursor")
    findings = [
        finding(i, "sast", "high", rule_id=f"r{i:02d}", title="t" * 400) for i in range(1, 7)
    ]
    s.write(findings)
    briefs: list[str] = []

    def answer(brief: str) -> str:
        briefs.append(brief)
        return json.dumps({"type": "result", "result": good(brief)})

    s_docker = FakeDocker(answer)
    code, out, _err, _html = s.run(s.deps_for(s_docker))
    assert code == 0 and "6 generated" in out
    assert len(briefs) > 1  # one batch of 6 became several
    assert all(len(b.encode()) <= 2500 for b in briefs)
    ids = [i for b in briefs for i in all_ids(b)]
    assert len(ids) == len(set(ids)) == 6  # every group is asked exactly once


def test_p5_codex_is_not_split(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guide_mod, "CURSOR_BRIEF_LIMIT", 10)
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good)
    code, *_ = s.run(s.deps_for(docker))
    assert code == 0 and docker.verbs().count("exec") == 1


def test_p5_one_group_over_the_cap_is_reported_not_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(guide_mod, "CURSOR_BRIEF_LIMIT", 10)
    s = Box(tmp_path, "cursor")
    s.write([finding(1, "sast", "high", rule_id="r.one")])
    docker = FakeDocker(good)
    code, out, _err, html = s.run(s.deps_for(docker))
    assert code == 3 and "1 not generated" in out
    assert "too large for one Cursor argument" in html and "exec" not in docker.verbs()


# --- P6: the image ID in the ledger ---------------------------------------------------------


def test_p6_the_ledger_records_the_box_image_id(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    _code, out, _err, _html = s.run(s.deps_for(FakeDocker(good)))
    assert "ledger: runtime-box image: sha256:" + "ab" * 32 in out


# --- P7: the model-chosen group id is masked ------------------------------------------------


def test_p7_a_group_id_that_holds_a_secret_is_masked_in_the_error() -> None:
    redactor = Redactor([TOKEN])
    tools = GuideTools({"abc": "key"}, "m", redactor)
    error = tools.accept(f"id-{TOKEN}", "1. ok")
    assert error is not None and TOKEN not in error and error.startswith("unknown group_id")
    assert len(tools.accept("x" * 500, "1. ok") or "") < 120


def test_p7_the_masked_error_reaches_the_report_not_the_secret(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write([finding(1, "sast", "high", rule_id="r.one")])
    bad = guides({"group_id": f"x-{TOKEN}", "guide": "1. ok"})
    code, out, err, html = s.run(s.deps_for(FakeDocker(bad)))
    assert code == 3 and TOKEN not in out + err + html
