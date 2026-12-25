"""param-xss S3 (criteria 34, 37-43): the dalfox stage against a fake Docker. dalfox's output is
the fixture; the replay program is the real `assay.params` run in-process against a fake page."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from assay.config import RunRecipe
from assay.dynamic import dalfox_stage
from assay.dynamic import docker as images
from assay.dynamic.login import Session
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools.base import ToolRun
from tests.conftest import fixture
from tests.test_s5_dynamic import FakeDocker, entry, scan

BASE = "http://web:80"
URLS = f"{BASE}/\n{BASE}/a?x=1\n{BASE}/search?q=apple\n"
REFLECTED = fixture("dalfox", "reflected.json")
CLEAN = fixture("dalfox", "clean.json")
PAYLOAD = '"><img src=x onerror=alert(1)>'


class DalfoxDocker(FakeDocker):
    def __init__(self, *args, urls: str = URLS, answers: dict | None = None, page=None, **kw):
        super().__init__(*args, **kw)
        self.urls = urls
        self.answers = answers or {"/search": (1, REFLECTED)}  # path -> (rc, output) | Outcome
        self.page = page or (lambda url: f"<div>{PAYLOAD}</div>")
        self.boxes: dict[str, tuple[str, ...]] = {}
        self.loaders: dict[str, tuple[str, ...]] = {}
        self.files: dict[str, dict[str, str]] = {}
        self.copied: list[tuple[str, str]] = []
        self.removed: list[str] = []
        self.starts: list[tuple[str, float]] = []

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        if args[0] == "cp" and args[1].endswith(":/zap/wrk/urls.txt"):
            Path(args[2]).write_text(self.urls)
            return Outcome(0)
        if args[0] == "create" and images.SQLMAP_IMAGE in args:
            self.calls.append(("container", *args))
            name = args[args.index("--name") + 1]
            (self.loaders if name.endswith("-load") else self.boxes)[name] = args
            return Outcome(0)
        if args[0] == "cp" and args[2].split(":")[0] in self.loaders:
            self.calls.append(("container", *args))
            name = args[2].split(":")[0].removesuffix("-load")
            if args[1].endswith("/."):
                self.files[name] = {p.name: p.read_text() for p in Path(args[1][:-1]).iterdir()}
            else:
                self.copied.append((name, args[1]))
            return Outcome(0)
        if args[0] == "start" and args[-1] in self.boxes:
            self.calls.append(("container", *args))
            create = self.boxes[args[-1]]
            self.starts.append((args[-1], timeout))
            if "-replay-" in args[-1]:
                plan = json.loads(self.files[args[-1]]["plan.json"])
                resp = {"status": 200, "content_type": "text/html", "body": self.page(plan["url"])}
                return Outcome(0, json.dumps(resp))
            target = create[-1]
            if target == "/opt/assay-request.txt":
                target = "http://web:80" + self.files[args[-1]]["assay-request.txt"].split(" ")[1]
            path = target.split("?")[0].replace("http://web:80", "") or "/"
            answer = self.answers.get(path, (0, CLEAN))
            if isinstance(answer, Outcome):
                return answer
            return Outcome(answer[0], answer[1])
        if args[0] == "rm":
            self.removed.append(args[-1])
        return super().container(*args, timeout=timeout)


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    path = tmp_path / "dalfox"
    path.write_text("fake")
    return path


def run(docker, binary, recipe=None, urls=URLS, session=None, discovered=None, mask=None):
    r = ToolRun("dalfox", ["dast"])
    recipe = recipe or RunRecipe(compose="c.yaml", base_url=BASE)
    dalfox_stage.run_targets(
        docker, r, recipe, "net", "r1", urls, session, binary, lambda: 0.0,
        mask or (lambda t: t), discovered,
    )  # fmt: skip
    return r


def test_c37_pull_before_network_and_the_locked_container(
    tmp_path: Path, sq_recipe: Path, binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dalfox_stage, "find_binary", lambda version: binary)
    docker = DalfoxDocker()
    doc, _ = scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei", "dalfox"))
    names = docker.names()
    assert docker.calls.index(("pull", images.SQLMAP_IMAGE)) < names.index("network-create")
    boxes = {n: a for n, a in docker.boxes.items() if "-dalfox-" in n}
    assert len(boxes) == 2  # only URLs with a query: /a and /search
    for name, args in boxes.items():
        assert args[args.index("--network") + 1] == docker.network
        assert args[args.index("--user") + 1] == "65534:65534"
        assert args[args.index("--memory") + 1] == "1g" and "--read-only" in args
        head = args[: args.index(images.SQLMAP_IMAGE)]
        for banned in ("-p", "--publish", "--privileged", "--volume", "--mount"):
            assert banned not in head
        assert [head[i + 1] for i, a in enumerate(head) if a == "-v"] == [f"{name}:/opt:ro"]
        assert (name, str(binary)) in docker.copied
        assert name in docker.removed and f"{name}-load" in docker.removed
        assert ("volume-create", name) in docker.calls and ("volume-rm", name) in docker.calls
        assert args[args.index(images.SQLMAP_IMAGE) + 1 :][0] == "/opt/dalfox"
    assert entry(doc, "dalfox", "dast")["status"] == "ran"


def test_c37_an_exception_still_removes_everything(binary: Path) -> None:
    docker = DalfoxDocker()
    orig = docker.container

    def boom(*args, timeout=0.0):
        if args[0] == "start":
            raise RuntimeError("x")
        return orig(*args, timeout=timeout)

    docker.container = boom  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        run(docker, binary, urls=f"{BASE}/search?q=1")
    assert "assay-r1-dalfox-0" in docker.removed and "assay-r1-dalfox-0-load" in docker.removed


def test_c34_c35_a_point_is_replayed_and_confirmed_with_poc(binary: Path) -> None:
    docker = DalfoxDocker()
    r = run(docker, binary, urls=f"{BASE}/search?q=apple")
    (f,) = r.findings
    assert f.state == "confirmed" and f.poc == {
        "path": f"dast/dalfox/poc-{f.id}.sh",
        "replayed": True,
    }
    assert f.poc["path"] in r.artifacts and r.artifacts[f.poc["path"]].startswith("#!/bin/sh\n")
    replay = [n for n in docker.boxes if "-replay-" in n]
    assert len(replay) == 1
    plan = json.loads(docker.files[replay[0]]["plan.json"])
    assert plan["mode"] == "fetch" and plan["url"].startswith(f"{BASE}/search?q=")
    assert r.status == "ran"
    assert "dalfox: tested 1 of 1 targets" in r.notes


def test_c34_a_replay_that_does_not_see_the_payload_stays_needs_validation(binary: Path) -> None:
    docker = DalfoxDocker(page=lambda url: "<div>&quot;&gt;&lt;img&gt;</div>")
    r = run(docker, binary, urls=f"{BASE}/search?q=apple")
    (f,) = r.findings
    assert f.state == "needs_validation" and f.poc["replayed"] is False
    assert "replay: " in f.evidence and len(f.evidence) <= 500


def test_c34_a_failing_replay_container_keeps_needs_validation(binary: Path) -> None:
    docker = DalfoxDocker()
    orig = docker.container

    def broken(*args, timeout=0.0):
        if args[0] == "start" and "-replay-" in args[-1]:
            return Outcome(1, "", "boom")
        return orig(*args, timeout=timeout)

    docker.container = broken  # type: ignore[method-assign]
    r = run(docker, binary, urls=f"{BASE}/search?q=apple")
    assert r.findings[0].state == "needs_validation"
    assert "replay: exited 1" in r.findings[0].evidence


def test_c38_session_travels_as_a_file_never_in_argv_output_or_poc(
    binary: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "host-tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    docker = DalfoxDocker()
    session = Session("user", "Authorization: Bearer SECRETTOKEN12345", "SECRETTOKEN12345")
    r = run(docker, binary, urls=f"{BASE}/search?q=apple", session=session,
            mask=Redactor(["SECRETTOKEN12345"]).text)  # fmt: skip
    assert not any("SECRETTOKEN" in a for call in docker.calls for a in call)
    sent = docker.files["assay-r1-dalfox-0"]["assay-request.txt"]
    assert "Authorization: Bearer SECRETTOKEN12345" in sent
    assert sent.startswith("GET /search?q=apple HTTP/1.1\nHost: web:80\n")
    create = docker.boxes["assay-r1-dalfox-0"]
    assert "raw-http" in create and "/opt/assay-request.txt" in create
    blob = json.dumps([r.raw_out, r.artifacts, [f.evidence for f in r.findings]])
    assert "SECRETTOKEN" not in blob
    assert list(scratch.iterdir()) == []


def test_c38_session_dalfox_cannot_carry_is_failed_incomplete_never_unauthenticated(
    binary: Path,
) -> None:
    docker = DalfoxDocker()
    session = Session("user", "no-colon-header", "no-colon-header")
    r = run(docker, binary, urls=f"{BASE}/search?q=apple", session=session)
    assert r.status == "failed"
    assert r.reason.startswith(
        "incomplete: dalfox cannot carry the session without argv; no target tested"
    )
    assert not any("-dalfox-" in n for n in docker.boxes)  # nothing ran, so nothing unauthenticated


def test_c39_everything_tested_is_ran_with_the_three_notes(binary: Path) -> None:
    r = run(DalfoxDocker(answers={}), binary, urls=f"{BASE}/a?x=1\n{BASE}/b?y=1")
    assert r.status == "ran" and r.reason is None
    assert "dalfox: tested 2 of 2 targets" in r.notes
    assert "dalfox: GET query parameters only; request bodies are not tested" in r.notes
    assert (
        "dalfox: reflected and verified XSS only; DOM-based, stored and blind XSS are not tested"
        in r.notes
    )


def test_c40_timeout_cap_and_unreadable_are_incomplete_never_ran(binary: Path) -> None:
    urls = "\n".join(f"{BASE}/t{i}?a=1" for i in range(5))
    docker = DalfoxDocker(
        answers={
            "/t1": Outcome(124, "", "timed out", timed_out=True),
            "/t2": (2, ""),
            "/t3": (0, "not json"),
        }
    )
    recipe = RunRecipe(compose="c.yaml", base_url=BASE, dalfox={"max_targets": 4})
    r = run(docker, binary, recipe, urls)
    assert r.status == "failed" and r.reason.startswith("incomplete: tested 1 of 5 targets")
    assert "timed out: /t1 (a)" in r.reason
    assert "failed: /t2 (a)" in r.reason  # exit 2 with no output: the run failed
    assert "unreadable output: /t3 (a)" in r.reason
    assert "skipped by the cap of 4 targets: /t4 (a)" in r.reason
    assert r.keep_findings


def test_c40_exit_2_with_a_readable_empty_result_is_incomplete_not_clean(binary: Path) -> None:
    r = run(DalfoxDocker(answers={"/a": (2, CLEAN)}), binary, urls=f"{BASE}/a?x=1")
    assert r.status == "failed" and "incomplete" in r.reason and "exited 2" in r.reason


def test_c40_total_time_cap_names_the_untested(binary: Path) -> None:
    ticks = iter([0.0, 0.0, 9999.0, 9999.0, 9999.0])
    r = ToolRun("dalfox", ["dast"])
    dalfox_stage.run_targets(
        DalfoxDocker(answers={}), r, RunRecipe(compose="c", base_url=BASE), "n", "r",
        f"{BASE}/a?x=1\n{BASE}/b?y=1", None, binary, lambda: next(ticks),
    )  # fmt: skip
    assert r.status == "failed" and "skipped by the total time cap: /b (y)" in r.reason


def test_c41_ledger_reasons(binary: Path) -> None:
    r = ToolRun("dalfox", ["dast"])
    dalfox_stage.run_targets(DalfoxDocker(), r, RunRecipe(compose="c", base_url=BASE), "n", "r",
                             None, None, binary, lambda: 0.0)  # fmt: skip
    assert r.status == "failed" and r.reason == "no endpoints: zap produced no URL list"
    r = run(DalfoxDocker(), binary, urls=f"{BASE}/\n{BASE}/b")
    assert r.status == "skipped"
    assert r.reason == "no URL with a query parameter and no discovered parameter (0 targets)"
    r = ToolRun("dalfox", ["dast"])
    dalfox_stage.prepare(DalfoxDocker(), r, None)
    assert r.status == "failed" and "assay install --tools dalfox" in r.reason
    bad = ToolRun("dalfox", ["dast"])
    dalfox_stage.prepare(DalfoxDocker(fail_pull="python"), bad, Path("x"))
    assert bad.status == "failed" and "cannot pull" in bad.reason


def test_c41_discovered_names_are_targets_even_without_a_zap_list(binary: Path) -> None:
    r = run(DalfoxDocker(answers={}), binary, urls=None, discovered=[("/search", "debug")])
    assert r.status == "ran" and "dalfox: tested 1 of 1 targets" in r.notes


def test_c42_not_named_means_no_entry_and_doctor_row(tmp_path: Path, sq_recipe: Path) -> None:
    docker = DalfoxDocker()
    doc, _ = scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei"))
    assert not [c for c in doc["coverage"] if c["tool"] == "dalfox"]
    assert not [n for n in docker.boxes if "-dalfox-" in n]
    from assay.doctor import DoctorDeps, collect, render_text
    from tests.conftest import FakeRunner

    report = collect(DoctorDeps(runner=FakeRunner({}), which=lambda n: None))
    row = next(t for t in report["tools"] if t["name"] == "dalfox")
    assert (
        row["required"] is False
        and row["status"] == "missing"
        and "dalfox" not in report["missing"]
    )
    assert "(optional, run: assay install --tools dalfox" in render_text(report)


def test_c43_the_redactor_masks_the_raw_output_evidence_and_poc(binary: Path) -> None:
    leak = REFLECTED.replace("onerror=alert(1)", "onerror=SECRETTOKEN12345")
    docker = DalfoxDocker(answers={"/search": (1, leak)})
    r = run(docker, binary, urls=f"{BASE}/search?q=apple", mask=Redactor(["SECRETTOKEN12345"]).text)
    assert "SECRETTOKEN" not in r.raw_out
    assert r.findings
    assert "SECRETTOKEN" not in json.dumps([[f.evidence for f in r.findings], r.artifacts])
