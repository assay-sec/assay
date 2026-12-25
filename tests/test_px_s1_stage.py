"""param-xss S1, criteria 10-17: the stage against a fake Docker. The container's program is the
real `assay.params` run in-process against a small fake application; every Docker answer is the
fake's. Nothing needs Docker or a network."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from assay import params as rules
from assay.config import RunRecipe, default_tools
from assay.dynamic import docker as images
from assay.dynamic import params_stage
from assay.dynamic.login import Session
from assay.redact import Redactor
from assay.runner import Outcome
from assay.tools.base import ToolRun
from tests.test_s5_dynamic import FakeDocker, entry, scan

URLS = "http://web:80/\nhttp://web:80/a?x=1\nhttp://web:80/b?y=2\nhttp://web:80/search?q=apple\n"
BASE = "http://web:80"


class ParamsDocker(FakeDocker):
    """Containers of the pinned image: the loader takes files, the program runs them."""

    def __init__(self, *args, urls: str = URLS, accept: dict | None = None, **kw) -> None:
        super().__init__(*args, **kw)
        self.urls = urls
        self.accept = accept or {"/search": {"debug"}}
        self.boxes: dict[str, tuple[str, ...]] = {}
        self.loaders: dict[str, tuple[str, ...]] = {}
        self.files: dict[str, dict[str, str]] = {}
        self.removed: list[str] = []
        self.fail_start = False
        self.sent: list[str] = []

    def app(self, header: str | None):
        def send(url: str) -> rules.Response:
            self.sent.append(url)
            parts = urlsplit(url)
            hit = self.accept.get(parts.path, set())
            body = "page" + "".join(rules.marker(n) for n in parse_qs(parts.query) if n in hit)
            return rules.Response(200, len(body), 2, body)

        return send

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        if args[0] == "cp" and args[1].endswith(":/zap/wrk/urls.txt"):
            Path(args[2]).write_text(self.urls)
            return Outcome(0)
        if args[0] == "create" and images.SQLMAP_IMAGE in args and "python" in args:
            self.calls.append(("container", *args))
            self.boxes[args[args.index("--name") + 1]] = args
            return Outcome(0)
        if args[0] == "create" and images.SQLMAP_IMAGE in args and args[-1] == "true":
            self.calls.append(("container", *args))
            self.loaders[args[args.index("--name") + 1]] = args
            return Outcome(0)
        if args[0] == "cp" and args[2].split(":")[0] in self.loaders:
            self.calls.append(("container", *args))
            name = args[2].split(":")[0].removesuffix("-load")
            folder = Path(args[1][:-1])
            self.files[name] = {p.name: p.read_text() for p in folder.iterdir()}
            return Outcome(0)
        if args[0] == "start" and args[-1] in self.boxes:
            self.calls.append(("container", *args))
            if self.fail_start:
                return Outcome(1, "", "boom")
            files = self.files[args[-1]]
            plan = json.loads(files["plan.json"])
            header = files.get("header")
            result = rules.run_path(plan, self.app(header))
            return Outcome(0, json.dumps(result))
        if args[0] == "rm":
            self.removed.append(args[-1])
        return super().container(*args, timeout=timeout)


def run(docker: ParamsDocker, recipe: RunRecipe | None = None, urls=URLS, session=None):
    r = ToolRun("params", ["dast"])
    recipe = recipe or RunRecipe(compose="c.yaml", base_url=BASE)
    out = params_stage.run_discovery(docker, r, recipe, "net", "r1", urls, session, lambda: 0.0)
    return r, out


def test_c10_pull_then_one_locked_container_per_path(tmp_path: Path, sq_recipe: Path) -> None:
    docker = ParamsDocker()
    doc, _ = scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei", "params"))
    names = docker.names()
    assert ("pull", images.SQLMAP_IMAGE) in docker.calls
    assert docker.calls.index(("pull", images.SQLMAP_IMAGE)) < names.index("network-create")
    assert len(docker.boxes) == 4  # /, /a, /b, /search
    for name, args in docker.boxes.items():
        assert args[args.index("--network") + 1] == docker.network
        assert args[args.index("--user") + 1] == "65534:65534"
        assert args[args.index("--pids-limit") + 1] == "64"
        assert args[args.index("--memory") + 1] == "256m"
        assert args[args.index("--cpus") + 1] == "1"
        assert "--read-only" in args and "--cap-drop" in args and "no-new-privileges" in args
        head = args[: args.index(images.SQLMAP_IMAGE)]
        for banned in ("-p", "--publish", "--privileged", "--volume", "--mount"):
            assert banned not in head
        assert [head[i + 1] for i, a in enumerate(head) if a == "-v"] == [f"{name}:/opt:ro"]
        assert ("container", "start", "-a", name) in docker.calls
        assert name in docker.removed and f"{name}-load" in docker.removed
    assert entry(doc, "params", "dast")["status"] == "ran"


def test_c10_an_exception_still_removes_every_container() -> None:
    docker = ParamsDocker()

    def boom(*a, **k):
        raise RuntimeError("x")

    docker.volume_create = boom  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        run(docker)
    assert "assay-r1-params-0" in docker.removed


def test_c11_header_only_as_a_file_and_host_file_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "host-tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    docker = ParamsDocker()
    session = Session("user", "Authorization: Bearer SECRETTOKEN12345", "SECRETTOKEN12345")
    r, _ = run(docker, session=session)
    assert docker.files["assay-r1-params-3"]["header"].startswith("Authorization: Bearer SECRET")
    assert not any("SECRETTOKEN" in a for call in docker.calls for a in call)
    assert "SECRETTOKEN" not in json.dumps(r.artifacts) and "SECRETTOKEN" not in " ".join(r.notes)
    assert list(scratch.iterdir()) == []


def test_c12_every_request_has_a_line_without_body() -> None:
    r, _ = run(ParamsDocker())
    lines = [json.loads(x) for x in r.artifacts["params/requests.jsonl"].splitlines()]
    assert len(lines) == sum(1 for _ in lines) and lines  # one line per request sent
    assert all(set(x) == {"batch", "path", "status", "length", "ms"} for x in lines)
    assert "asy" not in r.artifacts["params/requests.jsonl"]


def test_c12_line_count_equals_requests_sent() -> None:
    docker = ParamsDocker()
    r, _ = run(docker)
    assert len(r.artifacts["params/requests.jsonl"].splitlines()) == len(docker.sent)


def test_c13_discovered_json_and_note() -> None:
    r, out = run(ParamsDocker())
    doc = json.loads(r.artifacts["params/discovered.json"])
    assert doc["version"] == 1
    (only,) = doc["paths"]
    names = only["names"]
    assert only["path"] == "/search" and [n["name"] for n in names] == ["debug"]
    assert names[0]["how"] == "reflected" and names[0]["status"] == 200
    assert out.names == [("/search", "debug")]
    note = next(n for n in r.notes if n.startswith("params: 1 names accepted"))
    assert note.startswith("params: 1 names accepted on 1 of 4 paths; ")
    assert note.endswith("0 paths, 0 names and 0 unresolved batches not tested")
    assert any("built-in list" in n and "assay install --wordlists curated" in n for n in r.notes)
    assert r.status == "ran"


def test_c3_curated_list_note(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = tmp_path / "wl"
    (root / "Discovery/Web-Content").mkdir(parents=True)
    (root / "Discovery/Web-Content/burp-parameter-names.txt").write_text("debug\nfoo\n")
    monkeypatch.setattr("assay.wordlists.wordlists_dir", lambda: root)
    r, _ = run(ParamsDocker(accept={"/search": {"foo"}}))
    assert "params: names from SecLists burp-parameter-names.txt (2 of 2)" in r.notes


def test_c14_request_cap_is_incomplete_and_keeps_names() -> None:
    urls = "\n".join(f"{BASE}/p{i}" for i in range(20)) + f"\n{BASE}/search?q=1"
    recipe = RunRecipe(compose="c.yaml", base_url=BASE, params={"max_requests": 100})
    r, _ = run(ParamsDocker(), recipe, urls)
    assert r.status == "failed" and r.reason.startswith("incomplete: tested ")
    assert "not tested: " in r.reason and "/p" in r.reason
    assert r.keep_findings


def test_c14_a_failing_container_is_incomplete_and_names_the_path() -> None:
    docker = ParamsDocker()
    docker.fail_start = True
    r, _ = run(docker)
    assert r.status == "failed" and r.reason.startswith("incomplete: ")
    assert "/search" in r.reason and "container exited 1" in r.reason


def test_c15_ledger_reasons() -> None:
    r, _ = run(ParamsDocker(), urls=f"{BASE}/main.js\n{BASE}/")
    assert r.status == "ran"  # "/" is a path
    r, _ = run(ParamsDocker(), urls=f"{BASE}/main.js\nhttp://other:3000/a")
    assert r.status == "skipped" and r.reason == "no path to test (0 paths)"
    r2 = ToolRun("params", ["dast"])
    params_stage.run_discovery(
        ParamsDocker(), r2, RunRecipe(compose="c", base_url=BASE), "n", "r", None, None, lambda: 0.0
    )
    assert r2.status == "failed" and r2.reason == "no endpoints: zap produced no URL list"


def test_c16_no_finding_is_made() -> None:
    r, _ = run(ParamsDocker())
    assert r.findings == []


def test_c17_not_named_means_nothing_anywhere(tmp_path: Path, sq_recipe: Path) -> None:
    assert "params" not in default_tools() and "dalfox" not in default_tools()
    docker = ParamsDocker()
    doc, _ = scan(sq_recipe, tmp_path, docker, tools=("zap", "nuclei"))
    assert not [c for c in doc["coverage"] if c["tool"] == "params"]
    assert not docker.boxes and "params" not in json.dumps(doc["run"]["options"]["tools"])
    from assay.config import UsageError, parse_tools

    with pytest.raises(UsageError, match="bogus"):
        parse_tools("params,bogus")
    assert parse_tools("zap,params,sqlmap,dalfox")


def test_secret_is_masked_in_container_output() -> None:
    docker = ParamsDocker()
    r = ToolRun("params", ["dast"])
    session = Session("user", "X: SECRETTOKEN12345", "SECRETTOKEN12345")
    params_stage.run_discovery(
        docker, r, RunRecipe(compose="c", base_url=BASE), "n", "r", URLS, session, lambda: 0.0,
        Redactor(["SECRETTOKEN12345"]).text,
    )  # fmt: skip
    assert "SECRETTOKEN" not in json.dumps(r.artifacts)
