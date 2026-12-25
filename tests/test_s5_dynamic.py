"""S5: DAST and images against a target assay started (criteria 30-40)."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest
import yaml

from assay import cli
from assay.config import ScanOptions
from assay.dynamic import docker as images
from assay.dynamic.stage import Clock
from assay.runner import Outcome
from assay.scan import Deps
from tests.conftest import FakeRunner, fixture, run_cli, trivy_handler

COMPOSE = """services:
  web:
    image: nginx:1.27-alpine
    ports: ["8080:80"]
  db:
    image: postgres:16
    volumes: ["dbdata:/var/lib/postgresql/data", "./init:/docker-entrypoint-initdb.d"]
volumes:
  dbdata: {}
"""
ASSAY_YAML = """run:
  compose: compose.yaml
  base_url: http://web:80
  ready: {path: /health, status: 200, timeout_s: 60}
"""


class FakeDocker:
    """Records every Docker call; answers like a healthy daemon unless told otherwise."""

    def __init__(
        self,
        runner=None,
        *,
        daemon: bool = True,
        ready_after: float = 0.0,
        fail_pull: str | None = None,
        up_rc: int = 0,
        zap_report: str | None = None,
        nuclei_jsonl: str = "",
        clock: FakeClock | None = None,
        zap_timeout: bool = False,
        local_images: tuple[str, ...] = (),
        logs: dict[str, str] | None = None,
    ) -> None:
        self.local_images = set(local_images)
        self.logs = logs or {}
        self.zap_timeout = zap_timeout
        self.start_timeout: float | None = None
        self.zap_plan: dict | None = None
        self.created: dict[str, tuple[str, ...]] = {}  # container name -> `docker create` args
        self.header_files: dict[str, str] = {}  # container name -> header file copied in
        self.body_files: dict[str, str] = {}  # container name -> login body copied in
        self.calls: list[tuple[str, ...]] = []
        self.rec_label = "live"  # the recorder's current label (hunt-proof, `exec ... /mark/`)
        self.deny_hosts: list[str] = []  # what the fake deny proxy has refused
        self.rec_log: list[dict] = []  # exchanges the fake recorder has "seen"
        self.daemon = daemon
        self.ready_after = ready_after
        self.fail_pull = fail_pull
        self.up_rc = up_rc
        self.zap_report = zap_report if zap_report is not None else fixture("zap", "baseline.json")
        self.nuclei_jsonl = nuclei_jsonl
        self.clock = clock

    def __call__(self, runner):  # used as the `docker` factory in Deps
        return self

    def daemon_ok(self) -> bool:
        self.calls.append(("info",))
        return self.daemon

    def image_exists(self, image: str) -> bool:
        self.calls.append(("image-inspect", image))
        return image in self.local_images

    def inspect_images(self, refs: list[str], timeout: float = 10.0) -> dict[str, dict] | None:
        from assay.hunt.box_image import BOX_IMAGE, LABEL_RECIPE, SOURCE_ROOT, recipe_digest

        # a box that is current: no rebuild, no ledger note
        return {BOX_IMAGE: {"labels": {LABEL_RECIPE: recipe_digest(SOURCE_ROOT)}}}

    def tag(self, source: str, target: str) -> Outcome:
        self.calls.append(("tag", source, target))
        return Outcome(0)

    def image_rm(self, image: str) -> Outcome:
        self.calls.append(("image-rm", image))
        return Outcome(0)

    def pull(self, image: str) -> Outcome:
        self.calls.append(("pull", image))
        if self.fail_pull and self.fail_pull in image:
            return Outcome(1, "", f"Error response from daemon: pull access denied for {image}")
        return Outcome(0, image)

    def compose(self, project, file, project_dir, *args, timeout=0.0) -> Outcome:
        self.calls.append(("compose", *args))
        if args and args[0] == "up":
            self.compose_file = Path(file).read_text()
            return Outcome(self.up_rc, "", "" if self.up_rc == 0 else "Error: port is allocated")
        if args and args[0] == "logs":
            return Outcome(0, self.logs.get(args[-1], f"{args[-1]} | started\n"))
        return Outcome(0)

    def network_create(self, name: str) -> Outcome:
        self.calls.append(("network-create", name))
        self.network = name
        return Outcome(0, name)

    def network_rm(self, name: str) -> Outcome:
        self.calls.append(("network-rm", name))
        return Outcome(0)

    def network_internal(self, name: str) -> bool:
        return True

    def container_networks(self, name: str) -> list[str] | None:
        return [self.network]  # hunt-hardening: the box is on the run's network only

    def volume_create(self, name: str) -> Outcome:
        self.calls.append(("volume-create", name))
        return Outcome(0)

    def volume_rm(self, name: str) -> Outcome:
        self.calls.append(("volume-rm", name))
        return Outcome(0)

    def container(self, *args: str, timeout: float = 0.0) -> Outcome:
        self.calls.append(("container", *args))
        if len(args) > 1 and args[1].endswith("-rec"):  # the recording hop (hunt-proof S4)
            if args[0] == "logs":
                lines = "".join("REC " + json.dumps(e) + "\n" for e in self.rec_log)
                return Outcome(0, lines, "assay-recorder listening\n")
            if args[0] == "exec":
                self.rec_label = args[-1].rsplit("/mark/", 1)[1]
                return Outcome(0)
        if len(args) > 1 and args[1].endswith("-deny") and args[0] == "logs":
            # hunt-hardening S3: the deny proxy is up and has refused `deny_hosts` (one per line)
            lines = "".join(f"DENY {h}\n" for h in self.deny_hosts)
            return Outcome(0, "", "assay-egress-proxy listening\n" + lines)
        if args[0] == "run" and images.CURL_IMAGE in args:
            now = self.clock.t if self.clock else 0.0
            return Outcome(0, "200" if now >= self.ready_after else "000")
        if args[0] == "create":
            self.created[args[args.index("--name") + 1]] = args
            return Outcome(0)
        if args[0] == "cp" and args[2].endswith(f":{images.HEADER_DIR}"):
            name = args[2].split(":")[0]
            for path in Path(args[1][:-1]).iterdir():
                if path.name == images.HEADER_FILE:
                    self.header_files[name] = path.read_text().strip()
                elif path.name == images.BODY_FILE:
                    self.body_files[name] = path.read_text()
            return Outcome(0)
        if args[0] == "start" and images.CURL_IMAGE in self.created.get(args[-1], ()):
            if args[-1] in self.body_files:
                return self.login_reply(args[-1])
            return self.header_probe(args[-1])
        if args[0] == "start" and images.NUCLEI_IMAGE in self.created.get(args[-1], ()):
            return Outcome(0, self.nuclei_jsonl)
        if args[0] == "run" and "-update-templates" in args:
            return Outcome(0)
        if args[0] == "run" and "-version" in args:
            return Outcome(0, "", "[INF] Nuclei Engine Version: v3.11.1")
        if args[0] == "run" and images.NUCLEI_IMAGE in args:
            return Outcome(0, self.nuclei_jsonl)
        if args[0] == "cp" and args[1].endswith("/.") and args[2].endswith(":/zap/wrk"):
            self.zap_plan = yaml.safe_load((Path(args[1][:-1]) / "plan.yaml").read_text())
            return Outcome(0)
        if args[0] == "cp" and args[1].endswith(":/zap/wrk/report.json"):
            Path(args[2]).write_text(self.zap_report)
            return Outcome(0)
        if args[0] == "cp" and args[1].endswith(":/zap/wrk/urls.txt"):
            Path(args[2]).write_text("http://web:80/\nhttp://web:80/robots.txt\n")
            return Outcome(0)
        if args[0] == "start":
            self.start_timeout = timeout
            if self.zap_timeout:
                return Outcome(124, "", "docker: timed out", timed_out=True)
            return Outcome(2, "WARN-NEW: x")
        return Outcome(0)

    def header_probe(self, name: str) -> Outcome:
        """The answer of a curl run that read its header from the file copied in."""
        return Outcome(0, "\n200")

    def login_reply(self, name: str) -> Outcome:
        """The answer of a curl run that POSTed the login body copied in."""
        return Outcome(0, "HTTP/1.1 200 OK\r\n\r\n{}\n200")

    def names(self) -> list[str]:
        return [c[0] if c[0] != "container" else f"container-{c[1]}" for c in self.calls]


class FakeClock(Clock):
    def __init__(self) -> None:
        self.t = 0.0
        super().__init__(now=lambda: self.t, sleep=self._sleep)

    def _sleep(self, seconds: float) -> None:
        self.t += seconds


def trivy_with_image(report: str = "image-nginx-small.json") -> FakeRunner:
    """The small report keeps the first 5 entries of each list of the recorded one: the run log
    masks every line, and the full 21,618 lines cost seconds in tests that check something else."""

    def handle(argv: list[str]) -> Outcome:
        if argv[1] == "--version":
            return Outcome(0, "Version: 0.74.0")
        if argv[1] == "image":
            return Outcome(0, fixture("trivy", report))
        return trivy_handler(json.dumps({"Results": []}))(argv)

    return FakeRunner({"trivy": handle})


@pytest.fixture
def recipe_dir(tmp_path: Path) -> Path:
    target = tmp_path / "app"
    target.mkdir()
    (target / "init").mkdir()
    (target / "compose.yaml").write_text(COMPOSE)
    (target / "assay.yaml").write_text(ASSAY_YAML)
    return target


def scan(
    target: Path,
    tmp: Path,
    docker: FakeDocker,
    tools=("trivy", "zap", "nuclei"),
    runner: FakeRunner | None = None,
    clock: FakeClock | None = None,
    **kw,
):
    out = tmp / "f.json"
    kw.setdefault("trust_repo_recipe", True)  # these tests are about what the recipe does
    opts = ScanOptions(target=str(target), out=out, tools=list(tools), **kw)
    clock = clock or docker.clock or FakeClock()
    result = run_cli(opts, runner or trivy_with_image(), docker=docker, clock=clock)
    doc = json.loads(out.read_text()) if out.exists() else None
    return doc, result


def entry(doc: dict, tool: str, kind: str) -> dict:
    return next(c for c in doc["coverage"] if c["tool"] == tool and c["kind"] == kind)


# criterion 30
def test_target_ready_then_examined_then_removed(recipe_dir: Path, tmp_path: Path):
    clock = FakeClock()
    docker = FakeDocker(ready_after=20, clock=clock)
    doc, _result = scan(recipe_dir, tmp_path, docker, clock=clock)
    assert entry(doc, "zap", "dast")["status"] == "ran"
    assert entry(doc, "nuclei", "dast")["status"] == "ran"
    assert entry(doc, "trivy", "image")["status"] == "ran"
    names = docker.names()
    assert names.index("network-create") < names.index("compose")
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls
    assert names[-3:] == ["compose", "network-rm", "volume-rm"]
    ready_url = [c for c in docker.calls if c[0] == "container" and images.CURL_IMAGE in c]
    assert ready_url[-1][-1] == "http://web:80/health"


def test_target_not_ready_fails_dast_and_image_keeps_static_exit_3(
    recipe_dir: Path, tmp_path: Path
):
    clock = FakeClock()
    docker = FakeDocker(ready_after=10_000, clock=clock)
    doc, result = scan(recipe_dir, tmp_path, docker, clock=clock, tools=("trivy", "zap", "nuclei"))
    for tool, kind in (("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")):
        assert entry(doc, tool, kind) | {} and entry(doc, tool, kind)["status"] == "failed"
        assert entry(doc, tool, kind)["reason"] == "target not ready"
    assert entry(doc, "trivy", "sca")["status"] == "ran"
    assert result.code == 3
    assert clock.t >= 60
    assert ("network-rm", docker.network) in docker.calls


def test_ready_timeout_defaults_to_180(recipe_dir: Path, tmp_path: Path):
    (recipe_dir / "assay.yaml").write_text(
        "run:\n  compose: compose.yaml\n  base_url: http://web:80\n"
    )
    clock = FakeClock()
    docker = FakeDocker(ready_after=10_000, clock=clock)
    scan(recipe_dir, tmp_path, docker, clock=clock)
    assert 180 <= clock.t < 190


def test_teardown_runs_when_a_tool_crashes(recipe_dir: Path, tmp_path: Path):
    class Crashing(FakeDocker):
        def container(self, *args, timeout=0.0):
            if args[0] == "start":
                raise RuntimeError("boom")
            return super().container(*args, timeout=timeout)

    docker = Crashing()
    doc, _result = scan(recipe_dir, tmp_path, docker)
    assert ("compose", "down", "-v", "--remove-orphans", "--timeout", "10") in docker.calls
    assert ("network-rm", docker.network) in docker.calls
    assert any(c[0] == "volume-rm" for c in docker.calls)
    assert entry(doc, "zap", "dast")["status"] == "failed"


# criterion 31
def test_no_recipe_skips_dynamic_tools_without_affecting_exit(tmp_path: Path):
    target = tmp_path / "plain"
    target.mkdir()
    docker = FakeDocker()
    doc, result = scan(target, tmp_path, docker)
    for tool, kind in (("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")):
        assert entry(doc, tool, kind)["status"] == "skipped"
        assert entry(doc, tool, kind)["reason"] == "no run recipe"
    assert result.code == 0
    assert docker.calls == []


# criterion 32
def test_docker_down_fails_dynamic_stage(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker(daemon=False)
    doc, result = scan(recipe_dir, tmp_path, docker)
    for tool, kind in (("zap", "dast"), ("nuclei", "dast"), ("trivy", "image")):
        assert entry(doc, tool, kind)["status"] == "failed"
        assert entry(doc, tool, kind)["reason"] == "docker daemon not reachable"
    assert result.code == 3


# criterion 33
@pytest.mark.parametrize(
    ("service", "expect"),
    [
        ({"image": "x", "privileged": True}, "'bad' sets privileged"),
        ({"image": "x", "network_mode": "host"}, "'bad' sets network_mode: host"),
        ({"image": "x", "pid": "host"}, "'bad' sets pid: host"),
        (
            {"image": "x", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]},
            "'bad' mounts the Docker socket in volumes",
        ),
        ({"image": "x", "volumes": ["../../etc:/x"]}, "'bad' binds a host path outside the target"),
        ({"image": "x", "volumes": ["/etc:/x:ro"]}, "'bad' binds a host path outside the target"),
        (
            {"image": "x", "volumes": [{"type": "bind", "source": "/", "target": "/h"}]},
            "'bad' binds a host path outside the target",
        ),
    ],
)
def test_unsafe_recipe_refused_exit_2_before_any_container(
    recipe_dir: Path, tmp_path: Path, service: dict, expect: str
):
    import yaml

    data = yaml.safe_load(COMPOSE)
    data["services"]["bad"] = service
    (recipe_dir / "compose.yaml").write_text(yaml.safe_dump(data))
    docker = FakeDocker()
    runner = trivy_with_image()
    doc, result = scan(recipe_dir, tmp_path, docker, runner=runner)
    assert result.code == 2
    assert doc is None
    assert expect in result.err
    assert docker.calls == []
    assert not [c for c in runner.calls if c[0] != "git"]  # not even the static stage ran


@pytest.mark.parametrize(
    "volume",
    ["./data:/data", "dbdata:/var/lib/x", {"type": "volume", "source": "v", "target": "/v"}],
)
def test_safe_volumes_accepted(recipe_dir: Path, tmp_path: Path, volume):
    import yaml

    data = yaml.safe_load(COMPOSE)
    data["services"]["web"]["volumes"] = [volume]
    (recipe_dir / "compose.yaml").write_text(yaml.safe_dump(data))
    _doc, result = scan(recipe_dir, tmp_path, FakeDocker())
    assert result.code != 2, result.err


# criteria 34, 35
def test_everything_only_on_the_internal_network_without_published_ports(
    recipe_dir: Path, tmp_path: Path
):
    import yaml

    docker = FakeDocker()
    scan(recipe_dir, tmp_path, docker)
    assert ("network-create", docker.network) in docker.calls
    composed = yaml.safe_load(docker.compose_file)
    assert composed["networks"] == {"assay_internal": {"external": True, "name": docker.network}}
    for svc in composed["services"].values():
        assert "ports" not in svc
        assert svc["networks"] == ["assay_internal"]
    for call in docker.calls:
        assert "-p" not in call[1:2] and "--publish" not in call and "-P" not in call
        if (
            call[0] == "container"
            and call[1] in ("run", "create")
            and (
                images.ZAP_IMAGE in call
                or images.CURL_IMAGE in call
                or (images.NUCLEI_IMAGE in call and "-u" in call)
            )
        ):
            assert call[call.index("--network") + 1] == docker.network


def test_zap_and_nuclei_aim_only_at_base_url(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker()
    scan(recipe_dir, tmp_path, docker)
    assert docker.zap_plan["env"]["contexts"][0]["urls"] == ["http://web/"]
    zap = next(c for c in docker.calls if c[:2] == ("container", "create"))
    assert "-t" not in zap
    nuclei = next(c for c in docker.calls if c[0] == "container" and "-u" in c)
    assert nuclei[nuclei.index("-u") + 1] == "http://web:80"


def test_base_url_must_name_a_recipe_service(recipe_dir: Path, tmp_path: Path):
    (recipe_dir / "assay.yaml").write_text(
        "run:\n  compose: compose.yaml\n  base_url: http://example.com\n"
    )
    docker = FakeDocker()
    _doc, result = scan(recipe_dir, tmp_path, docker)
    assert result.code == 2
    assert "is not a service of the recipe" in result.err
    assert docker.calls == []


def test_no_flag_accepts_another_url():
    params = inspect.signature(cli.scan).parameters
    assert not [p for p in params if "url" in p.lower()]


# criterion 36
def test_zap_alert_is_dast_with_method_url_param_cwe_and_short_evidence(
    recipe_dir: Path, tmp_path: Path
):
    report = json.loads(fixture("zap", "baseline.json"))
    alert = report["site"][0]["alerts"][0]
    alert["instances"][0]["evidence"] = "E" * 900
    alert["instances"][0]["param"] = "q"
    doc, _ = scan(recipe_dir, tmp_path, FakeDocker(zap_report=json.dumps(report)))
    zap = [f for f in doc["findings"] if f["sources"][0]["tool"] == "zap"]
    assert zap
    assert all(f["kind"] == "dast" and f["state"] == "needs_validation" for f in zap)
    first = next(
        f for f in zap if f["rule_id"] == str(alert["pluginid"]) and f["location"]["param"] == "q"
    )
    assert first["location"]["method"] == alert["instances"][0]["method"]
    assert first["location"]["url"] == alert["instances"][0]["uri"]
    assert first["references"]["cwe"] == [f"CWE-{alert['cweid']}"]
    assert len(first["evidence"]) == 500


# criterion 37
def test_nuclei_match_is_dast_with_template_url_and_severity(recipe_dir: Path, tmp_path: Path):
    jsonl = fixture("nuclei", "scan.jsonl")
    doc, _ = scan(recipe_dir, tmp_path, FakeDocker(nuclei_jsonl=jsonl))
    nuc = [f for f in doc["findings"] if f["sources"][0]["tool"] == "nuclei"]
    first = json.loads(jsonl.splitlines()[0])
    match = next(f for f in nuc if f["rule_id"] == first["template-id"])
    assert match["kind"] == "dast" and match["state"] == "needs_validation"
    assert match["location"]["url"] == first["matched-at"]
    assert match["severity"] == first["info"]["severity"]


# criterion 38
def test_zap_baseline_by_default_and_active_scan_with_active(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker()
    doc, _ = scan(recipe_dir, tmp_path, docker)
    zap = next(c for c in docker.calls if c[:2] == ("container", "create"))
    assert zap[-3:-1] == ("sh", "-c")  # root only to hand the plan to `zap` (Firefox refuses root)
    assert zap[-1].endswith("zap.sh -cmd -silent -autorun /zap/wrk/plan.yaml")
    assert "--reuid=zap" in zap[-1]
    assert "activeScan" not in [j["type"] for j in docker.zap_plan["jobs"]]
    assert "zap: baseline" in entry(doc, "zap", "dast")["notes"]
    docker = FakeDocker()
    doc, _ = scan(recipe_dir, tmp_path, docker, active=True)
    assert "activeScan" in [j["type"] for j in docker.zap_plan["jobs"]]
    assert "zap: active" in entry(doc, "zap", "dast")["notes"]


# criterion 39
def test_trivy_scans_each_recipe_image_as_confirmed_image_findings(
    recipe_dir: Path, tmp_path: Path
):
    runner = trivy_with_image("image-nginx.json")  # the full recorded report
    doc, _ = scan(recipe_dir, tmp_path, FakeDocker(), runner=runner)
    scanned = [c[-1] for c in runner.calls if c[:2] == ["trivy", "image"]]
    assert scanned == ["nginx:1.27-alpine", "postgres:16"]
    img = [f for f in doc["findings"] if f["kind"] == "image"]
    assert img
    f = img[0]
    assert f["state"] == "confirmed"
    assert f["location"]["image"] in scanned
    assert f["location"]["package"] and f["location"]["installed_version"]
    assert f["references"]["cve"]


# criterion 40
def test_images_and_templates_pulled_before_the_internal_network(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker()
    scan(recipe_dir, tmp_path, docker)
    names = docker.names()
    net = names.index("network-create")
    pulls = [i for i, n in enumerate(names) if n == "pull"]
    update = next(i for i, c in enumerate(docker.calls) if "-update-templates" in c)
    assert pulls and max(pulls) < net
    assert update < net
    pulled = {c[1] for c in docker.calls if c[0] == "pull"}
    assert {
        "nginx:1.27-alpine",
        "postgres:16",
        images.ZAP_IMAGE,
        images.NUCLEI_IMAGE,
        images.CURL_IMAGE,
    } <= pulled


def test_local_image_is_not_pulled_and_trivy_reads_the_docker_daemon(
    recipe_dir: Path, tmp_path: Path
):
    runner = trivy_with_image()
    docker = FakeDocker(local_images=("nginx:1.27-alpine",))
    doc, _ = scan(recipe_dir, tmp_path, docker, runner=runner)
    pulled = {c[1] for c in docker.calls if c[0] == "pull"}
    assert "nginx:1.27-alpine" not in pulled and "postgres:16" in pulled
    names = docker.names()
    assert ("image-inspect", "nginx:1.27-alpine") in docker.calls
    assert max(i for i, n in enumerate(names) if n == "pull") < names.index("network-create")
    calls = {c[-1]: c for c in runner.calls if c[:2] == ["trivy", "image"]}
    nginx = calls["nginx:1.27-alpine"]
    assert nginx[nginx.index("--image-src") + 1] == "docker"
    assert "--image-src" not in calls["postgres:16"]
    assert "using local image nginx:1.27-alpine" in entry(doc, "trivy", "image")["notes"]


def test_absent_image_is_pulled_as_before(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker()
    doc, _ = scan(recipe_dir, tmp_path, docker)
    assert ("pull", "nginx:1.27-alpine") in docker.calls
    assert not any("using local image" in n for n in entry(doc, "trivy", "image")["notes"])


def test_failed_tool_image_pull_fails_that_tool(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker(fail_pull="zaproxy")
    doc, result = scan(recipe_dir, tmp_path, docker)
    zap = entry(doc, "zap", "dast")
    assert zap["status"] == "failed" and "cannot pull" in zap["reason"]
    assert entry(doc, "nuclei", "dast")["status"] == "ran"
    assert result.code in (1, 3)


def test_failed_target_image_pull_fails_dynamic_tools(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker(fail_pull="postgres")
    doc, _ = scan(recipe_dir, tmp_path, docker)
    assert "postgres:16" in entry(doc, "zap", "dast")["reason"]
    assert not any(c[0] == "network-create" for c in docker.calls)


def test_dynamic_tool_disabled_is_skipped(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker()
    doc, _ = scan(recipe_dir, tmp_path, docker, tools=("zap",))
    assert entry(doc, "nuclei", "dast")["reason"] == "disabled"
    assert entry(doc, "zap", "dast")["status"] == "ran"


def test_deps_default_docker_is_real_ops():
    from assay.dynamic.docker import DockerOps

    assert Deps().docker is DockerOps


# criterion 33: the validator refuses more than the five literal keys, before any container
@pytest.mark.parametrize(
    ("service", "expect"),
    [
        (
            {"image": "x", "volumes": ["${HOME}/.ssh:/x"]},
            "'bad' uses variable interpolation in volumes",
        ),
        ({"image": "x", "volumes": ["${HOME}:/x"]}, "'bad' uses variable interpolation in volumes"),
        ({"image": "x", "volumes": ["$HOME:/x"]}, "'bad' uses variable interpolation in volumes"),
        (
            {"image": "x", "volumes": ["${V:-data}:/x"]},
            "'bad' uses variable interpolation in volumes",
        ),
        (
            {"image": "x", "volumes": [{"type": "bind", "source": "${HOME}", "target": "/h"}]},
            "'bad' uses variable interpolation in volumes",
        ),
        (
            {"image": "x", "volumes": [{"source": "/etc", "target": "/h"}]},
            "'bad' binds a host path",
        ),
        (
            {"image": "x", "privileged": "${P:-true}"},
            "'bad' uses variable interpolation in privileged",
        ),
        ({"image": "x", "cap_add": ["SYS_ADMIN"]}, "'bad' sets cap_add"),
        ({"image": "x", "devices": ["/dev/mem:/dev/mem"]}, "'bad' sets devices"),
        ({"image": "x", "security_opt": ["seccomp:unconfined"]}, "'bad' sets security_opt"),
        ({"image": "x", "security_opt": ["apparmor:unconfined"]}, "'bad' sets security_opt"),
        ({"image": "x", "security_opt": ["seccomp=unconfined"]}, "'bad' sets security_opt"),
        ({"image": "x", "network_mode": "container:abc"}, "'bad' sets network_mode: container:abc"),
        ({"image": "x", "network_mode": "service:web"}, "'bad' sets network_mode: service:web"),
        ({"image": "x", "network_mode": "bridge"}, "'bad' sets network_mode: bridge"),
        *[
            ({"image": "x", "privileged": v}, "'bad' sets privileged")
            for v in ("yes", "true", "True", "TRUE", "1", "on", "ON", "Yes", 1)
        ],
        ({"image": "x", "volumes_from": ["web"]}, "'bad' sets volumes_from"),
        ({"image": "x", "ipc": "container:abc"}, "'bad' sets ipc: container:abc"),
        ({"image": "x", "ipc": "host"}, "'bad' sets ipc: host"),
        ({"image": "x", "pid": "container:abc"}, "'bad' sets pid: container:abc"),
        ({"image": "x", "userns_mode": "host"}, "'bad' sets userns_mode: host"),
        ({"image": "x", "cgroup": "host"}, "'bad' sets cgroup: host"),
        ({"image": "x", "uts": "host"}, "'bad' sets uts: host"),
        ({"image": "x", "extends": {"file": "/etc/x.yml", "service": "a"}}, "'bad' sets extends"),
    ],
)
def test_stricter_recipe_refusal(recipe_dir: Path, tmp_path: Path, service: dict, expect: str):
    import yaml

    data = yaml.safe_load(COMPOSE)
    data["services"]["bad"] = service
    (recipe_dir / "compose.yaml").write_text(yaml.safe_dump(data))
    docker = FakeDocker()
    doc, result = scan(recipe_dir, tmp_path, docker)
    assert result.code == 2
    assert doc is None
    assert expect in result.err
    assert docker.calls == []


@pytest.mark.parametrize(
    ("volumes", "expect"),
    [
        (
            {"v": {"driver_opts": {"type": "none", "o": "bind", "device": "/etc"}}},
            "'v' sets driver_opts",
        ),
        ({"v": {"driver": "local", "driver_opts": {"device": "/etc"}}}, "'v' sets driver_opts"),
        ({"v": {"driver": "nfs"}}, "'v' sets driver: nfs"),
        ({"v": {"driver_opts": {"device": "${HOME}"}}}, "'v' uses variable interpolation"),
        ({"v": {"external": True}}, "'v' sets external"),
    ],
)
def test_top_level_volume_refusal(recipe_dir: Path, tmp_path: Path, volumes: dict, expect: str):
    import yaml

    data = yaml.safe_load(COMPOSE)
    data["volumes"] = volumes
    data["services"]["web"]["volumes"] = ["v:/v"]
    (recipe_dir / "compose.yaml").write_text(yaml.safe_dump(data))
    docker = FakeDocker()
    doc, result = scan(recipe_dir, tmp_path, docker)
    assert result.code == 2
    assert doc is None
    assert "top-level volume " + expect in result.err
    assert docker.calls == []


@pytest.mark.parametrize(
    "volumes", [{"v": None}, {"v": {}}, {"v": {"driver": "local"}}, {"v": {"labels": {"a": "b"}}}]
)
def test_plain_top_level_volumes_accepted(recipe_dir: Path, tmp_path: Path, volumes: dict):
    import yaml

    data = yaml.safe_load(COMPOSE)
    data["volumes"] = volumes
    data["services"]["web"]["volumes"] = ["v:/v", "/anon", "./data:/d"]
    data["services"]["web"]["privileged"] = False
    data["services"]["web"]["cap_drop"] = ["ALL"]
    (recipe_dir / "compose.yaml").write_text(yaml.safe_dump(data))
    _doc, result = scan(recipe_dir, tmp_path, FakeDocker())
    assert result.code != 2, result.err


# criteria 38, F5: ZAP is bounded by the plan's own limits and by a timeout on the container
def test_zap_gets_its_own_time_limits_and_a_derived_timeout(recipe_dir: Path, tmp_path: Path):
    from assay.dynamic import stage

    def jobs(docker):
        return {j["type"]: j["parameters"] for j in docker.zap_plan["jobs"]}

    docker = FakeDocker()
    scan(recipe_dir, tmp_path, docker)
    assert jobs(docker)["spider"]["maxDuration"] == 1
    assert jobs(docker)["spiderAjax"]["maxDuration"] == 5  # criterion 19: inside the plan's limit
    assert jobs(docker)["passiveScan-wait"]["maxDuration"] == 5
    assert docker.zap_plan["env"]["parameters"]["maxDuration"] == (1 + 5 + 5 + 1) * 60
    assert docker.start_timeout == (1 + 5 + 5 + 1 + stage.ZAP_GRACE_MIN) * 60
    docker = FakeDocker()
    scan(recipe_dir, tmp_path, docker, active=True)
    assert jobs(docker)["spider"]["maxDuration"] == 2
    assert jobs(docker)["activeScan"]["maxScanDurationInMins"] == 20
    assert docker.zap_plan["env"]["parameters"]["maxDuration"] == (2 + 5 + 5 + 20 + 1) * 60
    assert docker.start_timeout == (2 + 5 + 5 + 20 + 1 + stage.ZAP_GRACE_MIN) * 60


def test_zap_timeout_removes_container_and_fails_with_reason(recipe_dir: Path, tmp_path: Path):
    docker = FakeDocker(zap_timeout=True)
    doc, _ = scan(recipe_dir, tmp_path, docker)
    zap = entry(doc, "zap", "dast")
    assert zap["status"] == "failed"
    assert zap["reason"] == "zap timed out after 17 min"
    assert any(c[:3] == ("container", "rm", "-f") for c in docker.calls)
    assert entry(doc, "nuclei", "dast")["status"] == "ran"


def _built_compose(tmp_path: Path, web: dict) -> Path:
    target = tmp_path / "app"
    target.mkdir()
    (target / "compose.yaml").write_text(
        yaml.safe_dump({"services": {"web": web, "db": {"image": "postgres:16"}}})
    )
    (target / "assay.yaml").write_text(ASSAY_YAML)
    return target


@pytest.mark.parametrize(
    "web",
    [{"build": ".", "image": "myapp:dast"}, {"build": "."}],
)
def test_built_service_is_never_pulled_and_trivy_reads_the_local_image(tmp_path: Path, web: dict):
    target = _built_compose(tmp_path, web)
    runner = trivy_with_image()
    docker = FakeDocker()
    scan(target, tmp_path, docker, runner=runner)
    pulled = {c[1] for c in docker.calls if c[0] == "pull"}
    assert "postgres:16" in pulled
    assert not any(p.startswith(("myapp", "assay-")) for p in pulled)
    calls = [c for c in runner.calls if c[:2] == ["trivy", "image"]]
    assert len(calls) == 2
    assert calls[0][-1] == "postgres:16" and "--image-src" not in calls[0]
    local = calls[1]
    assert local[local.index("--image-src") + 1] == "docker"
    # `<project>-web`, the project id is random; never the name the recipe chose
    assert local[-1].startswith("assay-") and local[-1].endswith("-web")


def test_zap_cwe_kept_when_real_and_empty_when_missing():
    from assay.tools import zap

    found = {f.rule_id: f.cwe for f in zap.parse_report(fixture("zap", "rails-baseline.json"))}
    assert found["10021"] == ["CWE-693"]  # cweid "693" (string, as ZAP 2.17 writes it)
    assert found["10027"] == ["CWE-615"]  # cweid 615 (int)
    assert found["10112"] == []  # cweid "-1": ZAP has no CWE for this alert
    assert found["10099"] == []  # no cweid at all


# app-controls S3b fix pass F8: the probes carry the exact criterion-38 reason


def probes_skipped(monkeypatch, recipe_dir: Path, tmp_path: Path, docker: FakeDocker, **kw):
    seen = {}

    def spy(runs, dynamic):
        seen["probes"] = dynamic.probes

    monkeypatch.setattr("assay.scan.merge_probes", spy)
    clock = docker.clock or FakeClock()
    docker.clock = clock
    scan(recipe_dir, tmp_path, docker, clock=clock, **{"tools": ("trivy", "zap", "controls"), **kw})
    return seen["probes"]


def test_docker_down_sets_the_probe_reason_target_not_reachable(
    monkeypatch, recipe_dir: Path, tmp_path: Path
):
    got = probes_skipped(monkeypatch, recipe_dir, tmp_path, FakeDocker(daemon=False))
    assert got is not None and got.skipped == "target not reachable" and got.outcome is None


def test_target_failing_to_start_sets_the_probe_reason(
    monkeypatch, recipe_dir: Path, tmp_path: Path
):
    got = probes_skipped(monkeypatch, recipe_dir, tmp_path, FakeDocker(up_rc=1))
    assert got is not None and got.skipped == "target not reachable"


def test_target_not_ready_sets_the_probe_reason(monkeypatch, recipe_dir: Path, tmp_path: Path):
    clock = FakeClock()
    got = probes_skipped(
        monkeypatch, recipe_dir, tmp_path, FakeDocker(ready_after=10_000, clock=clock)
    )
    assert got is not None and got.skipped == "target not reachable"


def test_no_active_dynamic_tool_sets_no_endpoint_detected(
    monkeypatch, recipe_dir: Path, tmp_path: Path
):
    got = probes_skipped(monkeypatch, recipe_dir, tmp_path, FakeDocker(), tools=("controls",))
    assert got is not None and got.skipped == "no endpoint detected"


def test_a_repository_cannot_turn_the_probes_off_and_the_document_stays_valid(
    monkeypatch, recipe_dir: Path, tmp_path: Path
):
    (recipe_dir / "assay.yaml").write_text(
        (recipe_dir / "assay.yaml").read_text() + "controls:\n  probes: false\n"
    )
    # the ignored key `controls.probes` is a schema value (the scan validates its document)
    got = probes_skipped(monkeypatch, recipe_dir, tmp_path, FakeDocker(daemon=False))
    assert got is not None and got.skipped == "target not reachable"


def test_the_zap_scope_drops_the_default_port_so_found_links_stay_in_scope() -> None:
    from assay.dynamic import zapplan

    assert zapplan.scope_url("http://web:80") == "http://web"
    assert zapplan.scope_url("https://web:443/app") == "https://web/app"
    assert zapplan.scope_url("http://web:3000") == "http://web:3000"
    assert zapplan.scope_url("http://web") == "http://web"
    assert zapplan.scope_url("http://[::1]:80/a?q=1") == "http://[::1]/a?q=1"
    assert zapplan.exclude_paths("http://web:80", ["/x"], authenticated=False) == [
        r"http://web(?:/x).*",
        r"http://web:80(?:/x).*",
    ]  # both forms, so an excluded path is skipped however ZAP writes the URL
    plan = zapplan.build_plan("http://web:80", zapplan.PlanLimits(1, 1, None))
    context = plan["env"]["contexts"][0]
    assert context["urls"] == ["http://web/"]
