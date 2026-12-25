"""cli-runtimes S2 (criteria 4-9, 16, 17, 21, 22): Codex and Cursor for `--fix-guide`, inside the
runtime box. `DockerOps` is replaced by `FakeDocker`, which records every call and plays the part
of the box; no runtime, model or Docker daemon is involved."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from assay.config import HuntConfig, UsageError
from assay.home import assay_home
from assay.hunt import runtime_box
from assay.hunt.run import HuntFlags
from assay.hunt.settings import resolve_hunt
from assay.report.guide import GuideDeps, group_id
from assay.report.run import run_report
from assay.runner import Outcome
from tests.conftest import FakeRunner
from tests.test_report_s1 import finding
from tests.test_report_s3 import Setup, three_groups

TOKEN = "tok-LOGINVALUE-0123456789"
EMAIL = "someone-private@example.org"


INFRA_VERBS = ("network", "volume", "ps", "logs", "image")


def is_infra(args: tuple[str, ...]) -> bool:
    """The calls of the egress proxy, the per-run network, the volumes and the reaper: they are
    recorded apart, so `calls` stays the box's own sequence."""
    return args[0] in INFRA_VERBS or any(a.startswith("assay-rtproxy-") for a in args)


class FakeDocker:
    """Plays the box. `answer` is the content of /io/out.json, or a callable that gets the brief."""

    def __init__(self, answer: Any = None, exec_rc: int = 0, timed_out: bool = False) -> None:
        self.answer, self.exec_rc, self.timed_out = answer, exec_rc, timed_out
        self.calls: list[tuple[str, ...]] = []
        self.infra: list[tuple[str, ...]] = []
        self.proxy_log = "assay-egress-proxy listening\n"
        self.files: dict[str, str] = {}
        self.exec_stderr = ""
        self.daemon, self.image = True, True

    def daemon_ok(self) -> bool:
        return self.daemon

    def image_exists(self, image: str) -> bool:
        return self.image and image == runtime_box.BOX_IMAGE

    def container(self, *args: str, timeout: float = 0) -> Outcome:
        if is_infra(args):
            self.infra.append(args)
            if args[0] == "logs":
                return Outcome(0, "", self.proxy_log)
            if args[0] == "image":
                return Outcome(0, "sha256:" + "ab" * 32 + "\n")
            return Outcome(0)
        self.calls.append(args)
        verb = args[0]
        if verb == "cp" and ":" in args[2] and not args[1].startswith(args[2].split(":")[0]):
            src = Path(args[1])
            root = src if src.name != "." else src.parent
            for f in root.rglob("*"):
                if f.is_file():
                    self.files[f.relative_to(root.parent).as_posix()] = f.read_text()
            return Outcome(0)
        if verb == "cp":  # out of the box
            brief = self.files.get("io/brief.txt", "")
            answer = self.answer(brief) if callable(self.answer) else self.answer
            if answer is None:
                return Outcome(1, "", "no such file")
            Path(args[2]).write_text(answer)
            return Outcome(0)
        if verb == "exec":
            self.exec_command = args[-1]
            return Outcome(
                self.exec_rc if not self.timed_out else 124,
                "",
                self.exec_stderr,
                timed_out=self.timed_out,
            )
        return Outcome(0)

    def verbs(self) -> list[str]:
        return [c[0] for c in self.calls]


def all_ids(brief: str) -> list[str]:
    return re.findall(r"group_id ([0-9a-f]{12})", brief)


def good(brief: str) -> str:
    items = [{"group_id": i, "guide": "1. Fix it.\n\n```\nfixed\n```"} for i in all_ids(brief)]
    return json.dumps({"guides": items})


def block(driver: str = "codex", extra: str = "") -> str:
    return f"hunt:\n  driver: {driver}\n  model: m1\n  max_minutes: 5\n  max_steps: 5\n{extra}"


class Box(Setup):
    def __init__(self, tmp: Path, driver: str = "codex", extra: str = "", login: bool = True):
        # AD-093: a text driver can only come from the global file or a flag, never from the
        # scanned repository's assay.yaml; `extra` (repository fields) stays in the repo file
        super().__init__(tmp, hunt_block=("hunt:\n" + extra) if extra else None)
        self.write_global(block(driver))
        self.home = tmp / "home"
        self.home.mkdir()
        if login:
            sub = ".codex" if driver == "codex" else ".cursor"
            (self.home / sub).mkdir()
            (self.home / sub / "auth.json").write_text(
                json.dumps({"tokens": {"access": TOKEN}, "email": EMAIL, "n": 3})
            )

    @staticmethod
    def write_global(text: str) -> None:
        home = assay_home()
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text(text, encoding="utf-8")

    def deps_for(self, docker: FakeDocker, env: dict[str, str] | None = None) -> GuideDeps:
        return GuideDeps(
            env=env or {},
            which=lambda b: None,  # no host `codex` or `cursor-agent`: they run in the box
            runner=FakeRunner(),
            docker=docker,  # type: ignore[arg-type]
            home=self.home,
            cache_root=self.cache,
        )


def test_c4_codex_runs_in_the_box_with_the_exact_flags(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good)
    code, out, _err, html = s.run(s.deps_for(docker))
    assert code == 0 and "fix guides: 3 generated" in out
    assert docker.verbs() == ["create", "start", "cp", "cp", "exec", "cp", "rm"]
    assert docker.exec_command == (
        "codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check "
        "--ephemeral --ignore-rules "
        "--ignore-user-config -C /work --output-schema /io/schema.json -o /io/out.json "
        "-m m1 -c 'web_search=\"disabled\"' - < /io/brief.txt"
    )
    assert TOKEN in docker.files["home/.codex/auth.json"]  # the login reached the box
    assert "group_id" in docker.files["io/brief.txt"]
    schema = json.loads(docker.files["io/schema.json"])
    assert schema["properties"]["guides"]["items"]["required"] == ["group_id", "guide"]
    assert html.count("Fix it.") >= 1
    assert len(list(s.cache.glob("*.json"))) == 3  # cached
    assert TOKEN not in html


def test_c5_cursor_runs_in_the_box_with_the_prompt_read_inside(tmp_path: Path) -> None:
    s = Box(tmp_path, "cursor")
    s.write(three_groups())
    docker = FakeDocker(lambda brief: json.dumps({"type": "result", "result": good(brief)}))
    code, *_ = s.run(s.deps_for(docker))
    assert code == 0
    assert docker.exec_command == (
        "cursor-agent -p --mode ask --output-format json --sandbox disabled --trust "
        '--workspace /work --model m1 "$(cat /io/brief.txt)" > /io/out.json'
    )
    host_argv = " ".join(" ".join(c) for c in docker.calls if c[0] != "exec")
    assert "group_id" not in host_argv  # the brief is never in a host argv
    assert "group_id" in docker.files["io/brief.txt"]


def test_c6_create_flags_and_no_bind_mount() -> None:
    args = runtime_box.create_args("n")
    joined = " ".join(args)
    for member in (
        "--memory 1g",
        "--pids-limit 256",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--read-only",
        "-v /home/box",
        "-v /work",
        "/tmp:rw",
    ):
        assert member in joined
    assert "--mount" not in args and "--volume" not in args and "--privileged" not in args
    assert not [a for i, a in enumerate(args) if args[i - 1] == "-v" and ":" in a]
    assert args[-1] == runtime_box.BOX_IMAGE and "--network" not in args


@pytest.mark.parametrize("failure", ["ok", "exec_error", "timeout"])
def test_c6_the_box_is_removed_after_success_error_and_timeout(
    tmp_path: Path, failure: str
) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good, exec_rc=3 if failure == "exec_error" else 0)
    docker.timed_out = failure == "timeout"
    s.run(s.deps_for(docker))
    created = [c[2] for c in docker.calls if c[0] == "create"]
    removed = [c for c in docker.calls if c[0] == "rm"]
    assert len(created) == 1 and removed == [("rm", "-f", "-v", created[0])]


def test_c6_api_key_reaches_only_the_box_as_a_file(tmp_path: Path) -> None:
    s = Box(tmp_path, extra="  api_key_env: MY_RUNTIME_KEY\n", login=False)
    s.write(three_groups())
    docker = FakeDocker(good)
    key = "key-VALUE-9876543210"
    # the repository's api_key_env is ignored (AD-092): only the global file or a flag sets it
    flags = HuntFlags()
    out, err = io.StringIO(), io.StringIO()
    (tmp_path / "global").mkdir()
    deps = s.deps_for(docker, {"MY_RUNTIME_KEY": key})
    code = run_report(s.findings_path, None, "en", out, err, fix_guide=flags, guide_deps=deps)
    assert code == 2 and "no login file found" in err.getvalue()
    assert docker.calls == []
    cfg = HuntConfig(driver="codex", model="m", max_minutes=5, max_steps=5, api_key_env="K")
    got = resolve_hunt(cfg, env={"K": key}, task="fix-guide")
    assert got.api_key_env == "K"
    box = runtime_box.RuntimeBox(docker, runtime_box.Redactor([key]))  # type: ignore[arg-type]
    box.run("codex", "m", "b", [], key, 10)
    assert docker.files["io/key"] == key
    assert key not in " ".join(" ".join(c) for c in docker.calls)
    assert 'export CODEX_API_KEY="$(cat /io/key)"' in docker.exec_command


def guides(*items: Any) -> str:
    return json.dumps({"guides": list(items)})


def run_one(tmp_path: Path, answer: Any) -> tuple[Box, FakeDocker, tuple[Any, ...]]:
    s = Box(tmp_path)
    s.write([finding(1, "sast", "high", rule_id="r.one")])
    docker = FakeDocker(answer)
    return s, docker, s.run(s.deps_for(docker))


GID = group_id("sast|r.one")
LONG_STEPS = "\n".join(f"{i}. step" for i in range(1, 7))
LONG_CODE = "1. a\n```\n" + "\n".join(f"l{i}" for i in range(21)) + "\n```"


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        (guides({"group_id": GID, "guide": "1. ok"}), "valid"),
        ("not json at all", "not-json"),
        (json.dumps({"other": []}), "missing-guides"),
        (guides({"group_id": GID, "guide": 5}), "non-string"),
        (guides({"group_id": "ffffffffffff", "guide": "1. ok"}), "unknown-id"),
        (guides({"group_id": GID, "guide": LONG_STEPS}), "six-steps"),
        (guides({"group_id": GID, "guide": LONG_CODE}), "code-21-lines"),
    ],
)
def test_c7_response_validation_table(tmp_path: Path, answer: str, outcome: str) -> None:
    s, docker, (code, out, _err, _html) = run_one(tmp_path, answer)
    if outcome == "valid":
        assert code == 0 and "1 generated" in out
        return
    assert code == 3 and "1 not generated" in out
    if outcome in ("not-json", "missing-guides"):
        # one retry for the batch, then the batch fails
        assert docker.verbs().count("exec") == 2
    else:
        assert docker.verbs().count("exec") == 1  # a bad item is dropped, not retried
    assert list(s.cache.glob("*.json")) == []


def test_c7_the_drop_reason_is_in_the_report_data(tmp_path: Path) -> None:
    _s, _docker, (_code, _out, _err, html) = run_one(
        tmp_path, guides({"group_id": GID, "guide": LONG_STEPS})
    )
    assert "more than 5 steps" in html


def test_c8_login_values_are_masked_everywhere(tmp_path: Path) -> None:
    leaky = guides(
        {"group_id": GID, "guide": f"1. use {TOKEN} and {EMAIL}\n\n<script>alert(1)</script>"}
    )
    s, _docker, (code, out, err, html) = run_one(tmp_path, leaky)
    assert code == 0
    cached = "".join(p.read_text() for p in s.cache.glob("*.json"))
    for text in (html, cached, out, err):
        assert TOKEN not in text and EMAIL not in text
    assert "<script>alert(1)</script>" not in html  # only as text inside the JSON block
    assert "[REDACTED]" in cached


def test_c8_login_is_registered_before_the_box_runs(tmp_path: Path) -> None:
    s = Box(tmp_path)
    (s.home / ".codex" / "auth.json").write_text(json.dumps({"a": {"b": ["long-value-123"]}}))
    from assay.redact import Redactor

    r = Redactor()
    runtime_box.register_login([s.home / ".codex" / "auth.json"], r)
    assert r.values == {"long-value-123"}
    assert runtime_box.string_values({"x": [1, "a", {"y": "b"}], "z": None}) == ["a", "b"]


def test_c9_max_usd_is_refused_and_ceilings_are_required() -> None:
    for driver in ("codex", "cursor"):
        with pytest.raises(UsageError, match=r"max_usd cannot be used"):
            resolve_hunt(
                HuntConfig(driver=driver, model="m", max_minutes=1, max_steps=1, max_usd=1),
                env={},
                task="fix-guide",
            )
        with pytest.raises(UsageError, match="max_minutes"):
            resolve_hunt(
                HuntConfig(driver=driver, model="m", max_steps=1), env={}, task="fix-guide"
            )
        with pytest.raises(UsageError, match="max_steps"):
            resolve_hunt(
                HuntConfig(driver=driver, model="m", max_minutes=1), env={}, task="fix-guide"
            )
        ok = resolve_hunt(
            HuntConfig(driver=driver, model="m", max_minutes=1, max_steps=1),
            env={},
            task="fix-guide",
            which=lambda b: None,
        )
        assert ok.max_usd is None and not ok.is_default


def test_c9_notice_and_ledger_say_the_cost_is_unknown(tmp_path: Path) -> None:
    _s, _docker, (_code, out, err, _html) = run_one(
        tmp_path, guides({"group_id": GID, "guide": "1."})
    )
    assert "billed to the codex plan and is unknown" in err and "requesting 1 group(s)" in err
    assert "ledger: cost: unknown (billed to the codex plan)" in out
    assert "ledger: driver: codex" in out and "cost unknown" in out


def test_c9_timeout_removes_the_box_and_stops(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good, timed_out=True)
    code, out, _err, html = s.run(s.deps_for(docker))
    assert code == 3 and "3 not generated" in out and "time limit reached" in html
    assert docker.verbs().count("rm") == 1


def test_c9_one_step_per_batch_attempt(tmp_path: Path) -> None:
    s = Box(tmp_path, extra="")
    s.write_global(block().replace("max_steps: 5", "max_steps: 1"))
    s.write([finding(i, "sast", "high", rule_id=f"r{i:02d}") for i in range(1, 11)])  # 2 batches
    docker = FakeDocker(good)
    code, out, _err, html = s.run(s.deps_for(docker))
    assert code == 3 and docker.verbs().count("exec") == 1
    assert "8 generated" in out and "2 not generated" in out and "step limit reached" in html


def test_c16_login_locations(tmp_path: Path) -> None:
    home = tmp_path
    assert runtime_box.login_candidates("codex", {}, home) == [home / ".codex" / "auth.json"]
    assert runtime_box.login_candidates("codex", {"CODEX_HOME": "/c"}, home) == [
        Path("/c/auth.json")
    ]
    env = {"CURSOR_CONFIG_DIR": "/cc", "XDG_CONFIG_HOME": "/xdg"}
    assert runtime_box.login_candidates("cursor", env, home) == [
        Path("/cc/auth.json"),
        home / ".cursor" / "auth.json",
        Path("/xdg/cursor/auth.json"),
        home / ".config" / "cursor" / "auth.json",
    ]
    (home / ".config" / "cursor").mkdir(parents=True)
    (home / ".config" / "cursor" / "auth.json").write_text("{}")
    assert runtime_box.login_files("cursor", {}, home) == [
        home / ".config" / "cursor" / "auth.json"
    ]
    assert runtime_box.login_files("codex", {}, home) == []


def test_c16_no_login_and_no_key_exits_2(tmp_path: Path) -> None:
    s = Box(tmp_path, login=False)
    s.write(three_groups())
    docker = FakeDocker(good)
    code, _out, err, html = s.run(s.deps_for(docker))
    assert code == 2 and "no login file found" in err and "api_key_env" in err
    assert "create" not in docker.verbs() and html == ""


@pytest.mark.parametrize("missing", ["daemon", "image"])
def test_c17_missing_docker_or_image_exits_2_with_the_build_command(
    tmp_path: Path, missing: str
) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    docker = FakeDocker(good)
    setattr(docker, missing, False)
    code, _out, err, html = s.run(s.deps_for(docker))
    assert code == 2 and docker.calls == [] and html == ""
    assert ("Docker daemon" in err) if missing == "daemon" else runtime_box.BUILD_COMMAND in err


def test_c21_the_dockerfile_pins_base_and_clis() -> None:
    text = (Path(__file__).parent.parent / "docker" / "runtime-box" / "Dockerfile").read_text()
    assert re.search(r"^FROM node:\S+@sha256:[0-9a-f]{64}$", text, re.MULTILINE)
    # P6: Codex comes from the committed lockfile (`npm ci`), pinned to 0.163.0 with integrity
    assert "npm ci" in text and "npm install" not in text and "CODEX_VERSION" not in text
    box_dir = Path(__file__).parent.parent / "docker" / "runtime-box"
    assert json.loads((box_dir / "package.json").read_text())["dependencies"] == {
        "@openai/codex": "0.163.0"
    }
    lock = json.loads((box_dir / "package-lock.json").read_text())["packages"]
    assert lock["node_modules/@openai/codex"]["version"] == "0.163.0"
    assert all(v["integrity"].startswith("sha512-") for k, v in lock.items() if k)
    assert re.search(r"CURSOR_VERSION=\d{4}\.\d\d\.\d\d-[0-9a-f]+", text)
    assert len(re.findall(r"CURSOR_SHA256_\w+=[0-9a-f]{64}", text)) == 2 and "sha256sum -c" in text
    # nothing of the host is baked in but the two lockfile inputs
    assert re.findall(r"^(?:COPY|ADD) .*$", text, re.MULTILINE) == [
        "COPY package.json package-lock.json /opt/codex/"
    ]


def test_c22_a_secret_printed_by_the_runtime_reaches_nothing(tmp_path: Path) -> None:
    s = Box(tmp_path)
    s.write(three_groups())
    leaky = lambda brief: json.dumps(  # noqa: E731
        {"guides": [{"group_id": i, "guide": f"1. token {TOKEN}"} for i in all_ids(brief)]}
    )
    docker = FakeDocker(leaky)
    docker.exec_stderr = f"debug {TOKEN}"
    code, out, err, html = s.run(s.deps_for(docker))
    everything = html + out + err + "".join(p.read_text() for p in s.cache.glob("*.json"))
    assert code == 0 and TOKEN not in everything
