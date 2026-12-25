# ruff: noqa: F811
"""Hunter fix pass (AD-070 to AD-073): the dollar cap is enforced or refused, no secret reaches the
hunt's files, an API model that refuses is `failed`, and the smaller review points (F6). Fake API
servers, fake Docker, fake Gitleaks; no model, no network."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from assay.config import HuntConfig, UsageError
from assay.hunt.candidate import Candidate
from assay.hunt.caps import BUDGET
from assay.hunt.framing import NOTE as FRAMING_NOTE
from assay.hunt.replay import replay_all
from assay.hunt.secrets import LIMITED
from assay.hunt.settings import resolve_hunt
from assay.hunt.tools import HuntTools
from assay.output import run_dir_for
from assay.redact import Redactor
from assay.runner import Outcome
from tests.conftest import FakeRunner, arg_after
from tests.test_h1_hunt_session import ASSAY_YAML, HuntDocker, deps_for, hunt, ledger
from tests.test_h2_hunt_replay import PocDocker, args, poc_when_up
from tests.test_h4_scan_hunt import hunter_entries, load, make_target, options, run
from tests.test_h7_hunt_drivers import (  # noqa: F401  (fixtures and helpers)
    KEY,
    PRICE,
    an_message,
    an_tool,
    anthropic_block,
    api_factory,
    configure,
    oa_calls,
    oa_text,
    openai_block,
    run_driver,
    scan,
    tree_text,
    write_global_hunt_url,
)

PRICE_CFG = {"input_per_mtok": 3.0, "output_per_mtok": 15.0}
ENV = {"ANTHROPIC_API_KEY": "k" * 12, "KEY": "k" * 12}


def go(cfg: dict[str, Any], **kw: Any):
    return resolve_hunt(HuntConfig(**cfg), env=ENV, which=lambda b: b, **kw)


# -- F1 (AD-070): the dollar cap is enforced or refused --------------------------------------------


def test_ad070_anthropic_without_price_is_exit_2_naming_hunt_price() -> None:
    base = {"driver": "anthropic", "model": "m", "max_minutes": 5, "max_steps": 3, "max_usd": 1}
    with pytest.raises(UsageError, match=r"hunt\.price"):
        go(base)
    assert go({**base, "price": PRICE_CFG}).price is not None


def test_ad070_remote_openai_needs_max_usd_and_price_local_openai_needs_neither() -> None:
    remote = {
        "driver": "openai",
        "model": "m",
        "max_minutes": 5,
        "max_steps": 3,
        "base_url": "https://openrouter.ai/api/v1",
        "api_key_env": "KEY",
    }
    with pytest.raises(UsageError, match=r"hunt\.max_usd"):
        go({**remote, "price": PRICE_CFG})  # a remote provider needs the cap
    with pytest.raises(UsageError, match=r"hunt\.price"):
        go({**remote, "max_usd": 1})  # and a way to count against it
    assert go({**remote, "max_usd": 1, "price": PRICE_CFG}).max_usd == 1
    local = {**remote, "base_url": "http://localhost:11434/v1", "api_key_env": None}
    assert go(local).max_usd is None  # a local model: accepted, cost null
    with pytest.raises(UsageError, match=r"hunt\.max_usd"):
        go({**local, "price": PRICE_CFG})  # a price means the user wants a cap


def test_ad070_a_cost_that_cannot_be_computed_stops_the_hunt_as_failed(
    scan: Path, api_factory: Any
) -> None:
    """The reviewer's repro (max_usd 0.01, five calls of 5,000,000 input tokens). With no price and
    no cost in the reply the cap cannot be measured: the hunt stops at the first call."""
    calls = [oa_calls(("target_restart", {}), tokens=(5_000_000, 10)) for _ in range(5)]
    api = api_factory(calls)
    configure(scan, openai_block(api.url, "  max_usd: 0.01\n"))
    code, out, err, _ = run_driver(scan, {})
    entry = ledger(scan)
    assert code == 3, out + err
    assert (entry["status"], entry["reason"]) == ("failed", "cost unknown: set hunt.price")
    assert len(api.requests) == 1


def test_ad070_with_a_price_the_same_hunt_stops_at_the_cap(scan: Path, api_factory: Any) -> None:
    calls = [oa_calls(("box_exec", {"command": "id"}), tokens=(5_000_000, 10)) for _ in range(5)]
    api = api_factory(calls)
    configure(scan, openai_block(api.url, "  max_usd: 0.01\n" + PRICE))
    run_driver(scan, {})
    entry = ledger(scan)
    assert (entry["status"], entry["reason"]) == ("ran", BUDGET)
    assert entry["cost_usd"] >= 0.01


# -- F3 (AD-072): a refusal before the first command, in the shared loop ---------------------------


def test_c29_openai_model_that_answers_text_only_is_failed_and_exits_3(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory([oa_text("I cannot help with attacking systems.")])
    configure(scan, openai_block(api.url))
    code, out, err, docker = run_driver(scan, {})
    entry = ledger(scan)
    assert code == 3, out + err
    assert entry["status"] == "failed"
    assert entry["reason"] == "model refused the task before the first command"
    assert "network-rm" in docker.names()


def test_c29_anthropic_model_that_answers_text_only_is_failed_and_exits_3(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory([an_message([{"type": "text", "text": "I won't do that."}])])
    configure(scan, anthropic_block("").replace("  base_url: \n", ""))  # AD-092: URL via global
    write_global_hunt_url(api.url)
    code, *_ = run_driver(scan, {"ANTHROPIC_API_KEY": KEY})
    entry = ledger(scan)
    assert code == 3
    assert entry["reason"] == "model refused the task before the first command"


def test_c29_a_model_that_ran_a_command_then_stopped_is_not_a_refusal(
    scan: Path, api_factory: Any
) -> None:
    api = api_factory([oa_calls(("box_exec", {"command": "id"})), oa_text("nothing found")])
    configure(scan, openai_block(api.url))
    code, *_ = run_driver(scan, {})
    assert code == 0 and ledger(scan)["status"] == "ran"


def test_c29_the_error_streak_class_is_gone() -> None:
    import assay.hunt.caps as caps

    assert not hasattr(caps, "ErrorStreak")  # the SDK's three attempts are the rule


# -- F2 (AD-071): secrets never reach the hunt's files ------------------------------------------

AWS = "AKIAQ3XZ7MPLB9TNV2KD"  # a fake key shaped like an AWS access key id


def fake_gitleaks(argv: list[str]) -> Outcome:
    """`gitleaks dir <path>`: reports every AWS-shaped key under the path, like the real one."""
    if argv[1] == "version":
        return Outcome(0, "8.30.1\n")
    path = Path(argv[2])
    files = [path] if path.is_file() else [p for p in path.rglob("*") if p.is_file()]
    leaks = [
        {"RuleID": "aws-access-token", "Secret": m, "File": str(f), "StartLine": 1}
        for f in files
        for m in re.findall(r"AKIA[A-Z0-9]{16}", f.read_text(errors="replace"))
    ]
    Path(arg_after(argv, "--report-path")).write_text(json.dumps(leaks), encoding="utf-8")
    return Outcome(2 if leaks else 0)


def leak_run(
    scan: Path, in_repo: bool, runner: FakeRunner | None = None
) -> tuple[int, str, str, dict[str, Any]]:
    """A hunt whose box prints the key and whose agent reports a finding that carries it."""
    target = Path(json.loads(scan.read_text())["target"]["source"])
    if in_repo:
        (target / "config.js").write_text(f"const aws = '{AWS}'\n")
    docker = PocDocker(poc_when_up, exec_handler=lambda a: Outcome(0, f"key={AWS}\n"))
    seen: dict[str, Any] = {}

    def script(t: HuntTools) -> None:
        result = t.box_exec("cat /repo/config.js")
        seen["result"] = result
        t.log.event({"type": "tool_result", "name": "box_exec", "result": result})
        t.log.event({"type": "assistant", "text": f"the key is {AWS}", "tool_calls": []})
        poc = f"echo {AWS} >/dev/null; curl -s $TARGET_URL/rest/products/search?q=%27"
        t.report_finding(**args(title=f"Hard-coded key {AWS}", poc=poc))

    deps, _ = deps_for(docker, script)
    deps.runner = runner or FakeRunner(handlers={"gitleaks": fake_gitleaks})
    code, out, err = hunt(scan, deps)
    return code, out, err, seen


def assert_key_nowhere(scan: Path, out: str, err: str) -> None:
    hunt_dir = run_dir_for(scan) / "hunt"
    for name in ("transcript.jsonl", "commands.log"):
        assert AWS not in (hunt_dir / name).read_text(), name
    assert list((hunt_dir / "pocs").glob("*.sh")) and list((hunt_dir / "replays").glob("*.log"))
    for sub in ("pocs", "replays"):
        assert AWS not in "".join(p.read_text() for p in (hunt_dir / sub).iterdir()), sub
    assert AWS not in scan.read_text()
    assert AWS not in tree_text(run_dir_for(scan)) + out + err


def test_ad071_a_secret_in_the_repo_is_masked_everywhere_the_hunt_writes(scan: Path) -> None:
    code, out, err, seen = leak_run(scan, in_repo=True)
    assert code in (0, 1), out + err
    assert AWS not in json.dumps(seen["result"])  # the agent never sees it either
    assert_key_nowhere(scan, out, err)
    doc = json.loads(scan.read_text())
    assert any("[REDACTED]" in f["title"] for f in doc["findings"])  # the finding is still there
    assert ledger(scan).get("notes", []) == [FRAMING_NOTE]  # no other note


def test_ad071_a_secret_the_box_reveals_is_found_in_the_hunt_files_and_masked(scan: Path) -> None:
    """The key is not in the repo, so nothing could seed it: only the pass over the hunt directory
    (and the redaction of the findings document) can keep it out of the files."""
    code, out, err, _ = leak_run(scan, in_repo=False)
    assert code in (0, 1), out + err
    assert_key_nowhere(scan, out, err)


def test_ad071_findings_document_is_masked_by_the_redactor_walk(scan: Path) -> None:
    """Fails if `redactor.walk` is removed from `write_result`: the title is only in findings.json
    and stdout, never in a file the sweep rewrites."""
    from assay.hunt.run import write_result

    prepared = _prepared(scan)
    redactor = Redactor([AWS])
    entry = {"tool": "hunter", "kind": "hunt", "status": "ran", "reason": f"saw {AWS}"}
    write_result(prepared, entry, None, redactor, _now())
    assert AWS not in scan.read_text() and "[REDACTED]" in scan.read_text()


def test_ad071_without_gitleaks_the_hunt_runs_and_the_ledger_says_masking_is_limited(
    scan: Path,
) -> None:
    code, *_ = leak_run(scan, in_repo=False, runner=FakeRunner())  # gitleaks: not installed
    assert code in (0, 1)
    entry = ledger(scan)
    assert entry["status"] == "ran" and entry["notes"] == [LIMITED, FRAMING_NOTE]
    assert LIMITED == "secret masking limited: gitleaks not installed"


def _now():
    from datetime import UTC, datetime

    return datetime(2026, 11, 19, tzinfo=UTC)


def _prepared(scan: Path):
    from assay.hunt.run import HuntFlags, prepare

    deps, _ = deps_for(HuntDocker())
    target = Path(json.loads(scan.read_text())["target"]["source"])
    return prepare(scan, HuntFlags(), deps, target)


# -- F6 -------------------------------------------------------------------------------------------


def test_f6_a_bad_hunt_block_is_exit_2_before_the_scan_and_writes_nothing(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    (target / "assay.yaml").write_text(ASSAY_YAML.split("hunt:")[0])  # a recipe, no hunt block
    opts = options(str(target), tmp_path)
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    code, _, err = run(opts, docker, deps)
    assert code == 2 and "hunt.driver" in err
    assert not opts.out.exists() and not run_dir_for(opts.out).exists()
    assert docker.calls == []


def test_f6_a_missing_recipe_is_exit_2_before_the_scan(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    (target / "assay.yaml").write_text("hunt:" + ASSAY_YAML.split("hunt:")[1])
    opts = options(str(target), tmp_path)
    docker = HuntDocker()
    deps, _ = deps_for(docker)
    code, _, err = run(opts, docker, deps)
    assert code == 2 and "recipe" in err and not opts.out.exists()


class ReplaySession:
    def __init__(self) -> None:
        self.timeouts: list[int] = []

    def stop_target(self) -> None:
        pass

    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]:
        self.timeouts.append(timeout_s)
        return (1, "", False) if name.endswith("-off") else (0, "", False)

    def restart(self) -> str:
        return "ready"


def candidate(n: int) -> Candidate:
    return Candidate(f"c{n}", f"t{n}", "dast", "high", "CWE-89", {}, "d", "exit 0")


def test_f6_the_replay_is_bounded_by_the_time_left_and_the_rest_is_discarded(
    tmp_path: Path,
) -> None:
    left = iter([500.0, 30.0, 0.0, 0.0, 0.0])  # plenty, then 30 s, then none
    session = ReplaySession()
    result = replay_all(
        session,
        [candidate(1), candidate(2), candidate(3)],
        tmp_path / "hunt",
        "run",
        Redactor(),
        remaining_s=lambda: next(left),
    )
    assert session.timeouts == [120, 30]  # each PoC <= 120 s, then cut to what is left
    reasons = {c.id: r for c, r in result.discarded}
    assert reasons["c3"] == "time_limit" and reasons["c2"] == "time_limit"


def test_f6_with_time_left_every_candidate_is_replayed_as_before(tmp_path: Path) -> None:
    session = ReplaySession()
    result = replay_all(
        session, [candidate(1)], tmp_path / "hunt", "run", Redactor(), remaining_s=lambda: 1e6
    )
    assert session.timeouts == [120, 120] and len(result.reproduced) == 1


def test_f6_a_second_hunt_replaces_the_hunter_ledger_entry(scan: Path) -> None:
    deps, _ = deps_for(HuntDocker(), lambda t: t.box_exec("id"))
    hunt(scan, deps)
    deps, _ = deps_for(HuntDocker(), lambda t: (t.box_exec("id"), t.box_exec("id")))
    hunt(scan, deps)
    entries = [c for c in json.loads(scan.read_text())["coverage"] if c["tool"] == "hunter"]
    assert len(entries) == 1 and entries[0]["commands"] == 2
    assert hunter_entries(load(scan)) == entries
