"""hunt-poc-dryrun (AD-461, AD-462): `report_finding` runs the PoC once in the attack box and
refuses a script that fails there; the brief tells a weak model how to send payloads.
Fake box, no model."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from assay.config import HuntConfig
from assay.globalconfig import merge_hunt
from assay.hunt import framing, outcomes, reasons, tasks
from assay.hunt.settings import resolve_hunt
from assay.hunt.taskbrief import build_task_brief
from assay.hunt.tools import DEFAULT_TIMEOUT_S, HuntLog, HuntTools
from assay.redact import Redactor
from tests.test_h2_hunt_replay import args
from tests.test_ht_s1 import doc, finding

NONCE = "a" * 32


class Box:
    """A fake attack box: `box_exec` answers the programmed results in order."""

    def __init__(self, *results: tuple[int, str, str]) -> None:
        self.results = list(results)
        self.calls: list[tuple[str, int]] = []

    def box_exec(self, command: str, timeout_s: int) -> tuple[int, str, str]:
        self.calls.append((command, timeout_s))
        return self.results.pop(0) if self.results else (0, "", "")


def tools_for(
    tmp_path: Path, box: Box, dryrun: bool = True, secret: str | None = None
) -> HuntTools:
    redactor = Redactor()
    if secret:
        redactor.add(secret)
    t = HuntTools(
        box,  # type: ignore[arg-type]
        HuntLog(tmp_path / "hunt", redactor),
        99,
        base_url="http://web:80",
        nonce_gen=lambda: NONCE,
    )
    t.dryrun = dryrun
    return t


def test_a_failing_poc_is_refused_with_framed_output_and_a_code(tmp_path: Path) -> None:
    box = Box((3, "", "curl: (3) URL rejected: Malformed input"))
    t = tools_for(tmp_path, box)
    out = t.report_finding(**args())
    assert out["rejected"] == "poc_failed_in_box" and out["exit_code"] == 3
    assert "exit" in out["rule"] and "--data-urlencode" in out["rule"]
    assert "URL rejected" in out["stderr"] and framing.begin(NONCE, "stderr") in out["stderr"]
    assert framing.begin(NONCE, "stdout") in out["stdout"]
    assert box.calls == [(args()["poc"], DEFAULT_TIMEOUT_S)]
    assert t.candidates == [] and t.steps == 1  # the call counted one step, the dry run none
    assert [(r.code, r.detail) for r in t.rejections] == [("poc_failed_in_box", "exit 3")]


def test_a_timeout_is_refused_too(tmp_path: Path) -> None:
    t = tools_for(tmp_path, Box((124, "", "")))
    assert t.report_finding(**args())["rejected"] == "poc_failed_in_box"


def test_the_fixed_poc_is_accepted_after_the_refusal(tmp_path: Path) -> None:
    t = tools_for(tmp_path, Box((3, "", "bad"), (0, "", "")))
    assert t.report_finding(**args())["rejected"] == "poc_failed_in_box"
    assert "accepted" in t.report_finding(**args())  # not a duplicate: the first was refused
    assert len(t.candidates) == 1


def test_outputs_are_masked(tmp_path: Path) -> None:
    t = tools_for(tmp_path, Box((1, "token=hunter2hunter2", "")), secret="hunter2hunter2")
    out = t.report_finding(**args())
    assert "hunter2hunter2" not in out["stdout"] + out["stderr"]


def test_output_is_capped(tmp_path: Path) -> None:
    t = tools_for(tmp_path, Box((1, "x" * 100_000, "")))
    out = t.report_finding(**args())
    assert len(out["stdout"]) < 21_000


def test_earlier_refusals_never_reach_the_box(tmp_path: Path) -> None:
    box = Box()
    t = tools_for(tmp_path, box)
    t.report_finding(**args(kind="cats"))
    assert t.report_finding(**args())["accepted"]
    assert t.report_finding(**args())["rejected"] == "duplicate"
    assert len(box.calls) == 1  # only the one that passed every other check


def test_dryrun_off_never_touches_the_box(tmp_path: Path) -> None:
    box = Box((3, "", ""))
    t = tools_for(tmp_path, box, dryrun=False)
    assert "accepted" in t.report_finding(**args())
    assert box.calls == []


def test_a_passing_dry_run_is_not_a_finding_state_change(tmp_path: Path) -> None:
    t = tools_for(tmp_path, Box((0, "", "")))
    t.report_finding(**args())
    assert [c.id for c in t.candidates] and t.rejections == []
    assert not hasattr(t.candidates[0], "state") or t.candidates[0].state != "confirmed"


def test_the_code_is_in_the_vocabulary_and_is_refused_not_proven() -> None:
    assert "poc_failed_in_box" in reasons.CODES and len(reasons.CODES) == 10
    assert outcomes.proof_state("poc_failed_in_box") == "refused"
    assert reasons.Reason("poc_failed_in_box").code == "poc_failed_in_box"
    with pytest.raises(ValueError):
        reasons.Reason("poc_failed")


# -- config ------------------------------------------------------------------------------------


def cfg(**over: Any) -> HuntConfig:
    return HuntConfig(
        **{
            "driver": "openai",
            "model": "m",
            "max_minutes": 5,
            "max_steps": 5,
            "base_url": "http://localhost:11434/v1",
            **over,
        }
    )


def test_poc_dryrun_defaults_true_and_global_can_turn_it_off() -> None:
    assert resolve_hunt(cfg(), env={}, which=lambda b: b).poc_dryrun is True
    assert resolve_hunt(cfg(poc_dryrun=False), env={}, which=lambda b: b).poc_dryrun is False


def test_poc_dryrun_from_the_repository_is_ignored_with_a_warning() -> None:
    warned: list[str] = []
    merged = merge_hunt(
        cfg(poc_dryrun=False), cfg(poc_dryrun=True), repo_file="/r/assay.yaml", warn=warned.append
    )
    assert merged.poc_dryrun is True
    assert len(warned) == 1 and "hunt.poc_dryrun" in warned[0] and "/r/assay.yaml" in warned[0]
    only_repo = merge_hunt(cfg(poc_dryrun=False), None, warn=lambda m: None)
    assert only_repo.poc_dryrun is None


# -- the brief ---------------------------------------------------------------------------------


def dast(fid: str, url: str, param: str) -> dict[str, Any]:
    return finding(fid, "dast", location={"method": "GET", "url": url, "param": param}, rule_id="r")


def test_the_brief_shows_urlencode_and_the_seen_parameter_names() -> None:
    d = doc(dast("d" * 16, "http://web/rest/products/search?q=1", "q"))
    task = tasks.Task(
        "T-1", "endpoint", "sqli", "GET", "/rest/products/search", "", "", "h", None, "p"
    )
    text = build_task_brief(d, task, gen=lambda: NONCE)
    assert text is not None
    before, rest = text.split(framing.begin(NONCE, "task_data"))
    inside, after = rest.split(framing.end(NONCE))
    assert "--data-urlencode" in before + after
    assert "known parameters: q" in inside
    assert "known parameters" not in before + after


def test_unsafe_parameter_names_are_not_in_the_brief() -> None:
    d = doc(dast("d" * 16, "http://web/a", "x y\nzzinject"), dast("e" * 16, "http://web/a", "ok"))
    task = tasks.Task("T-1", "endpoint", "sqli", "GET", "/a", "", "", "h", None, "p")
    text = build_task_brief(d, task, gen=lambda: NONCE)
    assert text is not None and "zzinject" not in text and "known parameters: ok" in text


def test_box_exec_description_is_unchanged_across_drivers() -> None:
    from assay.hunt import tools

    assert "urlencode" not in tools.box_exec_description().lower()
