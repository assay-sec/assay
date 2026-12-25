"""ci-ready: the Action's simple inputs (`dast`, `new-only`). The step's bash runs against a fake
`docker`; nothing needs the network, Docker or GitHub."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_pf_s3 import ACTION, run_step, step

SHA = "a" * 40
SOCKET = "-v /var/run/docker.sock:/var/run/docker.sock"
SAME_REPO = {
    "ASSAY_EVENT": "pull_request",
    "ASSAY_REPO": "o/app",
    "ASSAY_HEAD_REPO": "o/app",
    "ASSAY_BASE_SHA": SHA,
    "ASSAY_NEW_ONLY": "true",
}


def scan_argv(tmp_path: Path, env: dict[str, str]) -> tuple[str, str]:
    proc, calls, output = run_step(tmp_path, "scan", env)
    assert proc.returncode == 0 and len(calls) == 1, proc.stdout + proc.stderr
    return calls[0], proc.stdout + output


# -- static by default, dast on request -----------------------------------------------------------


def test_the_default_is_a_static_scan_without_the_docker_socket(tmp_path: Path) -> None:
    argv, _ = scan_argv(tmp_path, {"ASSAY_EVENT": "push"})
    assert "--static-only" in argv and "docker.sock" not in argv


@pytest.mark.parametrize(
    "event", ["push", "merge_group", "schedule", "workflow_dispatch", "release"]
)
def test_dast_starts_the_target_on_a_trusted_event(tmp_path: Path, event: str) -> None:
    argv, _ = scan_argv(tmp_path, {"ASSAY_EVENT": event, "ASSAY_DAST": "true"})
    assert SOCKET in argv and "--trust-repo-recipe" in argv and "--static-only" not in argv


PR_EVENTS = ["pull_request", "pull_request_review", "pull_request_review_comment"]


@pytest.mark.parametrize("event", PR_EVENTS)
def test_dast_runs_on_a_pull_request_of_the_same_repository(tmp_path: Path, event: str) -> None:
    argv, _ = scan_argv(tmp_path, {**SAME_REPO, "ASSAY_EVENT": event, "ASSAY_DAST": "true"})
    assert SOCKET in argv and "--trust-repo-recipe" in argv


@pytest.mark.parametrize(
    "env",
    [
        *({"ASSAY_EVENT": event, "ASSAY_HEAD_REPO": "stranger/app"} for event in PR_EVENTS),
        {"ASSAY_HEAD_REPO": ""},  # a deleted fork
        {"ASSAY_EVENT": "pull_request_target"},
        {"ASSAY_EVENT": "workflow_run"},
        {"ASSAY_EVENT": "issue_comment"},
        {"ASSAY_EVENT": "an_event_of_the_future"},
        {"ASSAY_EVENT": ""},
        {"ASSAY_REPO": "", "ASSAY_HEAD_REPO": ""},
    ],
)
def test_dast_never_starts_code_a_stranger_can_send(tmp_path: Path, env: dict[str, str]) -> None:
    argv, output = scan_argv(tmp_path, {**SAME_REPO, "ASSAY_DAST": "true", **env})
    assert "--static-only" in argv
    assert "docker.sock" not in argv and "--trust-repo-recipe" not in argv
    assert "::notice::dast skipped" in output


def test_dast_without_a_recipe_file_warns(tmp_path: Path) -> None:
    env = {"ASSAY_EVENT": "push", "ASSAY_DAST": "true"}
    assert "::warning::dast is true but there is no assay.yaml" in scan_argv(tmp_path, env)[1]
    (tmp_path / "docker.log").unlink()
    (tmp_path / "ws" / "assay.yaml").write_text("run: {}\n")
    assert "::warning::" not in scan_argv(tmp_path, env)[1]


def test_the_explicit_socket_input_still_works(tmp_path: Path) -> None:
    argv, _ = scan_argv(tmp_path, {"ASSAY_EVENT": "push", "ASSAY_DOCKER_SOCKET": "true"})
    assert SOCKET in argv and "--static-only" not in argv and "--trust-repo-recipe" not in argv


@pytest.mark.parametrize("event", [{}, {"ASSAY_EVENT": "push", "ASSAY_BASE_SHA": ""}])
def test_the_socket_without_the_recipe_warns(tmp_path: Path, event: dict[str, str]) -> None:
    env = {**SAME_REPO, **event, "ASSAY_DOCKER_SOCKET": "true"}
    warning = "::warning::docker-socket is true"
    assert warning in scan_argv(tmp_path, env)[1]
    for more in ({"ASSAY_TRUST_REPO_RECIPE": "true"}, {"ASSAY_DAST": "true"}):
        (tmp_path / "docker.log").unlink()
        assert warning not in scan_argv(tmp_path, {**env, **more})[1]


def test_the_static_notice_is_not_printed_when_the_socket_is_mounted(tmp_path: Path) -> None:
    env = {**SAME_REPO, "ASSAY_HEAD_REPO": "stranger/app", "ASSAY_DAST": "true"}
    argv, output = scan_argv(tmp_path, {**env, "ASSAY_TRUST_REPO_RECIPE": "true"})
    assert SOCKET in argv and "dast skipped" not in output


# -- new-only -------------------------------------------------------------------------------------


def test_a_pull_request_is_compared_with_its_base(tmp_path: Path) -> None:
    argv, output = scan_argv(tmp_path, SAME_REPO)
    assert f"--baseline-ref {SHA} --baseline-out /src/.assay/base/findings.json" in argv
    assert f"base-ref={SHA}\n" in output


@pytest.mark.parametrize(
    "env",
    [{"ASSAY_NEW_ONLY": "false"}, {"ASSAY_BASE_SHA": ""}, {"ASSAY_BASELINE": "b/findings.json"}],
)
def test_no_automatic_base_scan(tmp_path: Path, env: dict[str, str]) -> None:
    argv, _ = scan_argv(tmp_path, {**SAME_REPO, **env})
    assert "--baseline-ref" not in argv


def test_a_committed_base_file_is_removed_before_the_scan(tmp_path: Path) -> None:
    planted = tmp_path / "ws" / ".assay" / "base" / "findings.json"
    planted.parent.mkdir(parents=True)
    planted.write_text("{}")
    _, output = scan_argv(tmp_path, SAME_REPO)
    assert not planted.exists() and "\nbaseline=" not in output


def test_the_runner_user_owns_the_base_folder(tmp_path: Path) -> None:
    """The container is root: a folder it creates could not be emptied by the next use."""
    scan_argv(tmp_path, SAME_REPO)  # the fake docker creates nothing
    assert (tmp_path / "ws" / ".assay" / "base").is_dir()


@pytest.mark.parametrize("link", [".assay", ".assay/base"])
def test_a_linked_base_folder_is_refused(tmp_path: Path, link: str) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    path = tmp_path / "ws" / link
    path.parent.mkdir(parents=True)
    path.symlink_to(outside)
    proc, calls, output = run_step(tmp_path, "scan", SAME_REPO)
    assert proc.returncode == 2 and calls == [] and output == "exit-code=2\n"
    assert list(outside.iterdir()) == []


def test_history_of_every_ref_contradicts_new_only(tmp_path: Path) -> None:
    env = {**SAME_REPO, "ASSAY_HISTORY_REFS": "all"}
    proc, calls, output = run_step(tmp_path, "scan", env)
    assert proc.returncode == 2 and calls == [] and output == "exit-code=2\n"
    assert "history-refs" in proc.stdout and "new-only" in proc.stdout
    argv, _ = scan_argv(tmp_path, {**env, "ASSAY_NEW_ONLY": "false"})
    assert "--baseline-ref" not in argv


def test_inline_comments_need_no_diff_file_when_the_action_knows_the_base(tmp_path: Path) -> None:
    env = {**SAME_REPO, "ASSAY_REVIEW_FILE": "review.json"}
    scan_argv(tmp_path, env)
    (tmp_path / "docker.log").unlink()
    comment = {"ASSAY_REVIEW_FILE": "review.json", "ASSAY_BASE_REF": SHA}
    _, calls, _ = run_step(tmp_path, "comment", comment)
    assert f"--base {SHA} --review-json /src/review.json" in calls[0]


@pytest.mark.parametrize(
    ("name", "env"),
    [
        ("dast", {"ASSAY_DAST": "yes"}),
        ("new-only", {"ASSAY_NEW_ONLY": "1"}),
        ("new-only", {**SAME_REPO, "ASSAY_BASE_SHA": "--x"}),
    ],
)
def test_a_wrong_value_stops_before_the_scan(tmp_path: Path, name: str, env) -> None:
    proc, calls, output = run_step(tmp_path, "scan", env)
    assert proc.returncode == 2 and calls == [] and output == "exit-code=2\n"
    assert f"::error::{name} has an invalid value" in proc.stdout


def test_the_later_steps_use_the_base_of_the_scan_step() -> None:
    for name in ("comment", "check"):
        assert step(name)["env"]["ASSAY_BASELINE"] == "${{ steps.scan.outputs.baseline }}"
    assert "github-token" not in ACTION["inputs"]
