"""alert-panel S5: the desktop notification (criterion 46). A fake runner stands in for
`osascript` and `notify-send`: nothing here raises a real notification."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from assay import cli_alerts, doctor
from assay.alerts import notify, refresh
from assay.cli import app
from assay.config import AlertsConfig
from assay.globalconfig import global_config_path
from assay.runner import Outcome
from tests.alerts_support import NOW


class Runner:
    def __init__(self, rc: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.rc = rc

    def __call__(self, argv: Sequence[str], stdin: str | None = None) -> Outcome:
        self.calls.append(list(argv))
        return Outcome(self.rc, "", "")


def made(kind: str, project: str = "shop-0123456789ab", name: str = "secretpkg") -> dict[str, Any]:
    return {"type": kind, "project": project, "name": name, "advisory": "CVE-2026-0001"}


def fire(created: list[dict[str, Any]], enabled: bool = True, platform: str = "darwin") -> Runner:
    runner = Runner()
    notify.maybe_notify(
        created, enabled, platform, lambda b: f"/usr/bin/{b}", runner, lambda _line: None
    )
    return runner


def test_macos_uses_an_argv_list_with_only_integers_from_the_data() -> None:
    runner = fire([made("malware"), made("kev", "blog-ba9876543210"), made("kev")])
    assert runner.calls == [
        [
            "osascript",
            "-e",
            "on run argv",
            "-e",
            'display notification (item 1 of argv) with title "Assay"',
            "-e",
            "end run",
            "--",
            "Assay: 3 new alerts (malware or KEV) in 2 projects",
        ]
    ]
    one = fire([made("malware")]).calls[0][-1]
    assert "1 new alert (malware or KEV) in 1 project" in one and "alerts" not in one


def test_no_package_or_project_name_is_in_the_text() -> None:
    runner = fire([made("malware", name="secretpkg", project="shop-0123456789ab")])
    flat = " ".join(runner.calls[0])
    for word in ("secretpkg", "shop", "0123456789ab", "CVE-2026-0001"):
        assert word not in flat


def test_linux_uses_notify_send_and_skips_silently_without_it() -> None:
    runner = fire([made("kev")], platform="linux")
    assert runner.calls == [
        ["notify-send", "Assay", "Assay: 1 new alert (malware or KEV) in 1 project"]
    ]
    lines: list[str] = []
    skipped = Runner()
    notify.maybe_notify([made("kev")], True, "linux", lambda _b: None, skipped, lines.append)
    assert skipped.calls == [] and lines and "notify-send" in lines[0]


def test_off_by_default_and_for_every_other_type_or_nothing_new() -> None:
    assert AlertsConfig().notify is False
    assert fire([made("malware")], enabled=False).calls == []
    for kind in ("advisory", "epss", "action", "eol"):
        assert fire([made(kind)]).calls == []
    assert fire([]).calls == []


def test_a_failing_notifier_is_logged_and_never_raises() -> None:
    lines: list[str] = []
    notify.maybe_notify([made("kev")], True, "darwin", lambda b: b, Runner(rc=1), lines.append)
    assert lines and "failed" in lines[0]


def test_a_repository_cannot_set_notify(tmp_path: Any, capsys: pytest.CaptureFixture[str]) -> None:
    """The repository's `alerts:` block, `notify: true` included, is ignored with one stderr
    line; the value the alerts command reads stays the global one (default off)."""
    from assay.checkout import Target
    from assay.config import ScanOptions
    from assay.globalconfig import load_global
    from assay.scan import resolve_config

    (tmp_path / "assay.yaml").write_text("alerts:\n  notify: true\n")
    target = Target(source=str(tmp_path), path=tmp_path, is_git=False, commit=None)
    resolve_config(
        ScanOptions(target=str(tmp_path)), target, set(), load_global()
    )  # the scan's own loader path
    err = capsys.readouterr().err
    assert err.count("ignored: alerts in the repository config") == 1
    cfg = load_global()
    assert cfg.alerts is None or cfg.alerts.notify is False
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"alerts": {"notify": False}}))
    resolve_config(ScanOptions(target=str(tmp_path)), target, set(), load_global())
    assert load_global().alerts.notify is False


def test_the_global_config_sets_it() -> None:
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"alerts": {"notify": True}}))
    from assay.globalconfig import load_global

    assert load_global().alerts.notify is True


def _update(
    monkeypatch: pytest.MonkeyPatch, created: list[dict[str, Any]], notify_on: bool
) -> Runner:
    runner = Runner()
    summary = refresh.Summary(created=len(created), created_alerts=created)
    monkeypatch.setattr(cli_alerts.refresh, "run", lambda *a, **k: summary)
    monkeypatch.setattr(cli_alerts, "_now", lambda: NOW)
    monkeypatch.setattr(notify, "default_runner", lambda: runner)
    monkeypatch.setattr(cli_alerts.shutil, "which", lambda name: f"/usr/bin/{name}")
    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"alerts": {"notify": notify_on}}))
    return runner


def test_only_a_scheduled_update_with_notify_on_fires_one_notification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _update(monkeypatch, [made("malware"), made("kev")], True)
    CliRunner().invoke(app, ["alerts", "update"])
    assert runner.calls == []  # an interactive update shows its own output
    result = CliRunner().invoke(app, ["alerts", "update", "--scheduled"])
    assert result.exit_code == 0 and len(runner.calls) == 1
    assert "assay alerts update: exit 0" in result.stderr


def test_a_scheduled_update_logs_exit_3_and_still_notifies_what_it_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = _update(monkeypatch, [made("kev")], True)
    monkeypatch.setattr(
        cli_alerts.refresh,
        "run",
        lambda *a, **k: refresh.Summary(created=1, created_alerts=[made("kev")], failures=["x"]),
    )
    result = CliRunner().invoke(app, ["alerts", "update", "--scheduled"])
    assert result.exit_code == 3 and "exit 3" in result.stderr and len(runner.calls) == 1


def test_off_means_no_call_at_all(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _update(monkeypatch, [made("kev")], False)
    CliRunner().invoke(app, ["alerts", "update", "--scheduled"])
    assert runner.calls == []


def test_doctor_lists_the_alerts_schedule_when_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        doctor,
        "alerts_schedule_status",
        lambda: {
            "installed": True,
            "backend": "launchd",
            "every": "day",
            "at": "08:00",
            "weekday": None,
            "path": "p",
        },
    )
    report = doctor.collect(doctor.DoctorDeps())
    assert report["alerts_schedule"]["at"] == "08:00"
    assert "scheduled day 08:00 (launchd)" in doctor.render_text(report)


def _scheduled(monkeypatch: pytest.MonkeyPatch, runner: Runner) -> Any:
    from tests.test_alerts_cli import serve

    path = global_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"alerts": {"notify": True}}))
    monkeypatch.setattr(notify, "default_runner", lambda: runner)
    monkeypatch.setattr(cli_alerts.shutil, "which", lambda name: f"/usr/bin/{name}")
    return serve


def test_a_second_identical_scheduled_update_does_not_notify_a_reopened_alert_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real `refresh.run` over seeded fixtures and the fake bucket: only what is newly created
    notifies (criterion 46)."""
    from assay.alerts import store
    from tests.alerts_support import KEY_A, REQ, Bucket, register, snapshot

    runner = Runner()
    serve = _scheduled(monkeypatch, runner)
    register(snapshot(KEY_A, [REQ, ["PyPI", "requests-toolbelt-x", "1.0.0", "p", "t"]]))
    serve(monkeypatch, Bucket())
    args = ["alerts", "update", "--source", "osv", "--scheduled", "--force"]
    assert CliRunner().invoke(app, args).exit_code == 0
    assert len(runner.calls) == 1  # the malware alert is new
    assert CliRunner().invoke(app, args).exit_code == 0
    assert len(runner.calls) == 1  # same advisories, nothing new: no second notification
    alerts = store.read_all()[KEY_A]
    mal = next(a for a in alerts if a["type"] == "malware")
    mal.update(state="resolved", resolved_reason="removed", resolved_at="2026-11-01T00:00:00+00:00")
    store.write_all({KEY_A: alerts})
    assert CliRunner().invoke(app, args).exit_code == 0
    assert len(runner.calls) == 2  # it matches again: reopened, so it notifies


def test_the_text_builder_accepts_only_integers() -> None:
    import re

    for bad in ("3", 3.0, None, True, "x"):
        with pytest.raises(TypeError):
            notify.message(bad, 1)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            notify.message(1, bad)  # type: ignore[arg-type]
    text = notify.message(12, 3)
    leftover = re.sub(r"\d+|Assay|new|alerts?|malware|or|KEV|in|projects?|[:()\s]", "", text)
    assert leftover == ""


def test_osascript_gets_the_text_as_a_separate_argv_item_never_inside_the_script() -> None:
    text = notify.message(2, 1)
    argv = notify.argv_for("darwin", text, lambda b: b)
    assert argv is not None and argv[-1] == text and argv[-2] == "--"
    assert all(text not in part for part in argv[:-2])


def test_a_scheduled_update_that_fails_early_still_writes_the_exit_line() -> None:
    """A usage error before the end (here an unknown source) must not skip the log line."""
    result = CliRunner().invoke(app, ["alerts", "update", "--scheduled", "--source", "nope"])
    assert result.exit_code == 2
    assert "assay alerts update: exit 2 (scheduled run, not retried)" in result.stderr
    plain = CliRunner().invoke(app, ["alerts", "update", "--source", "nope"])
    assert plain.exit_code == 2 and "scheduled run" not in plain.stderr
