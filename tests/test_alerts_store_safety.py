"""PR 99 fix pass, F2 and F3: `alerts.json` is never overwritten when it cannot be read, and a
dismiss that lands during an update is not lost."""

from __future__ import annotations

import json
import stat
import threading
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.alerts import match, refresh, registry, store
from assay.cli import app
from tests.alerts_support import KEY_A, REQ, Bucket, register, snapshot
from tests.test_alerts_cli import listing, serve, update

CLI = CliRunner()


def _first_id() -> str:
    return listing()["alerts"][0]["id"]


def _backups(key: str) -> list[Any]:
    return sorted(registry.project_dir(key).glob("alerts.json.corrupt-*"))


def test_f2_corrupt_file_is_moved_aside_not_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    alert_id = _first_id()
    assert CLI.invoke(app, ["alerts", "dismiss", alert_id]).exit_code == 0
    path = registry.project_dir(KEY_A) / "alerts.json"
    path.write_text("{bad json", encoding="utf-8")
    serve(monkeypatch, Bucket())
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0, result.output
    (backup,) = _backups(KEY_A)
    assert backup.read_text(encoding="utf-8") == "{bad json"
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert backup.name in result.output and "alerts.json" in result.output
    assert path.is_file()  # rebuilt from the data, after the backup existed


def test_f2_non_list_alerts_value_is_also_quarantined(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    path = registry.project_dir(KEY_A) / "alerts.json"
    path.write_text(json.dumps({"v": 1, "alerts": "nope"}), encoding="utf-8")
    serve(monkeypatch, Bucket())
    assert CLI.invoke(app, ["alerts", "update", "--source", "osv"]).exit_code == 0
    assert len(_backups(KEY_A)) == 1


def test_f2_one_malformed_entry_goes_to_the_rejected_sidecar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    path = registry.project_dir(KEY_A) / "alerts.json"
    body = json.loads(path.read_text())
    body["alerts"].append({"id": "zzz", "state": "new"})
    path.write_text(json.dumps(body), encoding="utf-8")
    serve(monkeypatch, Bucket())
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0 and "alerts.json.rejected" in result.output
    side = json.loads((registry.project_dir(KEY_A) / "alerts.json.rejected").read_text())
    assert side["rejected"] == [{"id": "zzz", "state": "new"}]
    assert (
        stat.S_IMODE((registry.project_dir(KEY_A) / "alerts.json.rejected").stat().st_mode) == 0o600
    )
    assert not _backups(KEY_A)
    assert all(a["id"] != "zzz" for a in store.read(KEY_A))


def test_f2_a_dismiss_keeps_a_malformed_entry_aside(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    alert_id = _first_id()
    path = registry.project_dir(KEY_A) / "alerts.json"
    body = json.loads(path.read_text())
    body["alerts"].append({"junk": 1})
    path.write_text(json.dumps(body), encoding="utf-8")
    assert CLI.invoke(app, ["alerts", "dismiss", alert_id]).exit_code == 0
    side = json.loads((registry.project_dir(KEY_A) / "alerts.json.rejected").read_text())
    assert {"junk": 1} in side["rejected"]


def test_f3_a_dismiss_during_an_update_is_not_lost(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    alert_id = _first_id()
    real = match.evaluate
    outcome: dict[str, Any] = {}

    def dismiss() -> None:
        outcome["alert"] = store.set_state(alert_id, "dismissed", match.parse_ts("2026-11-23"))

    def slow_evaluate(*args: Any, **kwargs: Any) -> Any:
        thread = threading.Thread(target=dismiss)
        thread.start()
        thread.join(0.4)  # blocked on the registry lock while the update holds it
        outcome["blocked"] = thread.is_alive()
        outcome["thread"] = thread
        return real(*args, **kwargs)

    monkeypatch.setattr(refresh.match, "evaluate", slow_evaluate)
    serve(monkeypatch, Bucket())
    assert CLI.invoke(app, ["alerts", "update", "--source", "osv"]).exit_code == 0
    outcome["thread"].join(10)
    assert outcome["blocked"] is True
    state = next(a for a in store.read(KEY_A) if a["id"] == alert_id)["state"]
    assert state == "dismissed"


def _with_bad_entry(junk: dict[str, Any]) -> Any:
    path = registry.project_dir(KEY_A) / "alerts.json"
    body = json.loads(path.read_text())
    body["alerts"].append(junk)
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def test_r2_damaged_rejected_sidecar_is_moved_aside_not_overwritten(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    side = registry.project_dir(KEY_A) / "alerts.json.rejected"
    side.write_text("{damaged", encoding="utf-8")
    _with_bad_entry({"junk": 2})
    serve(monkeypatch, Bucket())
    result = CLI.invoke(app, ["alerts", "update", "--source", "osv"])
    assert result.exit_code == 0, result.output
    (kept,) = sorted(registry.project_dir(KEY_A).glob("alerts.json.rejected.corrupt-*"))
    assert kept.read_text() == "{damaged" and stat.S_IMODE(kept.stat().st_mode) == 0o600
    assert json.loads(side.read_text())["rejected"] == [{"junk": 2}]
    assert "alerts.json.rejected.corrupt-" in result.output


def test_r2_valid_previous_rejected_entries_are_appended(monkeypatch: pytest.MonkeyPatch) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    side = registry.project_dir(KEY_A) / "alerts.json.rejected"
    side.write_text(json.dumps({"v": 1, "rejected": [{"old": 1}]}), encoding="utf-8")
    _with_bad_entry({"junk": 3})
    serve(monkeypatch, Bucket())
    assert CLI.invoke(app, ["alerts", "update", "--source", "osv"]).exit_code == 0
    assert json.loads(side.read_text())["rejected"] == [{"old": 1}, {"junk": 3}]


def test_r2_a_full_disk_on_the_sidecar_is_one_line_and_alerts_json_stays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    register(snapshot(KEY_A, [REQ]))
    update(monkeypatch)
    path = _with_bad_entry({"junk": 4})
    before = path.read_text()

    def boom(target: Any, text: str) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store, "write_private", boom)
    notes: list[str] = []
    with pytest.raises(store.UsageError) as err:
        store.read_for_write(KEY_A, notes)
    assert "\n" not in str(err.value) and "alerts.json.rejected" in str(err.value)
    assert path.read_text() == before
