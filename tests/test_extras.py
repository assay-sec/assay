"""A plain install (no extra) scans, and a command that needs an extra names it and exits 2."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from assay import cli, extras
from assay.config import HuntConfig, Price, UsageError
from assay.hunt.settings import resolve_hunt

BLOCK = """
import sys
class Block:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in {names}:
            raise ModuleNotFoundError(f"No module named {{name!r}}", name=name.partition(".")[0])
sys.meta_path.insert(0, Block())
"""


def plain(code: str) -> subprocess.CompletedProcess[str]:
    script = BLOCK.format(names=set(extras.EXTRA_OF)) + code
    return subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)


def test_a_scan_and_a_hunt_import_without_any_extra() -> None:
    done = plain(
        "import assay.cli, assay.scan, assay.hunt.run, assay.attack.run, assay.chat.engine\n"
        "import assay.supply_chain.triage, assay.report.guide, assay.report.data, assay.cli_chat"
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("command", ["web", "mcp"])
def test_a_command_that_needs_an_extra_names_it(command: str) -> None:
    done = plain(f"from assay.cli import main; main([{command!r}])")
    assert done.returncode == 2 and f'pip install "assay-sec[{command}]"' in done.stderr
    assert "Traceback" not in done.stderr


@pytest.mark.parametrize(
    ("driver", "extra"),
    [("openai", "ai"), ("anthropic", "ai"), ("claude-code", "mcp"), (None, "mcp")],
)
def test_a_driver_without_its_package_is_refused_before_anything_starts(
    monkeypatch: pytest.MonkeyPatch, driver: str | None, extra: str
) -> None:
    monkeypatch.setattr(extras, "find_spec", lambda name: None)
    cfg = HuntConfig(driver=driver, model="m", max_usd=1, max_minutes=1, max_steps=1)
    if extra == "ai":
        cfg.price = Price(input_per_mtok=1, output_per_mtok=1)
    env = {"OPENAI_API_KEY": "k", "ANTHROPIC_API_KEY": "k"}
    with pytest.raises(UsageError, match=rf"assay-sec\[{extra}\]"):
        resolve_hunt(cfg, env=env, which=lambda name: f"/bin/{name}", task="fix-guide")


def test_a_missing_package_is_exit_2_and_any_other_missing_module_is_a_crash(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name, code in (("uvicorn", 2), ("not_ours", 4)):

        def fail(*args: object, _name: str = name, **kwargs: object) -> None:
            raise ModuleNotFoundError(f"No module named {_name!r}", name=_name)

        command = SimpleNamespace(main=fail)
        monkeypatch.setattr(cli.typer.main, "get_command", lambda app, c=command: c)
        with pytest.raises(SystemExit) as stop:
            cli.main(["doctor"])
        assert stop.value.code == code
    assert "assay-sec[web]" in capsys.readouterr().err


def test_the_ai_extra_has_every_package_its_drivers_import() -> None:
    text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text("utf-8")
    named = tomllib.loads(text)["project"]["optional-dependencies"]["ai"]
    assert {n.partition(">")[0] for n in named} >= {"openai", "anthropic", "mcp"}
