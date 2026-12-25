"""scan-speed S5: lazy imports keep the CLI start cheap (criteria 29-30)."""

from __future__ import annotations

import subprocess
import sys

import pytest

PROBE = (
    "import sys, runpy\n"
    "sys.argv = ['assay'] + sys.argv[1:]\n"
    "try:\n"
    "    runpy.run_module('assay', run_name='__main__')\n"
    "except SystemExit:\n"
    "    pass\n"
    "heavy = [m for m in ('assay.hunt.run', 'assay.attack.run', 'assay.chat.engine',\n"
    "                     'anthropic', 'openai') if m in sys.modules]\n"
    "print('HEAVY=' + ','.join(heavy))\n"
)


def run_probe(*args: str) -> str:
    done = subprocess.run(
        [sys.executable, "-c", PROBE, *args], capture_output=True, text=True, check=False
    )
    return done.stdout.strip().splitlines()[-1]


def test_c29_help_and_version_import_no_hunt_attack_or_model_sdk():
    for args in (["--version"], ["scan", "--help"], ["--help"]):
        assert run_probe(*args) == "HEAVY=", args


def test_c29_importing_the_cli_does_not_load_the_model_sdks():
    code = "import sys, assay.cli; print([m for m in ('anthropic', 'openai') if m in sys.modules])"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "[]"


@pytest.mark.speed
def test_c29_import_time_of_the_cli_is_at_most_half_a_second():
    code = (
        "import time; start = time.process_time(); import assay.cli; "
        "print(time.process_time() - start)"
    )  # CPU seconds, not the clock: a loaded machine must not fail it
    took = []
    for _ in range(3):
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        took.append(float(done.stdout))
    assert min(took) <= 0.5


def test_c30_no_new_runtime_dependency():
    import tomllib
    from pathlib import Path

    deps = tomllib.loads(Path("pyproject.toml").read_text())["project"]["dependencies"]
    names = {
        d.split(">")[0].split("=")[0].split("<")[0].split("[")[0].strip().lower() for d in deps
    }
    assert not names & {"orjson", "mmap", "ujson", "msgspec"}
