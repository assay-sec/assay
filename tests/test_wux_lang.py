"""web-ux language consistency: every string of the dashboard and its assistant comes from one
table per language (`assay.web.i18n`), English by default and pt-BR with `assay web --lang`."""

from __future__ import annotations

import io
import re
from pathlib import Path

from starlette.testclient import TestClient
from typer.testing import CliRunner

from assay.cli import app
from assay.web.app import STATIC, create_app
from assay.web.deps import WebDeps
from assay.web.i18n import UI, ui_strings
from assay.web.security import Auth, cookie_name
from assay.web.server import run_web
from tests.web_support import ORIGIN, PORT, RUN_B, make_client, make_repo

STATIC_JS = sorted(STATIC.glob("*.js"))
DYNAMIC_PREFIXES = ("who_", "state_", "status_")


def used_keys() -> set[str]:
    keys: set[str] = set()
    for path in STATIC_JS:
        text = path.read_text(encoding="utf-8")
        keys.update(re.findall(r"\bt\('([a-z_0-9]+)'", text))
    return keys


def test_both_languages_have_the_same_keys() -> None:
    assert set(UI["en"]) == set(UI["pt-BR"])
    assert all(UI["en"][k] and UI["pt-BR"][k] for k in UI["en"])
    # the {fields} of a string are the same in both languages
    for key, en in UI["en"].items():
        assert set(re.findall(r"\{(\w+)\}", en)) == set(
            re.findall(r"\{(\w+)\}", UI["pt-BR"][key])
        ), key


def test_every_key_the_page_uses_exists() -> None:
    missing = {k for k in used_keys() if k not in UI["en"] and not k.endswith("_")}
    assert not missing, missing
    for prefix in DYNAMIC_PREFIXES:
        assert any(k.startswith(prefix) for k in UI["en"])


def test_no_hardcoded_portuguese_in_the_scripts() -> None:
    for path in STATIC_JS:
        text = path.read_text(encoding="utf-8")
        # TOO_MANY is the server's error text, matched to be shown from the table instead
        text = "\n".join(x for x in text.splitlines() if "TOO_MANY =" not in x)
        assert not re.search(r"[À-ÿ]", text), path.name


def client_in(tmp_path: Path, lang: str | None) -> TestClient:
    repo = make_repo(tmp_path)
    auth = Auth()
    kwargs = {} if lang is None else {"lang": lang}
    client = TestClient(create_app(repo, PORT, auth, WebDeps(), **kwargs), base_url=ORIGIN)
    client.cookies.set(cookie_name(PORT), auth.exchange(auth.token) or "")
    return client


def test_ui_route_serves_english_by_default_and_pt_br_on_request(tmp_path: Path) -> None:
    default = client_in(tmp_path / "a", None).get("/api/ui").json()
    assert default["lang"] == "en"
    assert default["strings"]["assistant"] == "Assistant"
    pt = client_in(tmp_path / "b", "pt-BR").get("/api/ui").json()
    assert pt["lang"] == "pt-BR" and pt["strings"] == ui_strings("pt-BR")
    assert pt["strings"]["assistant"] == "Assistente"
    anon, _ = make_client(make_repo(tmp_path / "c"), authed=False)
    assert anon.get("/api/ui").status_code == 401
    assert client_in(tmp_path / "d", None).get("/static/i18n.js").status_code == 200


def test_run_view_follows_the_page_language(tmp_path: Path) -> None:
    en = client_in(tmp_path / "a", None).get(f"/api/runs/{RUN_B}").json()["data"]
    pt = client_in(tmp_path / "b", "pt-BR").get(f"/api/runs/{RUN_B}").json()["data"]
    assert en["ui"]["title"] == "Security report"
    assert pt["ui"]["title"] == "Relatório de segurança"


def test_web_lang_flag_and_exit_codes(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    err = io.StringIO()
    assert run_web(str(repo), 0, False, io.StringIO(), err, wait=lambda: None, lang="fr") == 2
    assert "--lang must be one of: en, pt-BR" in err.getvalue()
    done = run_web(
        str(repo), 0, False, io.StringIO(), io.StringIO(), wait=lambda: None, lang="pt-BR"
    )
    assert done == 0
    helped = CliRunner().invoke(app, ["web", "--help"])
    assert "--lang" in helped.output and "en|pt-BR" in helped.output
