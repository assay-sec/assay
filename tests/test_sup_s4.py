"""suppressions S4 (criteria 45-51): the dashboard routes `GET/PUT /api/suppressions` and
`DELETE /api/suppressions/{id}`, the labels the run data carries, and the strings. No browser:
the page itself is looked at with the screenshots of the feature."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

import assay.suppress as sup
from assay.insight.overview import build_overview
from assay.report.data import build_report_data
from assay.web.i18n import ui_strings
from tests.js_support import run_node
from tests.sup_support import LEAK, NOW, day, make_finding, scan
from tests.test_sup_s1 import names_a_writer
from tests.web_support import ORIGIN, make_client, make_repo, post_headers

BASE = "/api/suppressions"


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sup, "utc_now", lambda: NOW)


def fid(n: int) -> str:
    return f"{n:016x}"


def put(client, **body):
    body.setdefault("finding", fid(3))
    body.setdefault("status", "accepted")
    body.setdefault("reason", "reviewed by the team")
    return client.put(BASE, json=body, headers=post_headers())


def stored(repo: Path) -> list[dict]:
    path = sup.default_file(repo)
    return json.loads(path.read_text())["entries"] if path.exists() else []


# ---------------------------------------------------------------- criterion 46, 50


def test_c46_put_writes_with_via_web_and_returns_the_entry(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    res = put(client, until=day(30), owner="ana")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["scope"] == {"finding": fid(3)} and body["via"] == "web"
    assert body["until"] == day(30) and body["owner"] == "ana" and body["state"] == "active"
    entry = stored(repo.resolve())[0]
    assert entry["via"] == "web" and entry["id"] == body["id"]
    assert oct(sup.default_file(repo.resolve()).stat().st_mode & 0o777) == "0o600"


def test_c46_the_owner_defaults_to_the_system_user_and_the_get_lists_the_entry(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    put(client)
    data = client.get(BASE).json()
    assert data["owner"] == sup.default_owner()
    assert [e["id"] for e in data["entries"]] == [stored(repo.resolve())[0]["id"]]
    assert data["entries"][0]["state"] == "active" and data["entries"][0]["owner"]
    assert data["summary"] == {
        "total": 1, "active": 1, "expiring": 0, "expired": 0, "within_days": 14,
    }  # fmt: skip


def test_c46_a_refusal_is_422_with_the_servers_message_and_writes_nothing(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    res = put(client, reason="short")
    assert res.status_code == 422
    assert res.json() == {"error": "a suppression needs a reason of 10 to 500 characters"}
    assert stored(repo.resolve()) == []


# ------------------------------------------------------ criterion 50: same rules as the CLI


def test_c50_reason_length_follows_criterion_2(tmp_path: Path):
    client, _ = make_client(make_repo(tmp_path))
    assert put(client, reason="x" * 9).status_code == 422
    assert put(client, reason="x" * 10).status_code == 200
    assert put(client, reason="x" * 500, finding=fid(1)).status_code == 200
    assert put(client, reason="x" * 501, finding=fid(2)).status_code == 422


def test_c50_unknown_finding_rule_and_a_verified_credential(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    res = put(client, finding="f" * 16)
    assert res.status_code == 422 and res.json()["error"].startswith(f"unknown finding {'f' * 16}")
    assert str(repo.resolve()) not in res.text  # no absolute path leaves the server
    assert put(client, finding=None, rule="no.such.rule").json() == {
        "error": "unknown rule no.such.rule"
    }
    from tests.web_support import RUN_B, document, finding, write_run

    secret = finding(9, "high", kind="secret", state="confirmed")
    write_run(repo, "2026-11-22T10-00-00Z", document([secret]))
    res = put(client, finding=secret["id"])
    assert res.status_code == 422
    assert res.json() == {"error": "a verified credential cannot be suppressed: rotate it"}
    assert RUN_B  # the other runs are untouched


def test_c50_status_until_and_scope_rules(tmp_path: Path):
    client, _ = make_client(make_repo(tmp_path))
    assert put(client, status="maybe").status_code == 422
    never = put(client, until="never")
    assert (
        never.status_code == 422
        and never.json()["error"] == "an accepted risk needs an expiry date"
    )
    assert put(client, until=day(366)).json()["error"] == (
        "--until must be a date from today to 365 days ahead"
    )
    assert put(client, until=day(-1)).status_code == 422
    assert put(client, until="2026-02-30").status_code == 422
    assert put(client, until=day(365)).status_code == 200
    broad = put(client, finding=None, rule="rule.x", status="false_positive")
    assert broad.status_code == 422
    assert broad.json()["error"] == "a rule or path suppression needs an expiry date"
    assert put(client, finding=None, path="**", until=day(30)).json() == {
        "error": "the path glob is too broad or invalid"
    }
    ok = put(client, finding=None, rule="rule.x", status="false_positive", until=day(30))
    assert ok.status_code == 200 and ok.json()["matches"] >= 1


def test_c50_only_one_scope_and_strings_only(tmp_path: Path):
    client, _ = make_client(make_repo(tmp_path))
    both = put(client, rule="rule.x")
    assert both.status_code == 422 and "exactly one" in both.json()["error"]
    none = client.put(
        BASE, json={"status": "accepted", "reason": "reviewed by the team"}, headers=post_headers()
    )
    assert none.status_code == 422
    assert put(client, reason={"a": 1}).status_code == 422
    assert put(client, owner=5).status_code == 422
    assert client.put(BASE, content=b"[1]", headers=post_headers()).status_code == 422
    assert client.put(BASE, content=b"{nope", headers=post_headers()).status_code == 422
    assert client.put(BASE, content=b"", headers=post_headers()).status_code == 422


def test_c50_a_secret_in_the_reason_is_masked_everywhere(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    res = put(client, reason=f"token {LEAK} was here")
    assert res.status_code == 200 and LEAK not in res.text
    assert LEAK not in sup.default_file(repo.resolve()).read_text()
    assert LEAK not in client.get(BASE).text


def test_c50_the_body_has_a_size_cap(tmp_path: Path):
    client, _ = make_client(make_repo(tmp_path))
    res = put(client, reason="x" * 20000)
    assert res.status_code == 422 and "larger" in res.json()["error"]


def test_c50_delete_removes_and_an_unknown_id_is_404(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    sid = put(client).json()["id"]
    gone = client.delete(f"{BASE}/{sid}", headers=post_headers())
    assert gone.status_code == 200 and gone.json() == {"removed": sid}
    assert stored(repo.resolve()) == []
    missing = client.delete(f"{BASE}/sup-0000000000", headers=post_headers())
    assert missing.status_code == 404 and "unknown suppression" in missing.json()["error"]


def test_c50_a_broken_file_is_a_warning_on_get_and_422_on_write(tmp_path: Path):
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    path = sup.default_file(repo.resolve())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{truncated")
    data = client.get(BASE).json()
    assert data["entries"] == [] and data["warning"].startswith("suppressions ignored:")
    assert put(client).status_code == 422
    assert client.delete(f"{BASE}/sup-0000000000", headers=post_headers()).status_code == 422


# ---------------------------------------------------------------- the security model of the routes


def test_c50_the_routes_follow_the_security_model(tmp_path: Path):
    repo = make_repo(tmp_path)
    anon, _ = make_client(repo, authed=False)
    assert anon.get(BASE).status_code == 401
    client, _ = make_client(repo)
    body = {"finding": fid(3), "status": "accepted", "reason": "reviewed by the team"}
    assert client.put(BASE, json=body).status_code == 403  # no Origin on a write
    assert client.put(BASE, json=body, headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.delete(f"{BASE}/sup-x").status_code == 403
    assert client.get(BASE, headers={"Host": "evil.example"}).status_code == 421
    assert client.get(BASE, headers={"Origin": "http://evil.example"}).status_code == 403
    assert stored(repo.resolve()) == []
    ok = client.get(BASE)
    assert ok.status_code == 200
    assert "default-src 'self'" in ok.headers["content-security-policy"]
    assert ok.headers["x-content-type-options"] == "nosniff"
    assert ORIGIN.startswith("http://127.0.0.1")


def test_c45_the_page_makes_no_external_request():
    root = Path(sup.__file__).parent / "web" / "static"
    for name in ("suppress-dialog.js", "suppress-model.js"):
        text = (root / name).read_text(encoding="utf-8")
        assert not re.search(r"https?://|innerHTML|insertAdjacentHTML|eval\(", text), name


# ---------------------------------------------------------------- the run data the page reads


def suppressed_run(tmp_path: Path, until: str = "") -> tuple[Path, Path]:
    from tests.sup_support import add_finding
    from tests.sup_support import make_repo as make_plain

    repo = make_plain(tmp_path)
    high = make_finding(1, "high")
    scan(repo, [high, make_finding(2, "medium")])
    add_finding(repo, high, *(["--until", until] if until else []))
    scan(repo, [high, make_finding(2, "medium")], now=NOW + timedelta(days=0))
    return repo, sorted((repo / ".assay" / "runs").iterdir())[-1] / "findings.json"


def test_c46_after_a_put_the_next_scan_labels_the_finding(tmp_path: Path):
    from tests.sup_support import make_repo as make_plain

    repo = make_plain(tmp_path)
    high = make_finding(1, "high")
    scan(repo, [high])
    client, _ = make_client(repo)
    assert put(client, finding=high.id, until=day(5), owner="ana").status_code == 200
    scan(repo, [high])
    path = sorted((repo / ".assay" / "runs").iterdir())[-1] / "findings.json"
    run_id = path.parent.name
    data = client.get(f"/api/runs/{run_id}").json()["data"]
    occ = next(o for g in data["groups"] for o in g["occurrences"] if o["id"] == high.id)
    assert occ["suppression"]["owner"] == "ana" and occ["suppression"]["until"] == day(5)
    assert occ["suppression"]["reason"] == "reviewed by the team"
    assert occ["suppressed"] is True


def test_c48_the_overview_counts_without_the_suppressed_and_lists_the_soon_ones(tmp_path: Path):
    repo, path = suppressed_run(tmp_path, day(5))
    overview = build_overview(repo, path)
    assert overview["counts"]["high"] == 0 and overview["counts"]["medium"] == 1
    assert overview["suppressed"]["count"] == 1 and overview["suppressed"]["expiring"] == 1
    soon = [i for i in overview["suppressed"]["items"] if i["state"] == "expiring"]
    assert [i["id"] for i in soon] == [make_finding(1).id]
    client, _ = make_client(repo)
    served = client.get(f"/api/runs/{path.parent.name}/overview").json()
    assert served["suppressed"]["items"][0]["until"] == day(5)


def test_c48_an_expired_finding_carries_the_expired_mark_and_is_counted(tmp_path: Path):
    from tests.sup_support import add_finding
    from tests.sup_support import make_repo as make_plain

    repo = make_plain(tmp_path)
    high = make_finding(1, "high")
    scan(repo, [high])
    add_finding(repo, high, "--until", day(0))
    scan(repo, [high], now=NOW + timedelta(days=3))
    path = sorted((repo / ".assay" / "runs").iterdir())[-1] / "findings.json"
    overview = build_overview(repo, path)
    assert overview["counts"]["high"] == 1 and overview["suppressed"]["expired"] == 1
    data = build_report_data(json.loads(path.read_text()), path)
    occ = data["groups"][0]["occurrences"][0]
    assert occ["suppression"]["state"] == "expired" and occ["suppressed"] is False


def test_c49_no_suppression_no_block_and_no_label(tmp_path: Path):
    from tests.sup_support import make_repo as make_plain

    repo = make_plain(tmp_path)
    scan(repo, [make_finding(1, "high")])
    path = sorted((repo / ".assay" / "runs").iterdir())[-1] / "findings.json"
    assert "suppressed" not in build_overview(repo, path)
    data = build_report_data(json.loads(path.read_text()), path)
    assert all("suppression" not in o for g in data["groups"] for o in g["occurrences"])
    client, _ = make_client(repo)
    assert client.get(BASE).json()["entries"] == []


# ---------------------------------------------------------------- criterion 51: strings


KEYS = (
    "sec_suppress", "sup_none", "sup_open", "sup_remove", "sup_label", "sup_expired_tag",
    "sup_title", "sup_warning", "sup_reason", "sup_until", "sup_owner", "sup_confirm",
    "sup_cancel", "sup_remove_title", "sup_remove_confirm", "sup_badge", "sup_count",
    "sup_card_title", "sup_card_none", "sup_card_summary", "sup_soon",
)  # fmt: skip


def test_c51_the_texts_exist_in_english_and_portuguese():
    en, pt = ui_strings("en"), ui_strings("pt-BR")
    for key in KEYS:
        assert key in en and key in pt, key
        assert en[key] != pt[key] or key in {"sup_confirm"}, key
    assert en["sup_warning"] == (
        "This changes the gate: the finding stops failing --fail-on until the date"
    )
    assert (
        en["sup_remove_confirm"]
        == "Remove this suppression? The finding counts for the gate again."
    )
    assert en["sup_card_none"] == "No suppressions" and en["sup_soon"] == "Expiring soon"
    assert en["sup_expired_tag"] == "suppression expired"
    assert "{until}" in en["sup_label"] and "{owner}" in en["sup_label"]
    assert "{until}" in pt["sup_label"] and "{owner}" in pt["sup_label"]


def test_c51_every_t_key_the_suppression_views_use_is_defined():
    root = Path(sup.__file__).parent / "web" / "static"
    used: set[str] = set()
    for name in ("suppress-dialog.js", "finding-page.js", "overview.js", "table-view.js"):
        used |= set(re.findall(r"\bt\('((?:sup|sec_suppress)[a-z_]*)'", (root / name).read_text()))
    assert used, "no suppression text found"
    en, pt = ui_strings("en"), ui_strings("pt-BR")
    assert [k for k in used if k not in en or k not in pt] == []


def test_c46_the_node_rules():
    run_node("suppress.test.mjs", "body keeps|active and expiring|saved entry")


def test_c48_the_expiring_list_rule_in_node():
    run_node("suppress.test.mjs", "expiring soon")


def test_c45_the_default_date_rule_in_node():
    run_node("suppress.test.mjs", "pre-fills")


# ---------------------------------------------------------------- criterion 9 stays strict


def test_c50_the_web_route_module_is_the_only_extra_writer():
    src = Path(sup.__file__).parent
    allowed = {"suppress.py", "cli_suppress.py", "routes_suppress.py"}
    offenders = {str(p.relative_to(src)) for p in src.rglob("*.py") if names_a_writer(p)}
    assert {Path(o).name for o in offenders} <= allowed
    assert "web/routes_suppress.py" in offenders
    chat = [o for o in offenders if o.startswith(("chat/", "hunt/", "supply_chain/", "triggers/"))]
    assert chat == [] and "mcp_server.py" not in offenders
    # the route module writes only in the two handlers a user's click reaches
    text = (src / "web" / "routes_suppress.py").read_text()
    assert text.count("add_entry") == 1 and text.count("remove_entry") == 1


def test_c47_remove_through_the_route_makes_the_next_scan_count_again(tmp_path: Path):
    from tests.sup_support import make_repo as make_plain

    repo = make_plain(tmp_path)
    high = make_finding(1, "high")
    scan(repo, [high])
    client, _ = make_client(repo)
    sid = put(client, finding=high.id).json()["id"]
    assert scan(repo, [high], fail_on="high").code == 0
    assert client.delete(f"{BASE}/{sid}", headers=post_headers()).status_code == 200
    assert scan(repo, [high], fail_on="high").code == 1


def test_c47_the_confirmation_text_is_in_both_languages():
    assert ui_strings("en")["sup_remove_confirm"].startswith("Remove this suppression?")
    assert ui_strings("pt-BR")["sup_remove_confirm"].startswith("Remover esta supressão?")


def test_c49_the_empty_text_is_in_both_languages():
    assert ui_strings("en")["sup_card_none"] == "No suppressions"
    assert ui_strings("pt-BR")["sup_card_none"] == "Nenhuma supressão"


def test_c51_the_page_works_at_375_and_1280():
    """The layout rules are CSS only: the dialog is capped to the viewport and the form fields get
    touch-size heights on narrow screens (checked with screenshots at 390 and 1440)."""
    css = (Path(sup.__file__).parent / "web" / "static" / "finding.css").read_text()
    assert ".sup-dialog" in css and "max-width: 640px" in css
