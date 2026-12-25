"""web-redesign S5 (criteria 64-73): the static scan extended to SVG, hostile text, no external
request, the security of the three new routes, masking, accessibility hooks, the mobile layout and
the record of the browser pass. Written from the plan's criteria and values. The real browser pass
(criteria 66, 69, 72) is recorded in `review.md` and `captures/`; it is not a proof here."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from assay.redact import Redactor
from assay.web.app import STATIC, STATIC_FILES
from assay.web.security import Auth, cookie_name
from tests.conftest import NOTES
from tests.js_support import run_node, scannable
from tests.web_support import PORT, document, fid, finding, make_client, write_run

FEATURE = Path(__file__).parent.parent / ".specs" / "features" / "web-redesign"
SVG_NAMES = {"svg", "g", "path", "line", "rect", "circle", "text", "title", "desc"}
RUN = "2026-11-19T10-00-00Z"

FORBIDDEN = {
    "innerHTML": r"innerHTML",
    "outerHTML": r"outerHTML",
    "insertAdjacentHTML": r"insertAdjacentHTML",
    "document.write": r"document\.write",
    "eval(": r"\beval\s*\(",
    "new Function": r"new\s+Function",
    "foreignObject": r"foreignObject",
    "assignment": r"\.(?:href|src|srcdoc)\s*=(?!=)|\.style\s*(?:\.\w+\s*)?=(?!=)",
    "setAttribute": (
        r"setAttribute(?:NS)?\(\s*(?:[^,'\"]+,\s*)?[\"'](?:href|xlink:href|src|srcdoc|style|on[a-z]*)[\"']"
    ),
    ".on<event> =": r"\.on[a-z]+\s*=(?!=)",
    "hostile element": r"createElement\(\s*[\"'](?:img|script|iframe|object|embed|a|link)[\"']",
}
NS_CALL = re.compile(r"createElementNS\(\s*[^,]+,\s*(?:([\"'])([^\"']+)\1|(\w+))")


def scan(source: str) -> list[str]:
    found = [name for name, pattern in FORBIDDEN.items() if re.search(pattern, source)]
    for match in NS_CALL.finditer(source):
        literal = match.group(2)
        if literal is not None and literal not in SVG_NAMES:
            found.append("createElementNS name")
    return found


def js_files() -> list[Path]:
    return sorted(STATIC.glob("*.js"))


# -- C64: the scan, with a planted example for every pattern -----------------------------------


def test_static_scan_covers_svg_patterns() -> None:
    planted = {
        "a.innerHTML = x": "innerHTML",
        "a.outerHTML = x": "outerHTML",
        "a.insertAdjacentHTML('x', y)": "insertAdjacentHTML",
        "document.write(x)": "document.write",
        "eval(x)": "eval(",
        "new Function('x')": "new Function",
        "createElementNS(NS, 'foreignObject')": "foreignObject",
        "createElementNS(NS, 'image')": "createElementNS name",
        "createElementNS(NS, 'a')": "createElementNS name",
        "el.href = u": "assignment",
        "el.src = u": "assignment",
        "el.srcdoc = u": "assignment",
        "el.style.fill = 'red'": "assignment",
        "el.setAttribute('style', 'fill:red')": "setAttribute",
        "el.setAttribute('href', u)": "setAttribute",
        "el.setAttribute('xlink:href', u)": "setAttribute",
        "el.setAttributeNS(XL, 'xlink:href', u)": "setAttribute",
        "el.setAttribute('src', u)": "setAttribute",
        "el.setAttribute('srcdoc', u)": "setAttribute",
        "el.onclick = f": ".on<event> =",
        "document.createElement('img')": "hostile element",
        "document.createElement('script')": "hostile element",
    }
    for snippet, name in planted.items():
        assert name in scan(snippet), snippet
    for fine in (
        "createElementNS(NS, 'path')",
        "createElementNS(NS, 'svg'); s.setAttribute('class', 'x')",
        "createElementNS(CHART_NAMESPACE, name)",
        "shell.style.setProperty('--col-chat', x)",
        "el.setAttribute('role', 'img'); el.addEventListener('error', f)",
        "const style = x; a.title === b.title",
    ):
        assert scan(fine) == [], fine


def test_static_scripts_pass_the_svg_scan() -> None:
    assert len(js_files()) >= 25
    for path in js_files():
        assert scan(scannable(path.name, path.read_text(encoding="utf-8"))) == [], path.name
    charts = (STATIC / "charts.js").read_text(encoding="utf-8")
    allowed = re.search(r"new Set\(\[(.*?)\]\)", charts).group(1)  # type: ignore[union-attr]
    assert (
        set(re.findall(r"'(\w+)'", allowed)) == SVG_NAMES
    )  # the runtime list of the one dynamic call
    spacer = (STATIC / "table-view.js").read_text(encoding="utf-8")
    assert "createElementNS(NS, 'svg')" in spacer


# -- C65: hostile text stays text --------------------------------------------------------------

HOSTILE = "<img src=x onerror=alert(1)> </text><script>alert(2)</script> \"quoted\" 'single'"


def test_hostile_text_stays_text(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    evil = finding(
        1,
        "high",
        title=HOSTILE,
        evidence=HOSTILE,
        rule_id="</text><script>",
        location={"path": "a/<img src=x onerror=alert(1)>.py", "line": 3},
    )
    write_run(repo, RUN, document([evil]))
    (repo / ".assay").mkdir(exist_ok=True)
    client, _ = make_client(repo)
    detail = client.get(f"/api/runs/{RUN}/findings/{fid(1)}").json()
    assert detail["finding"]["title"] == HOSTILE  # literal text, neither escaped nor dropped
    assert detail["finding"]["evidence"] == HOSTILE
    assert detail["finding"]["rule_id"] == "</text><script>"
    view = client.get(f"/api/runs/{RUN}").json()["data"]["groups"][0]["occurrences"][0]
    assert view["title"] == HOSTILE
    # the page never turns data into elements: only textContent and text nodes
    for path in js_files():
        source = path.read_text(encoding="utf-8")
        assert "createElement('img')" not in source and "createElement('script')" not in source
        assert "innerHTML" not in source and "insertAdjacentHTML" not in source
    # every view that draws a title, a place, a note, a tool or a run id uses the text helpers
    for name in ("table-view.js", "finding-page.js", "overview.js", "palette.js", "charts.js"):
        assert "textContent" in (STATIC / name).read_text(encoding="utf-8") or "h(" in (
            STATIC / name
        ).read_text(encoding="utf-8")
    charts = (STATIC / "charts.js").read_text(encoding="utf-8")
    assert "'title'" in charts and "textContent" in charts  # the <title> of the SVG is text


# -- C66: nothing external ---------------------------------------------------------------------

EXTERNAL = re.compile(r"""(?:https?:)?//(?!www\.w3\.org/2000/svg)[\w.-]+\.[a-z]{2,}""")


def test_browser_no_external_requests(tmp_path: Path) -> None:
    for name, (path, _kind) in STATIC_FILES.items():
        if name == "report.css":
            continue
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"^\s*//.*$|/\*.*?\*/", "", text, flags=re.M | re.S)
        assert EXTERNAL.search(text) is None, name
    index = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "http://" not in index and "https://" not in index
    for ref in re.findall(r"""(?:src|href)="([^"]+)\"""", index):
        assert ref.startswith("/static/"), ref
    repo = tmp_path / "repo"
    repo.mkdir()
    write_run(repo, RUN, document([finding(1)]))
    client, _ = make_client(repo)
    for url in ("/", "/static/finding-page.js", f"/api/runs/{RUN}/findings/{fid(1)}"):
        csp = client.get(url).headers["content-security-policy"]
        assert "default-src 'self'" in csp and "http" not in csp.replace("http-equiv", "")
    # the requests of a session, listed: the page, every module it imports (followed from the
    # imports themselves) and every API path the scripts call; all same-origin and 200
    seen: set[str] = set()
    todo = ["/"] + [ref for ref in re.findall(r"""(?:src|href)="([^"]+)\"""", index)]
    api_paths: set[str] = set()
    while todo:
        url = todo.pop()
        if url in seen:
            continue
        seen.add(url)
        assert url.startswith("/") and not url.startswith("//"), url
        res = client.get(url)
        assert res.status_code == 200, url
        assert "default-src 'self'" in res.headers["content-security-policy"], url
        if url.endswith(".js"):
            for ref in re.findall(r"""from\s+['"]([^'"]+)['"]""", res.text):
                todo.append(ref if ref.startswith("/") else "/static/" + ref.removeprefix("./"))
            api_paths.update(re.findall(r"""['"`](/api/[\w/{}$.-]*)""", res.text))
    assert len(seen) >= 30 and "/static/dashboard.js" in seen
    assert api_paths and all(p.startswith("/api/") for p in api_paths)


# -- C67: the three new routes -----------------------------------------------------------------


def test_new_routes_security(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    write_run(repo, RUN, document([finding(1)]))
    client, auth = make_client(repo)
    anon = TestClient(client.app, base_url=f"http://127.0.0.1:{PORT}")
    paths = [
        "/api/trends",
        f"/api/runs/{RUN}/overview",
        f"/api/runs/{RUN}/findings/{fid(1)}",
    ]
    for path in paths:
        assert anon.get(path).status_code == 401, path
        assert client.get(path, headers={"Host": "evil.example"}).status_code == 421, path
        ok = client.get(path)
        assert ok.status_code == 200, path
        assert "default-src 'self'" in ok.headers["content-security-policy"]
        assert ok.headers["x-content-type-options"] == "nosniff"
    for bad in (
        "/api/trends?limit=0",
        "/api/trends?limit=51",
        "/api/trends?limit=x",
    ):
        res = client.get(bad)
        assert res.status_code == 422 and res.headers["x-content-type-options"] == "nosniff"
    for path in (
        "/api/runs/2026-01-01T00-00-00Z/overview",
        "/api/runs/2026-01-01T00-00-00Z/findings/x",
        f"/api/runs/{RUN}/findings/nope",
    ):
        res = client.get(path)
        assert res.status_code == 404 and res.headers["x-content-type-options"] == "nosniff", path
    (repo / ".assay" / "runs" / RUN / "findings.json").write_text("{bad", encoding="utf-8")
    for path in paths[1:]:
        assert client.get(path).status_code == 422, path
    assert cookie_name(PORT) and isinstance(auth, Auth)


# -- C68: masking ------------------------------------------------------------------------------


def test_responses_masked(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = "registered-value-9f3a1c77"
    leaky = finding(
        1,
        "critical",
        title=f"key AKIAABCDEFGHIJKLMNOP and {secret}",
        evidence=f"AKIAABCDEFGHIJKLMNOP {secret} password=hunter2hunter2",
    )
    write_run(repo, RUN, document([leaky, finding(2, title="also AKIAABCDEFGHIJKLMNOP")]))
    from assay.insight import build_finding_detail, build_overview

    path = repo / ".assay" / "runs" / RUN / "findings.json"
    detail = build_finding_detail(repo, path, fid(1), Redactor([secret]))
    blob = json.dumps(detail)
    assert (
        "AKIAABCDEFGHIJKLMNOP" not in blob and secret not in blob and "hunter2hunter2" not in blob
    )
    ov = json.dumps(build_overview(repo, path))
    assert "AKIAABCDEFGHIJKLMNOP" not in ov
    client, _ = make_client(repo)
    for url in (f"/api/runs/{RUN}/overview", f"/api/runs/{RUN}/findings/{fid(2)}"):
        assert "AKIAABCDEFGHIJKLMNOP" not in client.get(url).text, url


# -- C69, C70: keyboard, names, severity not colour only ---------------------------------------


def read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_keyboard_only_navigation() -> None:
    chart_src, palette = read("charts.js"), read("palette.js")
    assert "scope = scope" in chart_src and "headerCell(" in chart_src
    assert "cell.scope = 'row'" in palette  # the help table
    assert "ev.key === 'Tab'" in palette and "before.focus()" in palette  # trap and return
    assert "role" in palette and "'dialog'" in palette and "aria-modal" in palette
    shell = read("shell-model.js")
    for combo in ("go-overview", "go-findings", "go-runs", "palette"):
        assert combo in shell, combo  # every view is one shortcut or the palette away
    dom = read("dom.js")
    assert "aria-label', label" in dom  # an icon-only button gets its name
    page = read("finding-page.js")
    assert "tabIndex = 0" in page and "isBackKey" in page
    assert "aria-label" in read("findings.js") and "aria-sort" in read("table-view.js")
    table = read("table-view.js")
    assert "setAttribute('role', 'grid')" in table and "aria-activedescendant" in table


def test_severity_not_colour_only() -> None:
    table, overview, runs, page = (
        read("table-view.js"),
        read("overview.js") + read("overview-panels.js"),
        read("runs-view.js"),
        read("finding-page.js"),
    )
    assert "t('severity_' + r.severity)" in table  # a visible word now, not only a dot
    assert "t('severity_' + f.severity)" in overview
    assert "t('severity_' + sev)" in runs and "sr-only" in runs
    assert "badge-sev" in page and "t('severity_' + f.severity)" in page
    assert "'sev_card_label'" in overview  # name, count and delta in the label
    assert (
        "t('gate_' + run.gate)" in overview
    )  # the verdict is a word, not a colour (enterprise-ui)
    assert "icon(" in overview and "coverage_" in overview
    assert "t('severity_' + r.severity)" in page  # the timeline names it too


# -- C71: mobile -------------------------------------------------------------------------------


def test_mobile_layout_and_targets() -> None:
    app_css, finding_css, table_css = read("app.css"), read("finding.css"), read("table.css")
    views_css = read("views.css")
    assert "max-width: 700px" in app_css and "min-height: 40px" in app_css
    assert "grid-template-columns: minmax(0, 1fr)" in finding_css
    assert "min-height: 40px" in finding_css and "max-width: 700px" in finding_css
    assert "height: 72px" in table_css and "overflow-x: auto" in table_css
    assert "repeat(2, minmax(0, 1fr))" in (app_css + views_css)  # the two-column severity cards
    shell = read("shell.js")
    for part in ("menu", "chat", "palette"):
        assert part in shell, part
    assert 'name="viewport"' in read("index.html")


# -- C72: the record of the browser pass -------------------------------------------------------


def test_captures_and_review_record() -> None:
    if not NOTES.is_dir():
        pytest.skip("the planning notes are not part of this checkout")
    shots = sorted((FEATURE / "captures").glob("*.png"))
    names = {p.name for p in shots}
    wanted = {
        "overview-1440.png",
        "findings-1440.png",
        "code-1440.png",
        "finding-1440.png",
        "palette-1440.png",
        "light-1440.png",
        "overview-390.png",
        "findings-390.png",
        "finding-390.png",
    }
    assert wanted <= names, wanted - names
    for shot in shots:  # a real PNG of the width in its name, not an empty placeholder
        data = shot.read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) > 5_000, shot.name
        width = int.from_bytes(data[16:20], "big")
        assert width in (390, 780, 1440, 2880), (shot.name, width)  # 1x or 2x of 390 and 1440


def test_findings_table_window_bounds_the_dom_rows() -> None:
    # the DOM row bound is proved on the window rule, not on a note: 1765 findings, any scroll
    run_node("table.test.mjs", "window")


# -- C73: the earlier proofs stay --------------------------------------------------------------


@pytest.mark.parametrize(
    "module, test",
    [
        ("test_web_s1.py", "test_no_cookie_401_bad_host_421_bad_origin_403"),
        ("test_wux_s2.py", "test_static_scripts_forbid_unsafe_patterns"),
        ("test_wux_s1.py", "test_report_hooks_offer_finding_and_group_buttons"),
        ("test_wr_s1.py", "test_static_text_goes_through_t"),
        ("test_web_fixpass.py", "test_note_card_updates_from_put_response"),
    ],
)
def test_previous_proofs_unchanged(module: str, test: str) -> None:
    source = (Path(__file__).parent / module).read_text(encoding="utf-8")
    assert f"def {test}(" in source
    body: Any = source.split(f"def {test}(", 1)[1].split("\ndef ", 1)[0]
    assert "assert" in body and "skip" not in body
