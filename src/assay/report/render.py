"""The single offline HTML file (door 1). Data goes in as escaped JSON inside a
`<script type="application/json">`; the page script builds every node with `createElement` and
`textContent`. No external resource, no `innerHTML`."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

_ESCAPES = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026"}


def embed_json(data: Any) -> str:
    """JSON that is safe inside a `<script>` element: `<`, `>` and `&` become `\\uXXXX`, so
    `</script>` and `<!--` cannot appear, and the text is plain ASCII besides."""
    text = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    for char, escape in _ESCAPES.items():
        text = text.replace(char, escape)
    return text


ASSETS = Path(__file__).parent / "assets"
# report.css has the colours and the parts the dashboard shares; page.css is this page only
CSS = "".join((ASSETS / n).read_text(encoding="utf-8") for n in ("report.css", "page.css"))
JS = (ASSETS / "report.js").read_text(encoding="utf-8")
# door 5: the dashboard serves this very text as an ES module; the report calls it inline
JS_MODULE = JS + "\nexport { renderReport };\n"
BOOT = (
    "renderReport(document.getElementById('app'),"
    "JSON.parse(document.getElementById('data').textContent));"
)


def _note(data: dict[str, Any]) -> str:
    text = data.get("view_note")
    if not text:
        return ""
    return f'<p id="view-note" class="r-note">{html.escape(text)}</p>\n'


def render_html(data: dict[str, Any]) -> str:
    lang = data["lang"]
    title = data["ui"]["title"]
    return (
        "<!doctype html>\n"
        f'<html lang="{lang}">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="light dark">\n'
        f"<title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n"
        f'{_note(data)}<main id="app"></main>\n'
        f'<script id="data" type="application/json">{embed_json(data)}</script>\n'
        f"<script>{JS}\n{BOOT}</script>\n</body>\n</html>\n"
    )
