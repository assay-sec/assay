"""Guard against class-name clashes between the dashboard stylesheets. They are all loaded on
one page, so a bare `.badge` or `.sev-high` defined in two files silently merges (or the later
file wins). The first test is the general rule; the rest pin the named prefixes.

Guard: the live-logs timeline (`tl-*`, logs.css) and the finding-page timeline (`fp-tl-*`,
finding.css) must never share a class name. They once both styled `.tl-row`, so the finding
history rows picked up the logs grid (date wrapped, dot over the text, chips stacked)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "src" / "assay" / "web" / "static"


def _classes(path: Path) -> set[str]:
    css = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
    blocks = (m.group(1) for m in re.finditer(r"([^{}]+)\{", css))
    selectors = " ".join(b for b in blocks if "@" not in b)
    return set(re.findall(r"\.([A-Za-z_][\w-]*)", selectors))


def _prefixed(prefix: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for css in sorted(STATIC.glob("*.css")):
        for cls in _classes(css):
            if cls.startswith(prefix):
                found.setdefault(cls, set()).add(css.name)
    return found


def test_logs_timeline_classes_live_only_in_logs_css() -> None:
    owners = _prefixed("tl-")
    assert owners, "logs.css should define the tl-* classes"
    for cls, files in owners.items():
        assert files == {"logs.css"}, f".{cls} is defined in {sorted(files)}"


def test_finding_timeline_classes_live_only_in_finding_css() -> None:
    owners = _prefixed("fp-tl-")
    assert {"fp-tl-row", "fp-tl-dot", "fp-tl-open"} <= set(owners)
    for cls, files in owners.items():
        assert files == {"finding.css"}, f".{cls} is defined in {sorted(files)}"


def test_finding_page_js_does_not_use_the_logs_timeline_classes() -> None:
    js = (STATIC / "finding-page.js").read_text(encoding="utf-8")
    assert not re.search(r"(?<![\w-])tl-(row|dot|main|what|open|date|sev|change)\b", js)


def _top_level_rules(path: Path) -> list[tuple[str, str]]:
    """(selector, body) of every rule outside any at-rule block (media is not top level)."""
    css = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
    rules: list[tuple[str, str]] = []
    depth, head, body = 0, "", ""
    for ch in css:
        if ch == "{":
            if depth == 0:
                body = ""
            depth += 1
            if depth == 1:
                continue
        elif ch == "}":
            depth -= 1
            if depth == 0:
                if not head.strip().startswith("@"):
                    rules.append((head, body))
                head = ""
                continue
        if depth == 0:
            head += ch
        else:
            body += ch
    return rules


def _simple_class_definitions() -> dict[str, dict[str, set[str]]]:
    """class -> {file: properties it declares there}, for selectors that are exactly `.name`."""
    found: dict[str, dict[str, set[str]]] = {}
    for css in sorted(STATIC.glob("*.css")):
        for head, body in _top_level_rules(css):
            props = set(re.findall(r"(?:^|;|\s)([a-z-]+)\s*:", body))
            for sel in head.split(","):
                match = re.fullmatch(r"\s*\.([A-Za-z_][\w-]*)\s*", sel)
                if match:
                    found.setdefault(match.group(1), {}).setdefault(css.name, set()).update(props)
    return found


# A class may be defined at top level in two files only when it is one component layered over two
# stylesheets with disjoint properties (checked below), never two components sharing a name.
LAYERED = {
    "col-chat": "app.css sets the grid area, dashboard.css the chat column box",
    "gate-card": "app.css sets the gate stripe, views.css the layout and gradient",
    "sev-card": "app.css sets the card box, views.css the hover accent bar",
}


def test_no_simple_class_is_defined_in_two_stylesheets() -> None:
    clashes = {
        cls: sorted(files)
        for cls, files in _simple_class_definitions().items()
        if len(files) > 1 and cls not in LAYERED
    }
    assert not clashes, f"namespace one of these or merge them: {clashes}"


@pytest.mark.parametrize("cls", sorted(LAYERED))
def test_layered_classes_declare_disjoint_properties(cls: str) -> None:
    files = _simple_class_definitions()[cls]
    assert len(files) == 2, f".{cls} no longer needs its LAYERED entry"
    first, second = files.values()
    assert not first & second, f".{cls} is redefined: {sorted(first & second)}"


def test_chat_badge_does_not_reuse_the_finding_badge() -> None:
    js = (STATIC / "chat.js").read_text(encoding="utf-8")
    assert not re.search(r"['\"\s]badge(?:['\"\s-])", js.replace("badge_", "")), (
        "chat.js must use chat-badge; .badge belongs to finding.css"
    )
