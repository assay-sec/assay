"""Every relative link of the documentation names a file, and a heading, that exists."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"\]\(([^)\s]+)\)")


def pages() -> list[str]:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard", "*.md"],
        capture_output=True,
        text=True,
        check=True,
    )
    names = [n for n in done.stdout.splitlines() if not n.startswith("tests/fixtures/")]
    return sorted(n for n in names if (ROOT / n).is_file())


def without_code(text: str) -> str:
    return re.sub(r"^(```|~~~).*?^\1", "", text, flags=re.S | re.M)


def anchors(page: Path) -> set[str]:
    """The ids GitHub gives to the headings of a page, or the id a translated heading names."""
    seen: dict[str, int] = {}
    out = set()
    for title in re.findall(r"^#{1,6} +(.+?)\s*$", without_code(page.read_text("utf-8")), re.M):
        if named := re.search(r"\{#([^}\s]+)\}$", title):
            out.add(named[1])
            continue
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        out.add(slug if slug not in seen else f"{slug}-{seen[slug]}")
        seen[slug] = seen.get(slug, 0) + 1
    return out


@pytest.mark.parametrize("name", pages())
def test_the_links_of_a_page_resolve(name: str) -> None:
    page = ROOT / name
    broken = []
    for link in LINK.findall(re.sub(r"`[^`\n]*`", "", without_code(page.read_text("utf-8")))):
        if re.match(r"[a-z]+:", link):
            continue
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        if not target.exists() or (anchor and anchor not in anchors(target)):
            broken.append(link)
    assert broken == []


def outline(page: Path) -> list[int]:
    text = without_code(page.read_text("utf-8"))
    return [len(marks) for marks in re.findall(r"^(#{1,6}) ", text, re.M)]


@pytest.mark.parametrize("name", [n for n in pages() if n.endswith(".pt-BR.md")])
def test_a_translation_has_the_sections_and_the_ids_of_its_page(name: str) -> None:
    page = ROOT / name
    source = page.with_name(page.name.replace(".pt-BR.md", ".md"))
    assert outline(page) == outline(source)
    if source.name != "index.md":
        assert anchors(page) == anchors(source)
