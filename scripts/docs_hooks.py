"""MkDocs hooks: the pages of docs/ are written for GitHub, and the site shows the same files."""

from __future__ import annotations

import posixpath
import re

REPO = "https://github.com/assay-sec/assay"
OUTSIDE = re.compile(r"\]\(((?:\.\./)+[^)\s#]*|NOTICE)(#[^)\s]*)?\)")


def github_slug(text: str, separator: str = "-") -> str:
    """The heading id GitHub gives, so that one link works in both places."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", separator)


def on_page_markdown(markdown: str, page, **_) -> str:
    """Point a link to a file that is no page (an example, the schema) to the file on GitHub."""

    def link(match: re.Match[str]) -> str:
        path = posixpath.normpath(
            posixpath.join("docs", posixpath.dirname(page.file.src_uri), match[1])
        )
        if path.startswith("docs/") and path != "docs/NOTICE":
            return match[0]
        kind = "tree" if match[1].endswith("/") else "blob"
        return f"]({REPO}/{kind}/master/{path}{match[2] or ''})"

    return OUTSIDE.sub(link, markdown)
