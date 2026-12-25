"""alert-panel S6: the source catalogue and the closed product list (criteria 47-50, 54)."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

from assay.alerts import products, sources

DOCS = Path(__file__).parent.parent / "docs" / "alerts.md"


def test_every_row_has_the_fields_of_criterion_47() -> None:
    ids = [s.id for s in sources.CATALOGUE]
    assert len(ids) == len(set(ids))
    for s in sources.CATALOGUE:
        assert s.group in sources.GROUPS
        assert s.format in sources.FORMATS
        assert s.terms in sources.TERMS
        assert s.default in ("on", "off")
        assert s.yields in ("advisory", "headline")
        assert s.terms_note and re.search(r"2026-11-2\d", s.terms_note)
        if s.url:
            assert s.url.startswith("https://") and s.host


def test_default_on_rows_have_read_terms() -> None:
    """Criterion 48: only `open` rows ship on, and the named ones are there."""
    for s in sources.CATALOGUE:
        if s.default == "on":
            assert s.terms == "open", s.id
    on = {s.id for s in sources.enabled()}
    assert {"kev", "epss", "endoflife", "nodejs-security", "kubernetes-cve"} <= on
    assert {"osv-npm", "osv-pypi", "osv-github-actions"} <= on
    # the 7 distro dumps are never fetched (snapshots carry no distro packages): they ship off
    for name in ("debian", "ubuntu", "alpine", "red-hat", "rocky-linux", "almalinux", "suse"):
        row = sources.BY_ID[f"osv-{name}"]
        assert row.default == "off" and not row.fetcher and "821 MB" in row.terms_note
    assert not any("chainguard" in s.id or "wolfi" in s.id for s in sources.enabled())


def test_unverified_rows_ship_off_and_name_the_reason() -> None:
    """Criterion 49."""
    for name in (
        "certcc",
        "nvd-recent",
        "cve-delta",
        "hackernews",
        "thehackernews",
        "vulncheck-kev",
        "cisco-psirt",
        "hashicorp-security",
    ):
        row = sources.BY_ID[name]
        assert row.terms == "unverified" and row.default == "off"
        assert sources.state(row) == "off" and row.terms_note
        assert sources.state(row, {name: "on"}) == "on"


def test_forbidden_rows_cannot_be_enabled_and_have_no_url() -> None:
    """Criterion 50."""
    for name in ("bleepingcomputer", "snyk-db", "aikido-db", "chainguard-osv", "redis"):
        row = sources.BY_ID[name]
        assert row.terms == "forbidden" and row.url == "" and not row.fetcher
        assert sources.state(row, {name: "on"}) == "forbidden"
    assert sources.state(sources.BY_ID["kev"], {"kev": "off"}) == "off"


def test_news_rows_are_https_with_a_one_mib_cap() -> None:
    for s in sources.CATALOGUE:
        if s.fetcher == "news":
            assert s.size_cap == 1024 * 1024 and s.host
            assert all(p in products.PRODUCT_NAMES for p in s.products)


def test_select_by_fetcher_group_and_id() -> None:
    assert {s.id for s in sources.select(["kev"])} == {"kev"}
    assert "nodejs-security" in {s.id for s in sources.select(["news"])}
    assert "certcc" not in {s.id for s in sources.select(["news"])}
    assert {s.id for s in sources.select(["certcc"])} == set()
    assert "kubernetes-cve" in {s.id for s in sources.select(["servers"])}
    assert sources.select(["certcc"], {"certcc": "on"})[0].id == "certcc"


def test_the_docs_table_is_the_catalogue() -> None:
    text = DOCS.read_text()
    found = re.search(r"<!-- sources:begin -->\n(.*?)\n<!-- sources:end -->", text, re.S)
    assert found is not None
    assert found.group(1) == sources.markdown_table()


def test_hosts_are_the_feeds_own() -> None:
    row = sources.BY_ID["thehackernews"]
    assert row.link_hosts == {"feeds.feedburner.com", "thehackernews.com"}
    assert urlsplit(sources.BY_ID["nodejs-security"].url).hostname == "nodejs.org"


# ---- products (criterion 54) -----------------------------------------------------------------


def test_title_matching_is_whole_word_and_case_insensitive() -> None:
    assert products.tag("NGINX 1.27 buffer overflow") == ["nginx"]
    assert products.tag("nodemailer 6.9 injection") == []
    assert products.tag("Node.js security releases") == ["node"]
    assert products.tag("Postgres 17.2 and Kubernetes 1.31") == ["kubernetes", "postgresql"]
    assert products.tag("Spring Boot RCE") == ["spring"]
    assert products.tag("javascript prototype pollution") == []
    assert products.tag("node-fetch leak") == []


def test_images_files_and_ecosystems_give_only_closed_names() -> None:
    assert products.from_image("nginx", "1.27") == ("nginx", "1.27")
    assert products.from_image("docker.io/library/postgres", "16.4-alpine") == (
        "postgresql",
        "16.4",
    )
    assert products.from_image("registry.example/acme/billing-core", "1") is None
    assert products.stored([("nginx", "1.27"), ("acme-secret", "9")]) == [["nginx", "1.27"]]
    assert products.from_ecosystems(["npm", "PyPI", "CocoaPods"]) == {("node", ""), ("python", "")}


def test_runtime_files(tmp_path: Path) -> None:
    (tmp_path / ".nvmrc").write_text("v20.11.1\n")
    (tmp_path / ".python-version").write_text("3.12.4\n")
    (tmp_path / ".ruby-version").write_text("3.3.0\n")
    (tmp_path / "go.mod").write_text("module acme/x\n\ngo 1.22.1\n")
    (tmp_path / ".tool-versions").write_text(
        "nodejs 18.20.0 # lts\nterraform 1.9.0\nsecret-tool 1\n"
    )
    assert products.from_repo(tmp_path) == {
        ("node", "20.11.1"),
        ("node", "18.20.0"),
        ("python", "3.12.4"),
        ("ruby", "3.3.0"),
        ("go", "1.22.1"),
        ("terraform", "1.9.0"),
    }


def test_a_linked_or_huge_version_file_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "real").write_text("20.1.0")
    (tmp_path / ".nvmrc").symlink_to(tmp_path / "real")
    (tmp_path / ".python-version").write_text("3.12" + " " * 2_000_000)
    assert products.from_repo(tmp_path) == set()


def test_redis_is_forbidden_with_the_sentence_that_was_read() -> None:
    row = sources.BY_ID["redis"]
    assert (
        "republish, redistribute" in row.terms_note and "prior written permission" in row.terms_note
    )


def test_github_generated_release_feeds_are_unverified_and_off() -> None:
    """A code licence is not a content licence: only a read content licence ships a feed on."""
    for name in ("nginx-releases", "openssl-releases"):
        row = sources.BY_ID[name]
        assert row.terms == "unverified" and row.default == "off" and "not read" in row.terms_note
