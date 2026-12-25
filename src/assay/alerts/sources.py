"""The source catalogue of the alert panel (S6, criteria 47-53, AD-265): one row per public
source, pure data. A row says where the data is, in what format, how large it may be, what the
terms of use allow (`open`, `unverified`, `forbidden`, with the page where they were read and the
date), whether it is on by default and what it yields. Nothing is fetched unless its row is `on`;
a `forbidden` row can never be turned on. The docs table is generated from these rows."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from assay.intel import fetch
from assay.supply_chain.model import (
    CARGO,
    GH_ACTIONS,
    GO,
    MAVEN,
    NPM,
    NUGET,
    PACKAGIST,
    PUB,
    PYPI,
    RUBYGEMS,
    SWIFT,
)

MIB = 1024 * 1024
GROUPS = ("packages", "servers", "software", "exploited", "government", "community")
FORMATS = ("osv-dump", "json", "csv", "rss", "atom")
TERMS = ("open", "unverified", "forbidden")
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
USER_AGENT = "assay-alerts"
DAY = "2026-11-23"
RESEARCH_DAY = "2026-11-22"


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    group: str
    url: str
    format: str
    size_cap: int
    terms: str
    terms_note: str
    default: str  # "on" | "off"
    yields: str  # "advisory" | "headline"
    products: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()  # a general feed: keep a title only when it has one
    allow_hosts: tuple[str, ...] = ()  # hosts a link may have besides the feed's own
    fetcher: str = ""  # "osv" | "kev" | "epss" | "eol" | "news" | "" (no fetcher in this version)
    variant: str = ""  # "jsonfeed" | "hn-algolia" for a `json` news feed
    ecosystem: str = ""  # an OSV dump row

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def link_hosts(self) -> frozenset[str]:
        return frozenset({self.host, *self.allow_hosts}) - {""}


_OSV_TERMS = (
    "https://google.github.io/osv.dev/data/ lists the licence of each upstream database; "
    f"read {RESEARCH_DAY}; local display only, ids and links back to the record"
)
OSV_ECOSYSTEMS = (NPM, PYPI, GO, RUBYGEMS, MAVEN, SWIFT, PUB, CARGO, PACKAGIST, NUGET, GH_ACTIONS)
OSV_DISTROS = ("Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "SUSE")
_KEV_LICENSE = "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"
_GH = "https://raw.githubusercontent.com"


_NOT_WIRED = (
    "needs distro package data in the snapshot (future); Ubuntu dump is 821 MB, over the cap"
)


def _osv(ecosystem: str, group: str, wired: bool = True) -> Source:
    slug = ecosystem.lower().replace(" ", "-").replace(".", "")
    return Source(
        id=f"osv-{slug}",
        name=f"OSV {ecosystem}",
        group=group,
        url=f"{OSV_BASE}/{quote(ecosystem)}/all.zip",
        format="osv-dump",
        size_cap=300 * MIB,
        terms="open",
        terms_note=_OSV_TERMS if wired else f"{_OSV_TERMS}; {_NOT_WIRED}",
        default="on" if wired else "off",
        yields="advisory",
        fetcher="osv" if wired else "",
        ecosystem=ecosystem,
    )


def _news(
    id: str,
    name: str,
    group: str,
    url: str,
    fmt: str,
    terms: str,
    note: str,
    default: str,
    products: tuple[str, ...] = (),
    keywords: tuple[str, ...] = (),
    allow_hosts: tuple[str, ...] = (),
    variant: str = "",
) -> Source:
    return Source(
        id=id,
        name=name,
        group=group,
        url=url,
        format=fmt,
        size_cap=1 * MIB,
        terms=terms,
        terms_note=note,
        default=default,
        yields="headline",
        products=products,
        keywords=keywords,
        allow_hosts=allow_hosts,
        fetcher="news",
        variant=variant,
    )


_SEC = ("security", "vulnerab", "cve")


def _rows() -> tuple[Source, ...]:
    kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    rows: list[Source] = [
        *(_osv(e, "packages") for e in OSV_ECOSYSTEMS),
        *(_osv(d, "servers", wired=False) for d in OSV_DISTROS),
        Source(
            "kev",
            "CISA KEV",
            "exploited",
            kev_url,
            "json",
            8 * MIB,
            "open",
            f"{_KEV_LICENSE} (CC0 1.0), read {RESEARCH_DAY}",
            "on",
            "advisory",
            fetcher="kev",
        ),
        Source(
            "epss",
            "EPSS (FIRST)",
            "exploited",
            "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "csv",
            32 * MIB,
            "open",
            "https://www.first.org/epss/ ('freely and openly accessible'), read "
            f"{RESEARCH_DAY}; credit EPSS, FIRST",
            "on",
            "advisory",
            fetcher="epss",
        ),
        Source(
            "endoflife",
            "endoflife.date",
            "software",
            "https://endoflife.date/api/v1/products/",
            "json",
            1 * MIB,
            "open",
            f"{_GH}/endoflife-date/endoflife.date/master/LICENSE (MIT), read {DAY}",
            "on",
            "advisory",
            fetcher="eol",
        ),
        _news(
            "nodejs-security",
            "Node.js vulnerability reports",
            "software",
            "https://nodejs.org/en/feed/vulnerability.xml",
            "rss",
            "open",
            f"{_GH}/nodejs/nodejs.org/main/LICENSE (MIT, site repository), read {DAY}",
            "on",
            ("node",),
        ),
        _news(
            "kubernetes-cve",
            "Kubernetes official CVE feed",
            "servers",
            "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json",
            "json",
            "open",
            f"{_GH}/kubernetes/website/main/LICENSE (CC BY 4.0, site repository), read {DAY}",
            "on",
            ("kubernetes",),
            allow_hosts=("github.com",),
            variant="jsonfeed",
        ),
        _news(
            "go-blog",
            "Go blog (security posts)",
            "software",
            "https://go.dev/blog/feed.atom",
            "atom",
            "open",
            f"https://go.dev/copyright (text under CC BY 4.0), read {DAY}",
            "on",
            ("go",),
            keywords=_SEC,
        ),
        _news(
            "rust-blog",
            "Rust blog (security posts)",
            "software",
            "https://blog.rust-lang.org/feed.xml",
            "atom",
            "open",
            f"{_GH}/rust-lang/blog.rust-lang.org/main/LICENSE-MIT (MIT or Apache-2.0, "
            f"site repository), read {DAY}",
            "on",
            ("rust",),
            keywords=_SEC,
        ),
        _news(
            "nginx-releases",
            "nginx releases",
            "servers",
            "https://github.com/nginx/nginx/releases.atom",
            "atom",
            "unverified",
            "GitHub generates this feed: the repository's BSD licence (https://nginx.org/LICENSE) "
            f"covers the code, not the feed; GitHub's terms on feed content not read, {DAY}",
            "off",
            ("nginx",),
        ),
        _news(
            "openssl-releases",
            "OpenSSL releases",
            "software",
            "https://github.com/openssl/openssl/releases.atom",
            "atom",
            "unverified",
            "GitHub generates this feed: the repository's Apache-2.0 licence covers the code, "
            f"not the feed; GitHub's terms on feed content not read, {DAY}",
            "off",
            ("openssl",),
        ),
        _news(
            "debian-dsa",
            "Debian security advisories",
            "servers",
            "https://www.debian.org/security/dsa",
            "rss",
            "open",
            "https://www.debian.org/license: new material since 2012-01-25 under MIT (Expat) or "
            "GPL-2.0-or-later; older material under the Open Publication License (the feed "
            f"carries recent advisories only), read {DAY}",
            "on",
            allow_hosts=("lists.debian.org",),
        ),
        # terms not found for the page content: shipped off
        _news(
            "postgresql-news",
            "PostgreSQL news",
            "servers",
            "https://www.postgresql.org/news.rss",
            "rss",
            "unverified",
            "https://www.postgresql.org/about/licence/ covers the software, not the news "
            f"pages; read {DAY}",
            "off",
            ("postgresql",),
        ),
        _news(
            "django-weblog",
            "Django weblog (security posts)",
            "software",
            "https://www.djangoproject.com/rss/weblog/",
            "rss",
            "unverified",
            f"site repository is BSD-3 but the weblog text has no stated licence; read {DAY}",
            "off",
            ("django",),
            keywords=("security",),
        ),
        _news(
            "rails-security",
            "Rails security announcements",
            "software",
            "https://discuss.rubyonrails.org/c/security-announcements/9.rss",
            "rss",
            "unverified",
            f"{_GH}/rails/rails/main/MIT-LICENSE covers the code, not the forum; read {DAY}",
            "off",
            ("rails",),
        ),
        _news(
            "python-blog",
            "Python Insider blog (security posts)",
            "software",
            "https://blog.python.org/feeds/posts/default",
            "rss",
            "unverified",
            f"https://www.python.org/about/legal/ read {DAY}: no licence for the blog text found",
            "off",
            ("python",),
            keywords=_SEC,
        ),
        _news(
            "ubuntu-usn",
            "Ubuntu security notices",
            "servers",
            "https://ubuntu.com/security/notices/rss.xml",
            "rss",
            "unverified",
            "https://ubuntu.com/legal/intellectual-property-policy read "
            f"{DAY}: CC BY-SA covers the policy page only",
            "off",
        ),
        _news(
            "docker-security",
            "Docker blog (security)",
            "software",
            "https://www.docker.com/blog/category/security/feed/",
            "rss",
            "unverified",
            f"no terms page found (the website terms answered 404 on {DAY})",
            "off",
            ("docker",),
        ),
        _news(
            "hashicorp-security",
            "HashiCorp security discussions",
            "software",
            "https://discuss.hashicorp.com/c/security/32.rss",
            "rss",
            "unverified",
            f"no terms read; newest item 2026-06-25, so possibly stale; {DAY}",
            "off",
            ("terraform", "vault"),
        ),
        _news(
            "cisco-psirt",
            "Cisco security advisories",
            "government",
            "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
            "rss",
            "unverified",
            f"no terms read; {DAY}",
            "off",
        ),
        _news(
            "certcc",
            "CERT/CC vulnerability notes",
            "government",
            "https://www.kb.cert.org/vuls/atomfeed/",
            "atom",
            "unverified",
            f"terms not read ({RESEARCH_DAY} research)",
            "off",
            allow_hosts=("kb.cert.org",),
        ),
        _news(
            "thehackernews",
            "The Hacker News",
            "community",
            "https://feeds.feedburner.com/TheHackersNews",
            "rss",
            "unverified",
            f"terms page not retrievable (403) on {RESEARCH_DAY}",
            "off",
            allow_hosts=("thehackernews.com",),
        ),
        _news(
            "hackernews",
            "Hacker News (keyword filter)",
            "community",
            "https://hn.algolia.com/api/v1/search_by_date?tags=story&query=vulnerability"
            "&hitsPerPage=50",
            "json",
            "unverified",
            "https://github.com/HackerNews/API (MIT, 'no rate limit'); titles are user text; "
            f"read {RESEARCH_DAY}",
            "off",
            keywords=("cve", "vulnerab", "exploit", "zero-day", "malware", "supply chain"),
            allow_hosts=("news.ycombinator.com",),
            variant="hn-algolia",
        ),
        # no fetcher in this version: listed so that the owner sees why it is not used
        Source(
            "nvd-recent",
            "NVD recent CVEs",
            "government",
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            "json",
            4 * MIB,
            "unverified",
            "https://nvd.nist.gov/developers/start-here: 5 requests per 30 s without a key; "
            f"wording not read ({RESEARCH_DAY})",
            "off",
            "advisory",
        ),
        Source(
            "cve-delta",
            "CVE Program delta files",
            "government",
            "https://github.com/CVEProject/cvelistV5",
            "json",
            64 * MIB,
            "unverified",
            f"CVE Program Terms of Use not read ({RESEARCH_DAY})",
            "off",
            "advisory",
        ),
        Source(
            "vulncheck-kev",
            "VulnCheck KEV",
            "exploited",
            "https://api.vulncheck.com/v3/index/vulncheck-kev",
            "json",
            8 * MIB,
            "unverified",
            f"needs a token and its terms are not visible ({RESEARCH_DAY})",
            "off",
            "advisory",
        ),
        # forbidden: no URL, nothing to enable
        Source(
            "bleepingcomputer",
            "BleepingComputer",
            "community",
            "",
            "rss",
            0,
            "forbidden",
            "https://www.bleepingcomputer.com/terms-of-use/ forbids storing or indexing its text "
            f"without written permission, read {RESEARCH_DAY}",
            "off",
            "headline",
        ),
        Source(
            "redis",
            "Redis website text",
            "software",
            "",
            "rss",
            0,
            "forbidden",
            "https://redis.io/legal/redis-website-terms-of-use/ section 7 (read 2026-11-23): "
            '"You may not modify, alter, republish, redistribute, resend, sell or broadcast any '
            "material on this Site to any other party or make such material available on-line or "
            "make the same available in hardcopy or on any other media without our prior written "
            'permission"; not fetched',
            "off",
            "headline",
        ),
        Source(
            "snyk-db",
            "Snyk vulnerability database",
            "packages",
            "",
            "json",
            0,
            "forbidden",
            f"https://snyk.io/policies/terms-of-service/ restricts reuse of its database; not "
            f"fetched, checked {RESEARCH_DAY}",
            "off",
            "advisory",
        ),
        Source(
            "aikido-db",
            "Aikido vulnerability database",
            "packages",
            "",
            "json",
            0,
            "forbidden",
            "Aikido data is not licensed for local copies or redistribution; not fetched, "
            f"checked {RESEARCH_DAY}",
            "off",
            "advisory",
        ),
        Source(
            "chainguard-osv",
            "Chainguard and Wolfi data",
            "packages",
            "",
            "osv-dump",
            0,
            "forbidden",
            "OSV lists Chainguard and Wolfi as CC-BY-NC-ND (AD-262), which forbids derived "
            f"copies; skipped, read {RESEARCH_DAY}",
            "off",
            "advisory",
        ),
    ]
    return tuple(rows)


CATALOGUE: tuple[Source, ...] = _rows()
BY_ID: dict[str, Source] = {s.id: s for s in CATALOGUE}


def state(source: Source, overrides: Mapping[str, str] | None = None) -> str:
    """`forbidden` (never changes), else the global config's choice, else the row's default."""
    if source.terms == "forbidden":
        return "forbidden"
    choice = (overrides or {}).get(source.id)
    return choice if choice in ("on", "off") else source.default


def enabled(overrides: Mapping[str, str] | None = None) -> list[Source]:
    return [s for s in CATALOGUE if state(s, overrides) == "on" and s.fetcher]


def select(names: list[str], overrides: Mapping[str, str] | None = None) -> list[Source]:
    """The enabled rows named by `news`, `eol`, `osv`, `kev`, `epss`, a group or a row id."""
    out: list[Source] = []
    for source in enabled(overrides):
        if any(n in {source.id, source.group, source.fetcher} for n in names):
            out.append(source)
    return out


def known_name(name: str) -> bool:
    return name in BY_ID or name in GROUPS or name in ("osv", "kev", "epss", "news", "eol")


def markdown_table() -> str:
    """The "Sources" table of docs/alerts.md, one line per row."""
    lines = [
        "| id | group | format | yields | terms | default | where the terms were read |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in CATALOGUE:
        note = s.terms_note.replace("|", "/")
        lines.append(
            f"| `{s.id}` | {s.group} | {s.format} | {s.yields} | {s.terms} | {s.default} | {note} |"
        )
    return "\n".join(lines)


# the hosts `intel.fetch.get(hosts=...)` accepts besides its own: one per catalogue row with a URL
fetch.register_hosts(row.host for row in CATALOGUE)
