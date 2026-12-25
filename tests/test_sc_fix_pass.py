"""supply-chain fix pass: regressions found by the review (P1-P6). Criteria cited per test."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from assay.supply_chain import inventory
from assay.supply_chain.model import NOT_PUBLIC_NOTE
from assay.tools import supply_chain
from tests.test_sc_s3 import Registry, ctx, tgz

PRIVATE = "https://npm.corp.example/evilpkg/-/evilpkg-1.0.0.tgz"
PUBLIC = "https://registry.npmjs.org/evilpkg/-/evilpkg-1.0.0.tgz"
WRONG_INTEGRITY = "sha512-" + "A" * 86 + "=="

# ---- P2 / criterion 12: a non-public `resolved` is never fetched or queried as the public one


def _npm_lock(resolved: str | None) -> str:
    entry: dict[str, object] = {"version": "1.0.0", "integrity": WRONG_INTEGRITY}
    if resolved is not None:
        entry["resolved"] = resolved
    return json.dumps(
        {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "dependencies": {"evilpkg": "1.0.0"}},
                "node_modules/evilpkg": entry,
            },
        }
    )


def _yarn_lock(resolved: str) -> str:
    return (
        "# yarn lockfile v1\n\n"
        'evilpkg@^1.0.0:\n  version "1.0.0"\n'
        f'  resolved "{resolved}"\n  integrity {WRONG_INTEGRITY}\n'
    )


def _pnpm_lock(tarball: str | None) -> str:
    res = f"integrity: {WRONG_INTEGRITY}" + (f", tarball: {tarball}" if tarball else "")
    return f"lockfileVersion: '6.0'\npackages:\n  /evilpkg@1.0.0:\n    resolution: {{{res}}}\n"


def _berry_lock(resolution: str) -> str:
    return (
        '__metadata:\n  version: 6\n\n"evilpkg@npm:^1.0.0":\n  version: 1.0.0\n'
        f'  resolution: "{resolution}"\n  checksum: abc\n'
    )


PRIVATE_CASES = [
    ("package-lock.json", _npm_lock(PRIVATE)),
    ("package-lock.json", _npm_lock("git+ssh://git@github.com/corp/evilpkg.git#abc123")),
    ("package-lock.json", _npm_lock("file:../evilpkg")),
    ("yarn.lock", _yarn_lock(PRIVATE + "#deadbeef")),
    ("yarn.lock", _berry_lock("evilpkg@https://npm.corp.example/evilpkg.tgz")),
    ("pnpm-lock.yaml", _pnpm_lock(PRIVATE)),
]


@pytest.mark.parametrize(("name", "content"), PRIVATE_CASES)
def test_c12_private_source_is_inventoried_with_source_and_never_downloaded_or_queried(
    tmp_path: Path, name: str, content: str
):
    target = tmp_path / "proj"
    target.mkdir()
    (target / name).write_text(content)
    reg = Registry({PUBLIC: tgz({"package.json": "{}"})})
    run = supply_chain.run(ctx(target, reg, tmp_path))
    assert reg.downloads() == [], "a private-source dependency must not be fetched"
    assert not [f for f in run.findings if f.rule_id == "hash-mismatch"]
    inv = json.loads(run.artifacts[supply_chain.INVENTORY_PATH])
    dep = inv["dependencies"][0]
    assert dep["source"] and dep["note"] == NOT_PUBLIC_NOTE
    assert any(n.startswith(NOT_PUBLIC_NOTE) for n in run.notes)


def test_c12_private_source_is_not_queried_in_osv(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(_npm_lock(PRIVATE))
    queried: list[bytes] = []

    class Spy(Registry):
        def __call__(self, method, url, body, headers):
            if url.endswith("/querybatch"):
                queried.append(body or b"")
            return super().__call__(method, url, body, headers)

    supply_chain.run(ctx(target, Spy(), tmp_path))
    assert not [q for q in queried if b"evilpkg" in q]


def test_c12_public_registry_resolved_is_still_downloaded_and_verified(tmp_path: Path):
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(_npm_lock(PUBLIC))
    reg = Registry({PUBLIC: tgz({"package.json": "{}"})})
    run = supply_chain.run(ctx(target, reg, tmp_path))
    assert reg.downloads() == [PUBLIC]
    assert [f for f in run.findings if f.rule_id == "hash-mismatch"]
    dep = inventory.build(target).dependencies[0]
    assert dep.public and "source" not in dep.to_json()


def test_c12_credentials_in_a_resolved_url_are_not_recorded():
    from assay.supply_chain.model import npm_source

    src = npm_source("https://user:s3cret@npm.corp.example/p/-/p-1.tgz?token=abc")
    assert src == "https://npm.corp.example/p/-/p-1.tgz"
    assert "s3cret" not in src


# ---- P3 / criterion 15 (door 3): generic obfuscation rules for every ecosystem

BLOB = "QUJD" * 80  # 320 base64 characters


def _scan(tmp_path: Path, files: dict[str, str], eco: str):
    from assay.supply_chain.code import rules
    from assay.supply_chain.code.api import Job
    from assay.supply_chain.model import Dependency
    from tests.conftest import FakeRunner

    root = tmp_path / "x"
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    job = Job(Dependency(eco, "p", "1", "l"), root, FakeRunner(), False, tuple(sorted(files)))
    return [(s.rule, s.file) for s in rules.AssayRules().analyze(job).signals]


@pytest.mark.parametrize(
    ("eco", "name", "code", "rule"),
    [
        (
            "SwiftURL",
            "Sources/A.swift",
            f'let d = Data(base64Encoded: "{BLOB}")!\nProcess().run()\n',
            "assay-encoded-blob-exec",
        ),
        (
            "CocoaPods",
            "Pod.podspec",
            f"blob = '{BLOB}'\nsystem(Base64.decode64(blob))\n",
            "assay-encoded-blob-exec",
        ),
        (
            "Pub",
            "lib/a.dart",
            "void f() { Process.run(utf8.decode(base64Decode('" + BLOB + "')), []); }\n",
            "assay-encoded-blob-exec",
        ),
        ("npm", "a.js", "eval(atob('ZG9pdA=='))\n", "assay-eval-decoded"),
        (
            "npm",
            "b.js",
            "new Function(Buffer.from(x, 'base64').toString())()\n",
            "assay-eval-decoded",
        ),
        ("PyPI", "c.py", "exec(base64.b64decode(payload))\n", "assay-eval-decoded"),
        ("npm", "d.js", "var s = '" + "\\x41" * 50 + "';\n", "assay-hex-escape-string"),
        ("Pub", "lib/e.dart", "var x = '" + "a" * 12000 + "';\n", "assay-long-line"),
    ],
)
def test_c15_obfuscation_rules_fire_for_every_ecosystem(tmp_path, eco, name, code, rule):
    assert _scan(tmp_path, {name: code}, eco) == [(rule, name)]


def test_c15_obfuscation_rules_stay_quiet_on_ordinary_code(tmp_path: Path):
    files = {
        "a.js": f"const logo = '{BLOB}';\nconsole.log(logo)\n",  # a blob, no decode and exec
        "b.py": "import base64\nx = base64.b64decode(s)\neval('1+1')\n",  # short, not decoded eval
        "c.js": "var s = '\\x41\\x42';\n",
        "d.min.js": "var a=1;" + "x();" * 4000 + "\n",  # minified: long lines are normal
        "e.swift": 'let id = "550e8400e29b41d4a716446655440000"\n',
    }
    assert _scan(tmp_path, files, "npm") == []


# ---- redirects: the host allow-list holds on every hop, no network


def _redirect(handler, newurl: str):
    import urllib.request

    req = urllib.request.Request("https://registry.npmjs.org/p.tgz")
    return handler.redirect_request(req, None, 302, "Found", {}, newurl)


def test_redirect_to_a_host_outside_the_allow_list_is_refused_on_every_hop():
    from assay.supply_chain.http import ALLOWED_HOSTS, HttpError, _HttpsOnlyRedirect

    handler = _HttpsOnlyRedirect()
    token = ALLOWED_HOSTS.set(frozenset({"registry.npmjs.org"}))
    try:
        assert _redirect(handler, "https://registry.npmjs.org/other.tgz") is not None
        with pytest.raises(HttpError, match=r"evil\.example"):
            _redirect(handler, "https://evil.example/p.tgz")
        with pytest.raises(HttpError, match="non-https"):
            _redirect(handler, "http://registry.npmjs.org/p.tgz")
    finally:
        ALLOWED_HOSTS.reset(token)


def test_fetch_url_sets_the_allow_list_for_the_call_and_clears_it_after():
    from assay.supply_chain.code.api import fetch_url
    from assay.supply_chain.http import ALLOWED_HOSTS, Response

    seen: list[object] = []

    def http(method, url, body, headers):
        seen.append(ALLOWED_HOSTS.get())
        return Response(200, b"ok")

    hosts = frozenset({"registry.npmjs.org"})
    assert fetch_url(http, "https://registry.npmjs.org/p", hosts) == b"ok"
    assert seen == [hosts] and ALLOWED_HOSTS.get() is None


def test_urllib_http_follows_no_redirect_to_a_foreign_host(monkeypatch: pytest.MonkeyPatch):
    """A fake opener whose first answer redirects to a host outside the allow-list."""

    from assay.supply_chain import http as sc_http
    from assay.supply_chain.code.api import FetchError, fetch_url

    class Opener:
        def open(self, req, timeout=None):
            handler = sc_http._HttpsOnlyRedirect()
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/x")
            raise AssertionError("the redirect should have been refused")

    monkeypatch.setattr(sc_http, "_OPENER", Opener())
    with pytest.raises(FetchError, match=r"evil\.example"):
        fetch_url(
            sc_http.urllib_http, "https://registry.npmjs.org/p", frozenset({"registry.npmjs.org"})
        )


def _redirecting_http(monkeypatch: pytest.MonkeyPatch, target: str):
    """An `Http` backed by a fake opener: the first answer redirects to `target`."""

    from assay.supply_chain import http as sc_http

    class _Reply:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, n=-1):
            return b"zip"

    class Opener:
        def open(self, req, timeout=None):
            handler = sc_http._HttpsOnlyRedirect()
            handler.redirect_request(req, None, 302, "Found", {}, target)
            return _Reply()

    monkeypatch.setattr(sc_http, "_OPENER", Opener())
    return sc_http.urllib_http


def test_github_archive_source_follows_the_hop_to_codeload(monkeypatch: pytest.MonkeyPatch):
    from assay.supply_chain.code.api import fetch_url
    from assay.supply_chain.code.apple import _archive_hosts

    url = "https://github.com/o/r/archive/1.0.zip"
    http = _redirecting_http(monkeypatch, "https://codeload.github.com/o/r/zip/1.0")
    assert fetch_url(http, url, _archive_hosts(url)) == b"zip"


def test_github_archive_source_still_refuses_an_unrelated_hop(monkeypatch: pytest.MonkeyPatch):
    from assay.supply_chain.code.api import FetchError, fetch_url
    from assay.supply_chain.code.apple import _archive_hosts

    url = "https://github.com/o/r/archive/1.0.zip"
    http = _redirecting_http(monkeypatch, "https://evil.example/x.zip")
    with pytest.raises(FetchError, match=r"evil\.example"):
        fetch_url(http, url, _archive_hosts(url))


def test_other_hosts_do_not_get_codeload_allowed():
    from assay.supply_chain.code.apple import _archive_hosts

    assert _archive_hosts("https://example.com/a.zip") == frozenset({"example.com"})


# ---- GuardDog noise under test directories: kept, lowered to low with a note


@pytest.mark.parametrize(
    ("file", "severity"),
    [
        ("test/fixtures/a.js", "low"),
        ("tests/a.js", "low"),
        ("lib/__tests__/a.js", "low"),
        ("spec/a.rb", "low"),
        ("src/a.js", "medium"),
        ("src/latest/a.js", "medium"),  # `latest` is not `test`
        ("tests", "medium"),  # a file named like the directory
    ],
)
def test_guarddog_signal_under_a_test_path_is_low_and_kept(file: str, severity: str):
    from assay.supply_chain.code.api import Signal
    from assay.supply_chain.code.stage import PackageResult, to_outcome
    from assay.supply_chain.model import Dependency

    dep = Dependency("npm", "p", "1.0.0", "package-lock.json")
    sig = Signal("guarddog-x", file, 3, "msg", "code", "guarddog")
    own = Signal("assay-raw-ip-url", "tests/own.js", 1, "msg", "", "assay")
    out = to_outcome([PackageResult(dep, "analyzed", signals=[sig, own])], [dep])
    by_rule = {f.rule_id: f for f in out.findings}
    assert by_rule["guarddog-x"].severity == severity
    assert by_rule["assay-raw-ip-url"].severity == "medium"  # only GuardDog's noise is lowered
    if severity == "low":
        assert "test path" in (by_rule["guarddog-x"].evidence or "")


# ---- P6: the ledger row and the schema description


def test_p6_ledger_row_separates_tool_and_kind():
    from assay.output import summary

    doc = {
        "findings": [],
        "coverage": [
            {"tool": "semgrep", "kind": "sast", "status": "ran"},
            {"tool": "supply-chain", "kind": "supply-chain", "status": "ran"},
        ],
        "run": {"exit_code": 0, "exit_reason": "ok"},
    }
    text = summary(doc, Path("out.json"))
    assert "supply-chainsupply-chain" not in text
    assert "supply-chain  supply-chain" in text or "supply-chain supply-chain" in text


def test_p6_schema_describes_all_four_scopes():
    schema = json.loads((Path(__file__).parent.parent / "schema" / "findings.v1.json").read_text())
    text = json.dumps(schema)
    assert "scope (production|development|ci|build)" in text


# ---- P1 / criterion 15a: inventory.json says `compiled: source not available`


def test_c15a_inventory_json_marks_a_package_with_no_sources_jar(tmp_path: Path):
    from tests.test_sc_jvm import lockfile_target, run

    res = run(tmp_path, lockfile_target(tmp_path, "com.acme:evil:1.0"), Registry({}))
    inv = json.loads(res.artifacts[supply_chain.INVENTORY_PATH])
    dep = next(d for d in inv["dependencies"] if d["name"] == "com.acme:evil")
    assert dep["compiled"] == "source not available"
    assert [f for f in res.findings if f.kind == "supply-chain"] == []


def test_c15a_a_package_with_sources_has_no_compiled_field(tmp_path: Path):
    reg = Registry({PUBLIC: tgz({"package.json": "{}"})})
    target = tmp_path / "proj"
    target.mkdir()
    (target / "package-lock.json").write_text(_npm_lock(PUBLIC))
    res = supply_chain.run(ctx(target, reg, tmp_path))
    inv = json.loads(res.artifacts[supply_chain.INVENTORY_PATH])
    assert "compiled" not in inv["dependencies"][0]


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://cdn.jsdelivr.net/cocoa/Specs/d/a/2/A/1/A.podspec.json", True),
        ("https://cdn.cocoapods.org/Specs/d/a/2/A/1/A.podspec.json", True),
        ("https://cdn.jsdelivr.net/cocoa/Specs/d/a/2/UIView%2BA/1/UIView%2BA.podspec.json", True),
        ("https://cdn.jsdelivr.net/npm/evil/A.podspec.json", False),
        ("https://cdn.jsdelivr.net/cocoa%2f..%2fnpm/evil/A.podspec.json", False),
        ("https://cdn.jsdelivr.net/cocoa/%252e%252e/npm/evil/A.podspec.json", False),
        ("https://cdn.jsdelivr.net/cocoa/%5c..%5cnpm/evil", False),
        ("https://cdn.jsdelivr.net/cocoa/../npm/evil/A.podspec.json", False),
        ("https://cdn.jsdelivr.net/cocoa/%2e%2e/npm/evil/A.podspec.json", False),
        ("https://cdn.jsdelivr.net/cocoa/..\\npm/evil", False),
        ("https://cdn.jsdelivr.net/cocoapods-evil/A", False),
        ("https://cdn.jsdelivr.net:8443/cocoa/Specs/A", False),
        ("https://cdn.jsdelivr.net.evil.example/cocoa/Specs/A", False),
        ("http://cdn.jsdelivr.net/cocoa/Specs/A", False),
    ],
)
def test_a_podspec_redirect_reaches_only_the_cocoapods_folder_of_jsdelivr(url: str, ok: bool):
    import urllib.request

    from assay.supply_chain.code.apple import COCOAPODS_CDN
    from assay.supply_chain.http import ALLOWED_HOSTS, HttpError, _HttpsOnlyRedirect

    req = urllib.request.Request("https://cdn.cocoapods.org/Specs/x")
    token = ALLOWED_HOSTS.set(COCOAPODS_CDN)
    try:
        if ok:
            assert _HttpsOnlyRedirect().redirect_request(req, None, 301, "", {}, url) is not None
        else:
            with pytest.raises(HttpError, match="refusing redirect"):
                _HttpsOnlyRedirect().redirect_request(req, None, 301, "", {}, url)
    finally:
        ALLOWED_HOSTS.reset(token)
