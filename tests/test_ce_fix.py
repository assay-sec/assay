"""cve-enrichment fix pass (review P1-P7): every test here failed before the fix and pins one
finding of the review. No network; every test runs under a temp
ASSAY_HOME."""

from __future__ import annotations

import gzip
import io
import json
import os
import stat
import subprocess
import sys
import textwrap
import time
import urllib.request
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from assay.cli import app
from assay.intel import cwe, fetch, nvd, resolve
from assay.intel import update as intel_update
from assay.intel.store import Store, checksum
from assay.pr_comment import build as pr_build
from assay.pr_comment import render as pr_render
from assay.supply_chain import http as http_mod
from assay.supply_chain.http import HttpError, Response
from tests import intel_support as sup
from tests.intel_support import GHSA, NOW, FakeHttp, intel_of, scan, seed
from tests.test_ce_s2 import make_doc

CLI = CliRunner()
CVE = "CVE-2021-44228"
MIB = 1024 * 1024


# P1: fetched fix text is never raw markdown -------------------------------------------------------


def test_p1_pr_comment_fix_versions_are_plain_versions_or_left_out(tmp_path: Path) -> None:
    doc, _ = make_doc(tmp_path)
    hostile = [
        "4.17.21",
        "@octocat",
        "@org/security",
        "[PWN](https://evil.example/x)",
        "![i](https://evil.example/p.png)",
        "<img src=x onerror=1>",
        "1.0`code`",
        "2.0 @octocat",
        "3.0.0-rc.1",
    ]
    for f in doc["findings"]:
        f["intel"]["fixed_in"] = [{"ecosystem": "Maven", "package": "p", "versions": hostile}]
    text = pr_render(pr_build("r1", doc))
    lines = [x for x in text.splitlines() if "CVE-2021-44228](" in x]
    assert lines
    for line in lines:
        assert line.endswith("fix 4.17.21, 3.0.0-rc.1"), line
        for fragment in ("@", "evil.example", "![", "<img", "`code`", "PWN"):
            assert fragment not in line, fragment


def test_p1_pr_comment_without_a_valid_version_has_no_fix_part(tmp_path: Path) -> None:
    doc, _ = make_doc(tmp_path)
    for f in doc["findings"]:
        f["intel"]["fixed_in"] = [
            {
                "ecosystem": "Maven",
                "package": "p",
                "versions": ["@octocat", "[x](https://e.example)"],
            }
        ]
    text = pr_render(pr_build("r1", doc))
    assert "octocat" not in text and "e.example" not in text
    assert " | fix" not in text and ": fix" not in text


def test_p1_terminal_show_strips_control_characters_from_a_fix_version(tmp_path: Path) -> None:
    rec = sup.lodash_record(fixed="4.17.21\x1b[31mRED\x07")
    seed(records={"GHSA-35jh-r3h4-6jhm": rec})
    out = CLI.invoke(app, ["intel", "show", "GHSA-35jh-r3h4-6jhm"])
    assert out.exit_code == 0, out.output
    assert "\x1b" not in out.output and "\x07" not in out.output


# P2: one odd record never breaks an update or a scan ------------------------------------------


def _record(**over: Any) -> dict[str, Any]:
    return {**sup.lodash_record(), **over}


@pytest.mark.parametrize(
    "over",
    [
        {"affected": 5},
        {"affected": {"a": 1}},
        {"affected": [5, None, "x"]},
        {"affected": [{"package": {"name": "a", "ecosystem": "npm"}, "ranges": 5}]},
        {"affected": [{"package": {"name": "a", "ecosystem": "npm"}, "ranges": [{"type": "S",
         "events": 7}]}]},
        {"aliases": 5, "severity": 7, "database_specific": {"cwe_ids": 3}},
    ],
)  # fmt: skip
def test_p2_trim_osv_survives_wrong_types(over: dict[str, Any]) -> None:
    out = fetch.trim_osv(_record(**over), "GHSA-35jh-r3h4-6jhm")
    assert isinstance(out["affected"], list)
    json.dumps(out)


def test_p2_zero_introduced_survives_the_trim_and_in_range_gets_it() -> None:
    rec = _record(
        affected=[
            {
                "package": {"name": "lodash", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": 0}, {"fixed": "4.17.21"}, {"bogus": 1}, {}],
                    }
                ],
            }
        ]
    )
    trimmed = fetch.trim_osv(rec, "GHSA-35jh-r3h4-6jhm")
    events = trimmed["affected"][0]["ranges"][0]["events"]
    assert events == [{"introduced": "0"}, {"fixed": "4.17.21"}]
    assert resolve.affected_check([trimmed], "npm", "lodash", "4.0.0") == "yes"
    assert resolve.affected_check([trimmed], "npm", "lodash", "4.17.21") == "no"


def test_p2_a_deeply_nested_body_is_one_failure_and_the_other_sources_still_run() -> None:
    deep = b"[" * 200000
    http = FakeHttp(
        {fetch.KEV_URL: deep, fetch.EPSS_URL: sup.epss_gz(), fetch.CWE_URL: sup.cwe_zip()}
    )
    res = intel_update.update(Store(), http, NOW, ["kev", "epss", "cwe"])
    assert not res.ok
    assert [f.split(":")[1].strip() for f in res.failures] == ["kev"]
    assert any(x.startswith("epss") for x in res.lines) and any(
        x.startswith("cwe") for x in res.lines
    )


def test_p2_osv_deep_and_odd_records_fail_one_id_and_the_next_is_fetched() -> None:
    ids = ["GHSA-2222-2222-2222", "GHSA-3333-3333-3333", "GHSA-4444-4444-4444", GHSA]
    good = json.dumps(sup.osv_record(GHSA)).encode()
    odd = json.dumps({"id": "GHSA-3333-3333-3333", "affected": 5, "aliases": 7}).encode()
    http = FakeHttp(
        {
            fetch.OSV_URL + ids[0]: b"[" * 200000,
            fetch.OSV_URL + ids[1]: odd,
            fetch.OSV_URL + ids[2]: b"[" * 100,
            fetch.OSV_URL + GHSA: good,
        }
    )
    store = Store()
    res = intel_update.update(store, http, NOW, ["osv"], ids=ids)
    assert store.get_osv(GHSA) is not None
    assert store.get_osv("GHSA-3333-3333-3333") is not None  # the odd record is trimmed, kept
    assert [f for f in res.failures if "GHSA-2222" in f] and [
        f for f in res.failures if "4444" in f
    ]
    assert len(res.failures) == 2


@pytest.mark.parametrize("error", [RecursionError, TypeError, ValueError, MemoryError])
def test_p2_a_source_that_raises_is_isolated_exit_one_with_every_other_source_tried(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    def boom(_http: Any) -> Any:
        raise error("x")

    monkeypatch.setattr(fetch, "fetch_kev", boom)
    http = FakeHttp({fetch.EPSS_URL: sup.epss_gz(), fetch.CWE_URL: sup.cwe_zip()})
    res = intel_update.update(Store(), http, NOW, ["kev", "epss", "cwe"])
    assert res.failures == [f"intel: kev: unexpected data ({error.__name__})"]
    assert len(res.lines) == 2


def test_p2_cli_update_with_a_bomb_exits_one_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http = FakeHttp({fetch.KEV_URL: b"[" * 200000, fetch.EPSS_URL: sup.epss_gz()})
    monkeypatch.setattr(intel_update, "default_http", lambda: http)
    res = CLI.invoke(app, ["intel", "update", "--source", "kev", "--source", "epss"])
    assert res.exit_code == 1
    assert "Traceback" not in res.output and "epss  fresh" in res.output


def test_p2_one_failing_finding_costs_one_block_not_the_whole_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed()
    real = resolve.build

    def flaky(finding: Any, own: Any, data: Any) -> Any:
        if finding["id"] == f"{1:016x}":
            raise RuntimeError("one odd record")
        return real(finding, own, data)

    monkeypatch.setattr(resolve, "build", flaky)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(1), sup.supply(2)], intel=True)
    assert intel_of(doc, 1) is None and intel_of(doc, 2)["status"] == "found"


# P3: `intel show CWE-n` -----------------------------------------------------------------------


def test_p3_show_cwe_uses_the_cached_list() -> None:
    seed(cwe=True, when=datetime.now(UTC))  # fetched today, so the list is never stale
    out = CLI.invoke(app, ["intel", "show", "CWE-502"])
    assert out.exit_code == 0, out.output
    assert "CWE-502" in out.output and "not cached" not in out.output
    data = json.loads(CLI.invoke(app, ["intel", "show", "CWE-89", "--json"]).output)
    assert data["status"] == "found" and data["cwe_names"]["CWE-89"]


def test_p3_show_cwe_without_the_list_is_not_cached_exit_one() -> None:
    seed(cwe=False)
    out = CLI.invoke(app, ["intel", "show", "CWE-502"])
    assert out.exit_code == 1 and "not cached" in out.output
    seed(cwe=True)
    assert CLI.invoke(app, ["intel", "show", "CWE-99999"]).exit_code == 1


# P4: two runs at once -------------------------------------------------------------------------

_WORKER = textwrap.dedent(
    """
    import sys
    from datetime import UTC, datetime
    from assay.intel.store import Store
    worker = sys.argv[1]
    store = Store()
    now = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
    body = open(sys.argv[2], "rb").read()
    for i in range(25):
        store.mark_not_found(f"GHSA-{worker}{worker}{worker}{worker}-aaaa-{i:04d}", now)
        store.put_source("kev", body, "https://x", now.date())
        store.mark_nvd_attempt(f"CVE-2099-{worker}{i:03d}", now)
    """
)


def test_p4_parallel_writers_lose_no_manifest_entry_and_never_crash(tmp_path: Path) -> None:
    vd = tmp_path / "vd"
    big = tmp_path / "kev.bin"
    big.write_bytes(os.urandom(2 * MIB))
    env = {**os.environ, "ASSAY_VULNDB_DIR": str(vd)}
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", _WORKER, w, str(big)],
            env=env,
            stderr=subprocess.PIPE,
            text=True,
        )
        for w in "abcd"
    ]
    errors = [p.communicate()[1] for p in procs]
    assert [p.returncode for p in procs] == [0, 0, 0, 0], errors
    store = Store(vd)
    manifest = store.manifest()
    assert len(manifest["not_found"]) == 100 and len(manifest["nvd_attempts"]) == 100
    assert store.read_source("kev") is not None and store.warnings == []
    assert not [p for p in vd.iterdir() if p.name.endswith(".tmp")]


def test_p4_the_temp_name_is_not_fixed(tmp_path: Path) -> None:
    from assay.home import write_private

    target = tmp_path / "x.json"
    (tmp_path / "x.json.tmp").symlink_to(tmp_path / "victim")
    write_private(target, "ok")
    assert target.read_text() == "ok" and not (tmp_path / "victim").exists()


# P5: integrity, dates, caps -------------------------------------------------------------------


def _rewrite(path: Path, **changes: Any) -> None:
    data = json.loads(path.read_text())
    data.update(changes)
    data["checksum"] = checksum(data)
    path.write_text(json.dumps(data))


def test_p5_a_record_edited_by_hand_is_not_cached_with_a_warning() -> None:
    store = seed()
    path = store.root / "osv" / f"{GHSA}.json"
    data = json.loads(path.read_text())
    data["affected"] = []
    path.write_text(json.dumps(data))  # the old checksum stays
    fresh = Store(store.root)
    assert fresh.get_osv(GHSA) is None
    assert any("integrity" in w for w in fresh.warnings)


def test_p5_a_record_without_a_checksum_or_corrupt_is_not_cached() -> None:
    store = seed()
    path = store.root / "osv" / f"{GHSA}.json"
    data = json.loads(path.read_text())
    del data["checksum"]
    path.write_text(json.dumps(data))
    assert Store(store.root).get_osv(GHSA) is None
    path.write_text("{")
    fresh = Store(store.root)
    assert fresh.get_osv(GHSA) is None and fresh.warnings


def test_p5_the_same_for_an_nvd_record() -> None:
    store = Store()
    store.put_nvd(CVE, {"id": CVE, "cvss": [], "cwe_ids": []}, NOW.date())
    assert store.get_nvd(CVE) is not None
    path = store.root / "nvd" / f"{CVE}.json"
    data = json.loads(path.read_text())
    data["cwe_ids"] = ["CWE-79"]
    path.write_text(json.dumps(data))
    fresh = Store(store.root)
    assert fresh.get_nvd(CVE) is None and any("integrity" in w for w in fresh.warnings)


def test_p5_a_record_that_is_a_link_is_not_read(tmp_path: Path) -> None:
    store = seed()
    path = store.root / "osv" / f"{GHSA}.json"
    other = tmp_path / "other.json"
    other.write_text(path.read_text())
    path.unlink()
    path.symlink_to(other)
    fresh = Store(store.root)
    assert fresh.get_osv(GHSA) is None and any("link" in w for w in fresh.warnings)


def test_p5_an_invalid_fetched_date_is_not_cached_and_show_prints_no_traceback() -> None:
    store = seed()
    _rewrite(store.root / "osv" / f"{GHSA}.json", fetched="2026-13-45")
    res = CLI.invoke(app, ["intel", "show", GHSA])
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert res.exit_code == 1 and "Traceback" not in res.output and "not cached" in res.output
    assert "invalid date" in res.output


def test_p5_a_future_fetched_date_is_never_fresh_forever(tmp_path: Path) -> None:
    store = seed()
    _rewrite(store.root / "osv" / f"{GHSA}.json", fetched="9999-12-31")
    repo = tmp_path / "r"
    repo.mkdir()
    res, doc = scan(repo, [sup.supply(2)], intel=True)
    assert intel_of(doc, 2)["status"] != "found"
    assert "future" in res.err
    assert Store(store.root).record_age_ok(GHSA, NOW.date(), 7) is False


def test_p5_a_future_source_date_is_not_used(tmp_path: Path) -> None:
    store = seed()
    manifest = store.manifest()
    manifest["sources"]["kev"]["fetched"] = "9999-12-31"
    (store.root / "manifest.json").write_text(json.dumps(manifest))
    assert Store(store.root).state("kev", NOW.date(), 7) == "stale"
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.sca(1, cve="CVE-2021-44228")], intel=True)
    block = intel_of(doc, 1)
    assert block is None or block["kev"] is None


def test_p5_a_hundred_thousand_aliases_are_capped_and_a_scan_stays_fast(tmp_path: Path) -> None:
    store = seed()
    huge = {**sup.osv_record(), "aliases": [f"CVE-2020-{i:06d}" for i in range(100000)]}
    store.put_osv(GHSA, huge, NOW.date())  # what a hand edit can write (with a valid checksum)
    started = time.monotonic()
    got = Store(store.root).get_osv(GHSA)
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.supply(2)], intel=True)
    assert got is not None and len(got["aliases"]) <= 50
    assert intel_of(doc, 2) is not None and time.monotonic() - started < 10


def test_p5_trim_osv_and_closure_cap_the_lists() -> None:
    rec = _record(aliases=[f"CVE-2020-{i:06d}" for i in range(100000)])
    assert len(fetch.trim_osv(rec, "GHSA-35jh-r3h4-6jhm")["aliases"]) == 50
    records = {"GHSA-35jh-r3h4-6jhm": {"aliases": [f"CVE-2020-{i:06d}" for i in range(5000)]}}
    assert len(resolve.closure(["GHSA-35jh-r3h4-6jhm"], records.get)) <= 62


# P6: the literals, pinned at their boundaries -------------------------------------------------


@pytest.mark.parametrize(
    ("source", "cap"),
    [("kev", 8 * MIB), ("epss", 32 * MIB), ("osv", 1 * MIB), ("cwe", 16 * MIB), ("nvd", 4 * MIB)],
)
def test_p6_size_cap_boundary_per_source(source: str, cap: int) -> None:
    url = {
        "kev": fetch.KEV_URL,
        "epss": fetch.EPSS_URL,
        "osv": fetch.OSV_URL + GHSA,
        "cwe": fetch.CWE_URL,
        "nvd": f"{fetch.NVD_URL}?cveId={CVE}",
    }[source]
    assert fetch.CAPS[source] == cap
    for size, ok in ((cap - 1, True), (cap, True), (cap + 1, False)):
        http = FakeHttp({url: Response(200, b"x" * size)})
        if ok:
            assert len(fetch.get(http, source, url).body) == size
        else:
            with pytest.raises(fetch.FetchError, match="size cap"):
                fetch.get(http, source, url)


def _epss_of(total: int) -> bytes:
    head = b"#model_version:v2025.03.14,score_date:2026-11-21T00:00:00Z\ncve,epss,percentile\n"
    row = b"CVE-1999-0001,0.1,0.2\n"
    pad = total - len(head) - len(row)
    return gzip.compress(head + row + b"0" * pad, compresslevel=1)


def test_p6_epss_unzipped_boundary() -> None:
    cap = 128 * MIB
    assert cap == fetch.EPSS_UNZIPPED_CAP
    assert fetch.epss_rows(_epss_of(cap - 1))[1] is None
    assert fetch.epss_rows(_epss_of(cap))[1] is None
    assert "128 MiB" in str(fetch.epss_rows(_epss_of(cap + 1))[1])


def _zip_of(size: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        archive.writestr("cwec.xml", b"0" * size)
    return buf.getvalue()


def test_p6_cwe_zip_and_unzipped_boundaries() -> None:
    assert (cwe.ZIP_CAP, cwe.XML_CAP) == (16 * MIB, 64 * MIB)
    with pytest.raises(cwe.CweError, match="not a zip"):  # at the cap it is read, not refused
        cwe.unzip(b"x" * (16 * MIB))
    with pytest.raises(cwe.CweError, match="16 MiB size cap"):
        cwe.unzip(b"x" * (16 * MIB + 1))
    assert len(cwe.unzip(_zip_of(64 * MIB - 1))) == 64 * MIB - 1
    assert len(cwe.unzip(_zip_of(64 * MIB))) == 64 * MIB
    with pytest.raises(cwe.CweError, match="64 MiB"):
        cwe.unzip(_zip_of(64 * MIB + 1))


@pytest.mark.parametrize(("age", "status"), [(6, "found"), (7, "found"), (8, "offline_stale")])
def test_p6_staleness_boundary_by_default_in_the_scan(
    tmp_path: Path, age: int, status: str
) -> None:
    seed()  # fetched on NOW
    repo = tmp_path / "r"
    repo.mkdir()
    _, doc = scan(repo, [sup.supply(2)], intel=True, now=NOW + timedelta(days=age))
    assert intel_of(doc, 2)["status"] == status


@pytest.mark.parametrize(("age", "status"), [(6, "found"), (7, "found"), (8, "offline_stale")])
def test_p6_staleness_boundary_for_a_cwe_only_block(tmp_path: Path, age: int, status: str) -> None:
    seed(cwe=True)
    data = _data(NOW + timedelta(days=age))
    block = resolve.build_cwe(["CWE-89"], data)
    assert block is not None and block["status"] == status


def _data(today_dt: Any) -> resolve.Data:
    from assay.intel.annotate import load_data

    return load_data(Store(), [["CWE-89"]], today_dt.date(), 7)


@pytest.mark.parametrize(("age", "state"), [(6, "fresh"), (7, "fresh"), (8, "stale")])
def test_p6_store_state_boundary(age: int, state: str) -> None:
    store = seed()
    assert store.state("kev", (NOW + timedelta(days=age)).date(), 7) == state


@pytest.mark.parametrize(("age", "refetched"), [(6, False), (7, False), (8, True)])
def test_p6_update_default_max_age_is_seven_days(age: int, refetched: bool) -> None:
    store = seed()
    http = FakeHttp({fetch.KEV_URL: sup.kev_bytes()})
    intel_update.update(store, http, NOW + timedelta(days=age), ["kev"], only_stale=True)
    assert bool(http.calls) is refetched


def test_p6_config_and_cli_default_max_age_is_seven() -> None:
    from assay import cli_intel
    from assay.config import IntelConfig

    assert IntelConfig().max_age_days == 7
    assert cli_intel._max_age() == 7


@pytest.mark.parametrize(
    ("seconds", "recent"), [(24 * 3600 - 1, True), (24 * 3600, False), (-5, False)]
)
def test_p6_the_24_hour_marks_nvd_attempt_and_not_found(seconds: int, recent: bool) -> None:
    store = Store()
    store.mark_nvd_attempt(CVE, NOW)
    store.mark_not_found(GHSA, NOW)
    later = NOW + timedelta(seconds=seconds)
    assert store.nvd_attempted_recently(CVE, later) is recent
    assert store.recently_not_found(GHSA, later) is recent


class Clock:
    """A fake clock: the first call (the deadline) returns 0, later calls start at `offset`."""

    def __init__(self, offset: float = 0.0) -> None:
        self.now, self.offset, self.calls = 0.0, offset, 0
        self.slept: list[float] = []

    def __call__(self) -> float:
        self.calls += 1
        if self.calls == 2:
            self.now += self.offset
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _ids(n: int) -> list[str]:
    return [f"CVE-2099-{1000 + i}" for i in range(n)]


def _run_nvd(n: int, key: str | None, clock: Clock, root: Path) -> FakeHttp:
    answer = (Path(__file__).parent / "fixtures/intel/nvd_CVE-2021-44228.json").read_bytes()
    http = FakeHttp(
        {f"{fetch.NVD_URL}?cveId={i}": answer.replace(CVE.encode(), i.encode()) for i in _ids(n)}
    )
    intel_update.update(
        Store(root), http, NOW, ["nvd"], ids=_ids(n), nvd_key=key, clock=clock, sleep=clock.sleep
    )
    return http


@pytest.mark.parametrize(
    ("limit", "key"),
    [(5, None), (50, "0a1b2c3d-4e5f-6789-abcd-ef0123456789")],
)
def test_p6_rate_limit_boundary_without_and_with_a_key(
    limit: int, key: str | None, tmp_path: Path
) -> None:
    assert (nvd.LIMIT_NO_KEY, nvd.LIMIT_WITH_KEY) == (5, 50)
    for n, waits in ((limit - 1, 0), (limit, 0), (limit + 1, 1)):
        clock = Clock()
        http = _run_nvd(n, key, clock, tmp_path / f"s{n}")
        assert len(http.calls) == n and len(clock.slept) == waits, (n, clock.slept)
        assert clock.slept in ([], [30.0])


@pytest.mark.parametrize(("offset", "ceiling", "requests"), [(0, 300.0, 55), (1, 300.0, 50)])
def test_p6_nvd_ceiling_is_300_seconds(
    offset: float, ceiling: float, requests: int, tmp_path: Path
) -> None:
    assert ceiling == nvd.CEILING_S and nvd.WINDOW_S == 30.0
    http = _run_nvd(100, None, Clock(offset), tmp_path)
    assert len(http.calls) == requests


def test_p6_a_read_stops_one_byte_past_the_cap_and_waits_30_seconds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    class Resp:
        status = 200

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def read(self, n: int) -> bytes:
            seen["limit"] = n
            return b"{}"

    class Opener:
        def open(self, req: Any, timeout: float) -> Resp:
            seen["timeout"] = timeout
            return Resp()

    monkeypatch.setattr(http_mod, "_OPENER", Opener())
    fetch.get(http_mod.urllib_http, "osv", fetch.OSV_URL + GHSA)
    assert seen == {"limit": fetch.CAPS["osv"] + 1, "timeout": 30.0}
    assert http_mod.READ_LIMITS.get() is None  # reset after the call


def test_p6_a_redirect_to_a_port_is_refused() -> None:
    handler = http_mod._HttpsOnlyRedirect()
    req = urllib.request.Request("https://api.osv.dev/v1/vulns/x")
    token = http_mod.ALLOWED_HOSTS.set(frozenset({"api.osv.dev"}))
    try:
        with pytest.raises(HttpError, match="port"):
            handler.redirect_request(req, None, 302, "Found", {}, "https://api.osv.dev:444/x")
    finally:
        http_mod.ALLOWED_HOSTS.reset(token)


# P7 and info ------------------------------------------------------------------------------------


def test_p7_the_vulndb_directories_are_created_0700(tmp_path: Path) -> None:
    store = Store(tmp_path / "home" / "vulndb")
    store.put_source("kev", b"{}", "https://x", NOW.date())
    store.put_osv(GHSA, {"id": GHSA}, NOW.date())
    store.put_nvd(CVE, {"id": CVE}, NOW.date())
    for sub in ("", "osv", "nvd"):
        mode = stat.S_IMODE((store.root / sub).stat().st_mode)
        assert mode == 0o700, (sub, oct(mode))
    for path in (store.root / "manifest.json", store.root / "kev.json"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_info_the_dead_nvd_attempt_constant_is_gone() -> None:
    assert not hasattr(nvd, "ATTEMPT_HOURS")
