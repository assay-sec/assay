"""param-xss S1, criteria 1-9 and 12-13: the discovery rules, pure, from the plan's values."""

from __future__ import annotations

import json

import pytest

from assay import params as p
from assay.params_names import BUILTIN_NAMES

BASE = "http://juice-shop:3000"


def test_c1_select_paths_caps_names_and_counts() -> None:
    urls = "\n".join(f"{BASE}/p{i:02d}?a=1" for i in range(31))
    urls += f"\nhttp://other:3000/a\n{BASE}/main.js\n{BASE}/logo.png\n{BASE}/site.css"
    urls += f"\n{BASE}/rest/products/search?q=a\n{BASE}/rest/products/search?q=b"
    sel = p.select_paths(urls, BASE, 20)
    assert sel.off_origin == 1 and sel.static == 3
    assert len(sel.paths) == 20 and sel.paths == sorted(sel.paths)
    assert len(sel.cut) == 12 and sel.cut == sorted(sel.cut)  # 32 paths: 31 + one search path
    one = p.select_paths(
        f"{BASE}/rest/products/search?q=a\n{BASE}/rest/products/search?q=b", BASE, 5
    )
    assert one.paths == ["/rest/products/search"]


def test_c1_31_paths_20_selected_11_named() -> None:
    urls = "\n".join(f"{BASE}/p{i:02d}" for i in range(31))
    sel = p.select_paths(urls, BASE, 20)
    assert len(sel.paths) == 20 and len(sel.cut) == 11


def test_c2_candidate_names() -> None:
    text = "q\ndebug\ndebug\n-x\na b\n\n" + "n" * 65 + "\nok_1\n"
    got = p.candidate_names(text, {"q"}, 1000)
    assert got.names == ["debug", "ok_1"]
    many = p.candidate_names("\n".join(f"n{i}" for i in range(2000)), set(), 1000)
    assert len(many.names) == 1000 and many.cut == 1000


def test_c3_builtin_list_is_at_most_150_plain_names() -> None:
    assert 0 < len(BUILTIN_NAMES) <= 150
    assert all(p.NAME_PATTERN.match(n) for n in BUILTIN_NAMES)


def test_c4_batches_markers_and_url_limit() -> None:
    names = [f"n{i}" for i in range(100)]
    batches = p.make_batches(names, "/x", 40)
    assert [len(b) for b in batches] == [40, 40, 20]
    assert p.make_batches(names, "/x", 40) == batches
    assert p.marker("debug") == "asy" + __import__("hashlib").sha256(b"debug").hexdigest()[:8]
    assert len(p.marker("debug")) == 11
    long = ["a" * 60 + str(i) for i in range(40)]
    split = p.make_batches(long, "/x", 40)
    assert len(split) > 1
    for batch in split:
        assert len("/x?" + p.query_of([n for n, _ in batch])) <= 2000


def test_c5_baseline_stats() -> None:
    ok = p.baseline_stats([(200, 1000), (200, 1004), (200, 1002)])
    assert ok.stable and ok.median == 1002 and ok.jitter == 4
    assert not p.baseline_stats([(200, 1000), (200, 1000), (503, 1000)]).stable
    bad = p.baseline_stats([(200, 1000), (200, 1300), (200, 1100)])
    assert not bad.stable and bad.reason == "unstable baseline"


def test_c6_differs() -> None:
    base = p.baseline_stats([(200, 1000), (200, 1004), (200, 1002)])
    assert not p.differs(base, 200, 1018) and p.differs(base, 200, 1019)
    assert p.differs(base, 404, 1002) and not p.differs(base, 200, 1002)


def test_c7_reflection_and_echo() -> None:
    batch = [(n, p.marker(n)) for n in ("debug", "callback", "x")]
    echoes, hit = p.analyze_reflection(batch, f"hello {p.marker('debug')}")
    assert not echoes and hit == ["debug"]
    echoes, hit = p.analyze_reflection(batch, " ".join(m for _, m in batch))
    assert echoes and hit == []
    single = p.analyze_reflection(batch[:1], p.marker("debug"))
    assert single == (False, ["debug"])


def _probe(changing: set[str], counter: list[int]):
    def probe(names: list[str]) -> bool:
        counter[0] += 1
        return bool(changing & set(names))

    return probe


def test_c8_bisect() -> None:
    names = [f"n{i}" for i in range(40)]
    count = [0]
    got = p.bisect(names, _probe({"n17"}, count))
    assert got.accepted == ["n17"] and count[0] <= 12 and not got.unresolved
    two = p.bisect(names, _probe({"n3", "n30"}, [0]))
    assert sorted(two.accepted) == ["n3", "n30"]
    none = p.bisect(names, _probe(set(), [0]))
    assert none.accepted == [] and none.unresolved == [names]


def test_c8_budget_spent_leaves_unresolved() -> None:
    got = p.bisect(["a", "b", "c", "d"], lambda names: None)
    assert got.accepted == [] and got.unresolved == [["a", "b", "c", "d"]]


def test_c9_check_request() -> None:
    assert p.check_request("http://juice-shop:3000/x?a=1", BASE)
    for bad in (
        "http://juice-shop:3001/x",
        "http://juice-shop.evil:3000/x",
        "https://juice-shop:3000/x",
        "http://127.0.0.1:3000/x",
    ):
        with pytest.raises(p.RefusedURL):
            p.check_request(bad, BASE)
    assert p.USER_AGENT.startswith("assay-param-discovery/")


def test_c13_note_and_discovered_shape() -> None:
    note = p.coverage_note(12, 3, 20, 460, 0, 0, 0)
    assert note == (
        "params: 12 names accepted on 3 of 20 paths; 460 requests; 0 paths, 0 names and "
        "0 unresolved batches not tested"
    )
    results = [
        {"path": "/b", "names": [{"name": "z", "how": "reflected", "status": 200, "length": 1}]},
        {"path": "/a", "names": [{"name": "y", "how": "differs", "status": 200, "length": 1},
                                 {"name": "x", "how": "reflected", "status": 200, "length": 1}]},
        {"path": "/c", "names": []},
    ]  # fmt: skip
    doc = p.build_discovered(results, {"paths": [], "names": 0, "requests": 0})
    assert doc["version"] == 1 and [x["path"] for x in doc["paths"]] == ["/a", "/b"]
    assert [n["name"] for n in doc["paths"][0]["names"]] == ["x", "y"]
    json.dumps(doc)


def _app(accept: set[str], echo: bool = False, drift: bool = False):
    from urllib.parse import parse_qs, urlsplit

    def send(url: str) -> p.Response:
        q = parse_qs(urlsplit(url).query)
        body = "page"
        if echo:
            body += urlsplit(url).query
        else:
            body += "".join(p.marker(n) for n in q if n in accept)
        return p.Response(200, len(body), 3, body)

    return send


def _plan(names: list[str], max_requests: int = 1500) -> dict:
    return {"base_url": BASE, "path": "/search", "names": names, "batch_size": 40,
            "max_requests": max_requests}  # fmt: skip


def test_run_path_reflected_name_and_request_lines() -> None:
    names = [f"n{i}" for i in range(100)] + ["debug"]
    res = p.run_path(_plan(names), _app({"debug"}))
    assert [n["name"] for n in res["names"]] == ["debug"]
    assert res["names"][0]["how"] == "reflected"
    assert len(res["requests"]) == 3 + 3  # baseline + batches of 40, 40, 21
    assert all(set(r) == {"batch", "path", "status", "length", "ms"} for r in res["requests"])


def test_run_path_echoing_page_accepts_nothing_by_reflection() -> None:
    res = p.run_path(_plan([f"n{i}" for i in range(80)]), _app(set(), echo=True))
    assert res["echoes_query"] and not [n for n in res["names"] if n["how"] == "reflected"]


def _echo_app(real: dict[str, tuple[int, str]] | None = None):
    """A page that prints its whole query; `real` maps a name to (status, extra body) when that
    name is in the query."""
    from urllib.parse import parse_qs, urlsplit

    real = real or {}

    def send(url: str) -> p.Response:
        query = urlsplit(url).query
        body = "page" + (f" you sent: {query}" if query else "")
        status = 200
        for name in parse_qs(query):
            if name in real:
                status = real[name][0]
                body += real[name][1]
        return p.Response(status, len(body.encode()), 3, body)

    return send


def test_c7_echoing_page_with_long_names_accepts_nothing() -> None:
    names = [f"param_name_{i}" for i in range(80)]
    res = p.run_path(_plan(names), _echo_app())
    assert res["echoes_query"] and res["names"] == [] and res["unresolved"] == []
    assert len(res["requests"]) == 3 + 2  # baseline and two batches, no bisection


def test_c7_echoing_page_still_accepts_a_name_that_really_differs() -> None:
    names = [f"param_name_{i}" for i in range(80)]
    by_body = p.run_path(_plan(names), _echo_app({"param_name_41": (200, "x" * 400)}))
    assert [n["name"] for n in by_body["names"]] == ["param_name_41"]
    assert by_body["names"][0]["how"] == "differs"
    by_status = p.run_path(_plan(names), _echo_app({"param_name_7": (500, "")}))
    assert [n["name"] for n in by_status["names"]] == ["param_name_7"]


def test_run_path_budget_names_what_was_not_sent() -> None:
    res = p.run_path(_plan([f"n{i}" for i in range(100)], max_requests=4), _app(set()))
    assert len(res["requests"]) == 4 and len(res["not_tested"]) == 60


def test_run_path_unstable_baseline_is_skipped() -> None:
    calls = [0]

    def flaky(url: str) -> p.Response:
        calls[0] += 1
        return p.Response(200 if calls[0] % 3 else 503, 100, 1, "x")

    res = p.run_path(_plan(["a"]), flaky)
    assert res["skipped"] == "unstable baseline"


def test_run_path_refuses_other_origin() -> None:
    plan = _plan(["a"])
    plan["path"] = "@evil.example/x"
    with pytest.raises(p.RefusedURL):
        p.run_path(plan, _app(set()))
