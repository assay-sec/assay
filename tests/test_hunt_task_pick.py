"""hunt-task-pick: a finding in a test path never takes a runtime slot (AD-454). No model."""

from __future__ import annotations

from assay.hunt import tasks
from tests.test_ht_s1 import URLS, doc, finding


def test_test_path_finding_does_not_take_slot_one() -> None:
    t = finding("t" * 16, "sast", "high", location={"path": "test/lib/tasks/stripe_rake_test.rb"})
    r = finding("r" * 16, "sast", "low", location={"path": "app/models/user.rb"})
    plan = tasks.build_plan(doc(t, r), URLS, ["user", "admin"], max_tasks=4)
    run = plan.runnable
    assert run[0].finding == "r" * 16
    assert "t" * 16 not in [x.finding for x in run]


def test_test_path_findings_sort_after_every_runtime_task() -> None:
    t = finding("t" * 16, "sast", "critical", location={"path": "spec/foo_spec.rb"})
    plan = tasks.build_plan(doc(t), URLS, ["user", "admin"], max_tasks=40)
    kinds = [x.kind for x in plan.runnable]
    assert kinds[-1] == "finding" and kinds.count("finding") == 1
    assert all(k == "endpoint" for k in kinds[:-1])


def test_test_path_finding_alone_runs_last_and_is_noted() -> None:
    t = finding("t" * 16, "sast", "high", location={"path": "tests/a.py"})
    plan = tasks.build_plan(doc(t), None, [], max_tasks=3)
    (only,) = plan.tasks
    assert only.reason is None and "test path" in only.hypothesis


def test_test_path_finding_over_cap_is_counted_not_dropped() -> None:
    ts = [
        finding(f"{i:016d}", "sast", "high", location={"path": f"test/t{i}_test.rb"})
        for i in range(5)
    ]
    plan = tasks.build_plan(doc(*ts), URLS, ["user", "admin"], max_tasks=3)
    cut = [x for x in plan.tasks if x.kind == "finding" and x.reason == "over_task_cap"]
    assert len(cut) == 5


def test_runtime_finding_keeps_slot_one_and_plain_path_has_no_note() -> None:
    r = finding("r" * 16, "sast", "low", location={"path": "app/models/user.rb"})
    plan = tasks.build_plan(doc(r), URLS, ["user"], max_tasks=4)
    assert plan.runnable[0].finding == "r" * 16
    assert "test path" not in plan.runnable[0].hypothesis


def test_ad455_checked_endpoint_tasks_come_before_unchecked_in_the_same_group() -> None:
    urls = "http://web/a?q=1\nhttp://web/b?user_id=2\n"
    plan = tasks.build_plan(doc(), urls, ["user", "admin"], max_tasks=40)
    order = [(t.cls, t.path) for t in plan.runnable]
    assert order == [
        ("sqli", "/a"),
        ("sqli", "/b"),
        ("xss_reflected", "/a"),
        ("xss_reflected", "/b"),
        ("access_control", "/b"),
    ]


def test_ad455_checked_finding_task_comes_before_unchecked_of_the_same_severity() -> None:
    other = finding("0" * 16, "sast", "high")  # no CWE: class other, no check
    sqli = finding("f" * 16, "sast", "high", references={"cwe": ["CWE-89"]})
    low = finding("1" * 16, "sast", "low", references={"cwe": ["CWE-89"]})
    plan = tasks.build_plan(doc(other, low, sqli), None, [], max_tasks=40)
    assert [t.finding for t in plan.runnable] == ["f" * 16, "0" * 16, "1" * 16]


def test_ad455_group_still_beats_the_check() -> None:
    d = doc(
        finding("c" * 16, "dast", "low", location={"url": "http://web/dast/9", "method": "GET"})
    )
    urls = "http://web/a?q=1\nhttp://web/dast/9\n"
    plan = tasks.build_plan(d, urls, ["user", "admin"], max_tasks=40)
    ends = [(t.cls, t.path) for t in plan.runnable if t.kind == "endpoint"]
    assert ends == [("access_control", "/dast/9"), ("sqli", "/a"), ("xss_reflected", "/a")]


# -- AD-456: `[` and `]` in parameter names only ----------------------------------------------

NESTED = "saved_search[criteria][city]"


def test_ad456_a_rails_nested_param_plans_as_a_normal_task() -> None:
    urls = f"http://web/price-drops?{NESTED}=x&saved_search%5Bcriteria%5D%5Bzip%5D=1\n"
    plan = tasks.build_plan(doc(), urls, [], max_tasks=40)
    assert plan.tasks and all(t.reason is None for t in plan.tasks)
    assert {t.param for t in plan.tasks} == {NESTED, "saved_search[criteria][zip]"}
    assert {t.cls for t in plan.tasks} == {"sqli", "xss_reflected"}


def test_ad456_the_bracket_name_reaches_the_brief_only_inside_the_nonce_frame() -> None:
    from assay.hunt import framing
    from assay.hunt.taskbrief import build_task_brief

    plan = tasks.build_plan(doc(), f"http://web/p?{NESTED}=x\n", [])
    brief = build_task_brief(doc(), plan.tasks[0], gen=lambda: "n0nce1234567890ab")
    assert brief is not None
    nonce = "n0nce1234567890ab"
    start, stop = brief.index(framing.begin(nonce, "task_data")), brief.index(framing.end(nonce))
    assert brief.count(NESTED) == 2  # the parameter line and the hypothesis, both framed
    assert start < brief.index(NESTED) and brief.rindex(NESTED) < stop


def test_ad456_brackets_stay_unsafe_everywhere_else() -> None:
    assert not tasks.safe_text(NESTED)
    plan = tasks.build_plan(doc(), "http://web/a[1]/b?q=1\n", [])
    assert [t.reason for t in plan.tasks] == ["unsafe_target_text"] * 2
    f = finding("d" * 16, "sast", "high", rule_id="r[1]")
    assert [t.reason for t in tasks.build_plan(doc(f), None, []).tasks] == ["unsafe_target_text"]
    f = finding("e" * 16, "sast", "high", location={"path": "app/[id].rb"})
    assert [t.reason for t in tasks.build_plan(doc(f), None, []).tasks] == ["unsafe_target_text"]


def test_ad456_a_param_name_with_any_other_disallowed_char_is_still_unsafe() -> None:
    for bad in ("a b[c]", "a[<b>]", "a[b]\nx", "a[b]{", 'a["b"]', "a[b]#", "a[" + "b" * 200 + "]"):
        assert not tasks.safe_param(bad), bad
    assert tasks.safe_param(NESTED) and tasks.safe_param("q") and not tasks.safe_param("")


def test_ad456_oracles_match_the_bracket_name_raw_and_percent_encoded() -> None:
    from assay.hunt import oracles
    from assay.hunt.taskrun import _has_param

    for query in (f"{NESTED}=<x>", "saved_search%5Bcriteria%5D%5Bcity%5D=<x>"):
        e = {"query": query, "req_body_head": ""}
        assert oracles._param_values(e, NESTED) == ["<x>"]
        assert _has_param(e, NESTED)


def test_ad456_the_twin_rewrites_a_bracket_name_raw_and_percent_encoded() -> None:
    from assay.hunt import twin

    ex = {"query": f"{NESTED}=1' OR 1=1", "req_body_head": ""}
    for key in (NESTED, "saved_search%5Bcriteria%5D%5Bcity%5D"):
        poc = f"curl -s '$TARGET_URL/p?{key}=1%27%20OR%201%3D1'"
        made = twin.plan(poc, ex, NESTED, "AB12")
        assert isinstance(made, twin.TwinPlan) and made.rewrites == 1, key
        assert "OR" not in made.script


def test_test_path_tail_stays_inside_the_one_third_cap() -> None:
    ts = [
        finding(f"{i:016d}", "sast", "high", location={"path": f"test/t{i}_test.rb"})
        for i in range(5)
    ]
    plan = tasks.build_plan(doc(*ts), None, [], max_tasks=6)  # cap = 2, no endpoint to fill slots
    assert len(plan.runnable) == 2
    assert [t.reason for t in plan.tasks].count("over_task_cap") == 3
    r = finding("r" * 16, "sast", "low", location={"path": "app/a.rb"})
    plan = tasks.build_plan(doc(r, *ts), None, [], max_tasks=6)  # the runtime finding uses one
    assert plan.runnable[0].finding == "r" * 16 and len(plan.runnable) == 2
