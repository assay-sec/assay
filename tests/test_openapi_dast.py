"""openapi-dast (criteria 1-16): the recipe keys, the guarded reader, the ZAP job and the sqlmap
body. No Docker: the stage wiring (criterion 17) is not built yet,
so the recipe refuses the keys."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from assay.config import RunRecipe
from assay.dynamic import openapi, zapplan
from assay.tools import sqlmap as sm

BASE = "http://app:8080"


def recipe(**extra: Any) -> RunRecipe:
    return RunRecipe.model_validate({"compose": "docker-compose.yml", "base_url": BASE, **extra})


def test_c1_openapi_key_is_rejected_until_the_stage_is_wired() -> None:
    # changed from "accepted on the base origin": F1 of the PR 115 review, the stage reads nothing
    for kwargs in ({"openapi": "/openapi.json"}, {"openapi_file": "docs/api.yaml"}):
        with pytest.raises(ValidationError, match="is not wired into the DAST stage yet"):
            recipe(**kwargs)
    with pytest.raises(ValidationError, match=r"run\.openapi is not wired.*T-25.*remove it"):
        recipe(openapi="/o.json")
    with pytest.raises(ValidationError, match=r"run\.openapi_file is not wired"):
        recipe(openapi_file="o.json")


def test_c1_check_openapi_ref_is_closed_to_the_base_origin() -> None:
    assert openapi.check_openapi_ref("/openapi.json", BASE) == "/openapi.json"
    ok = "http://app:8080/v3/api-docs"
    assert openapi.check_openapi_ref(ok, BASE) == ok
    bad = (
        "http://evil.example/x.json",
        "http://app:9999/x.json",
        "https://app:8080/x",
        "//evil.com/x",
        "/\\evil.com",
        "/a\nb",
        "/a\x00b",
        "/a b",
        "/x?y=1",
        "/x#f",
        "http://u:p@app:8080/x",
        "ftp://app:8080/x",
        "",
    )
    for value in bad:
        with pytest.raises(ValueError):
            openapi.check_openapi_ref(value, BASE)


def test_c2_check_openapi_file_is_a_relative_path_inside_the_repo(tmp_path) -> None:
    assert openapi.check_openapi_file("docs/api.yaml") == "docs/api.yaml"
    for bad in ("/etc/passwd", "../x.yaml", "a/../../x.yaml", "", "a\nb.yaml", "~/x"):
        with pytest.raises(ValueError):
            openapi.check_openapi_file(bad)
    (tmp_path / "real.yaml").write_text("openapi: 3.0.0\n")
    (tmp_path / "link.yaml").symlink_to(tmp_path / "real.yaml")
    (tmp_path / "d").mkdir()
    (tmp_path / "linkdir").symlink_to(tmp_path / "d")
    (tmp_path / "d" / "f.yaml").write_text("x")
    assert openapi.check_openapi_file("real.yaml", tmp_path) == "real.yaml"
    for bad in ("link.yaml", "linkdir/f.yaml", "d", "missing.yaml"):
        with pytest.raises(ValueError):
            openapi.check_openapi_file(bad, tmp_path)


SPEC = {
    "openapi": "3.0.3",
    "paths": {
        "/users": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/User"}}
                    }
                }
            },
            "get": {"parameters": [{"name": "q", "in": "query"}]},
        },
        "/login": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string", "example": "bob"},
                                    "age": {"type": "integer", "default": 7},
                                    "password": {"type": "string"},
                                },
                            }
                        }
                    }
                }
            }
        },
    },
    "components": {
        "schemas": {
            "User": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "age": {"type": "integer"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "api_key": {"type": "string"},
                },
            }
        }
    },
}


def test_c3_over_5_mib_is_refused() -> None:
    blob = b" " * (5 * 1024 * 1024 + 1)
    with pytest.raises(openapi.OpenApiError, match="document is over 5242880 bytes"):
        openapi.load(blob)


def test_c4_depth_and_alias_bombs_are_openapi_errors_not_crashes() -> None:
    deep = b'{"openapi":"3.0.0","x":' + b"[" * 300 + b"]" * 300 + b"}"
    with pytest.raises(openapi.OpenApiError):
        openapi.load(deep)
    bomb = "a: &a [1,1,1,1,1,1,1,1,1,1]\n" + "".join(
        f"{chr(98 + i)}: &{chr(98 + i)} [{','.join('*' + chr(97 + i) for _ in range(10))}]\n"
        for i in range(8)
    )
    with pytest.raises(openapi.OpenApiError):
        openapi.load(("openapi: 3.0.0\n" + bomb).encode())


def test_c4_yaml_and_json_both_load() -> None:
    assert openapi.load(json.dumps(SPEC).encode())["openapi"] == "3.0.3"
    assert openapi.load(b"openapi: 3.1.0\npaths: {}\n")["openapi"] == "3.1.0"
    assert openapi.load(b'{"swagger": "2.0", "paths": {}}')["swagger"] == "2.0"


def test_c5_external_ref_is_refused() -> None:
    spec = {"openapi": "3.0.0", "paths": {"/a": {"$ref": "http://evil.example/p.yaml#/x"}}}
    with pytest.raises(openapi.OpenApiError, match=r"external \$ref: http://evil.example/p.yaml"):
        openapi.load(json.dumps(spec).encode())
    spec = {"openapi": "3.0.0", "x": {"$ref": "other.yaml#/y"}}
    with pytest.raises(openapi.OpenApiError, match="external"):
        openapi.load(json.dumps(spec).encode())


def test_c6_not_an_openapi_document() -> None:
    with pytest.raises(openapi.OpenApiError, match="not an OpenAPI 3 or Swagger 2 document"):
        openapi.load(b'{"hello": 1}')
    with pytest.raises(openapi.OpenApiError):
        openapi.load(b"[1, 2]")


def _plan(**kw: Any) -> dict[str, Any]:
    limits = zapplan.PlanLimits(spider_min=1, passive_wait_min=1, active_min=None)
    return zapplan.build_plan(BASE, limits, **kw)


def test_c8_openapi_job_comes_before_the_spiders() -> None:
    jobs = _plan(openapi=("url", "http://app:8080/v3/api-docs"))["jobs"]
    types = [j["type"] for j in jobs]
    assert types.index("openapi") < types.index("spider")
    assert jobs[types.index("openapi")] == {
        "type": "openapi",
        "parameters": {
            "context": "assay",
            "targetUrl": BASE,
            "apiUrl": "http://app:8080/v3/api-docs",
        },
    }
    job = _plan(openapi=("file", "/zap/wrk/openapi.json"))["jobs"][0]
    assert (
        job["parameters"]["apiFile"] == "/zap/wrk/openapi.json"
        and "apiUrl" not in job["parameters"]
    )


def test_c9_no_openapi_leaves_the_plan_unchanged() -> None:
    assert _plan() == _plan(openapi=None)
    assert "openapi" not in [j["type"] for j in _plan()["jobs"]]


def test_c10_logged_in_import_runs_as_the_user() -> None:
    login = zapplan.ZapLogin(
        BASE + "/login", "json", "u", "p", "token", "Authorization: Bearer {token}",
        "status:401", {"a": ("a", "b")},
    )  # fmt: skip
    jobs = _plan(login=login, openapi=("url", BASE + "/o.json"))["jobs"]
    job = next(j for j in jobs if j["type"] == "openapi")
    assert job["parameters"]["user"] == "user"


def test_c11_export_still_follows_the_import() -> None:
    types = [j["type"] for j in _plan(openapi=("url", BASE + "/o.json"))["jobs"]]
    assert types.index("openapi") < types.index("export") < types.index("report")


def targets() -> openapi.BodyTargets:
    return openapi.body_targets(SPEC, BASE)


def test_c12_json_body_targets_use_placeholders_only() -> None:
    got = [t for t in targets().targets if t.url == BASE + "/users"]
    assert [t.params for t in got] == [("name",), ("age",), ("tags",)]
    assert json.loads(got[0].body) == {"name": "1", "age": 1, "tags": ["1"]}
    assert got[0].content_type == "application/json"


def test_c13_form_body() -> None:
    got = [t for t in targets().targets if t.url == BASE + "/login"]
    assert got[0].body == "name=1&age=1" and got[0].content_type.endswith("urlencoded")


def test_c14_credential_named_fields_are_left_out_and_counted() -> None:
    bt = targets()
    names = {p for t in bt.targets for p in t.params}
    assert not names & {"password", "api_key"} and bt.credential_fields == 2
    assert all("bob" not in t.body and "7" not in t.body.split("=")[-1] for t in bt.targets)


def test_c16_cap_and_origin() -> None:
    many = {"openapi": "3.0.0", "paths": {}}
    for n in range(80):
        many["paths"][f"/p{n}"] = {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {"a": {"type": "string"}}}
                        }
                    }
                }
            }
        }
    assert len(openapi.body_targets(many, BASE).targets) == 50
    assert all(t.url.startswith(BASE + "/") for t in openapi.body_targets(many, BASE).targets)


LIMITS = sm.Limits(level=1, risk=1)


def test_c15_data_flag_is_in_the_closed_argv() -> None:
    t = sm.Target(BASE + "/users", ("name",), body='{"name": "1"}')
    argv = sm.build_argv(t, LIMITS)
    assert argv[argv.index("--data") + 1] == '{"name": "1"}'
    assert argv.index("--data") == argv.index("-u") + 2
    sm.check_argv(argv, BASE)
    plain = sm.build_argv(sm.Target(BASE + "/u?x=1", ("x",)), LIMITS)
    assert "--data" not in plain


@pytest.mark.parametrize(
    "bad",
    ["name=bob", '{"name": "bob"}', "a=1&b=$(id)", "x" * 3000, "not json", '["1"]', ""],
)
def test_c15_other_data_values_are_refused(bad: str) -> None:
    argv = sm.build_argv(sm.Target(BASE + "/users", ("name",), body="name=1"), LIMITS)
    argv[argv.index("--data") + 1] = bad
    with pytest.raises(sm.ArgvRefused):
        sm.check_argv(argv, BASE)


def test_c15_data_value_forms_that_pass() -> None:
    for ok in ('{"a": "1", "b": 1, "c": ["1"], "d": {"e": "1"}}', "a=1&b=1"):
        argv = sm.build_argv(sm.Target(BASE + "/users", ("a",), body=ok), LIMITS)
        sm.check_argv(argv, BASE)


@pytest.mark.docker
def test_c17_stage_wiring_against_a_real_zap() -> None:  # pragma: no cover - needs Docker
    pytest.skip("the stage is not wired: the recipe refuses `run.openapi` (see the first test)")


# F4 of the PR 115 review: every coverage loss is counted and noted, and an unsafe field name
# is skipped alone


def _op(schema: dict[str, Any], ctype: str = "application/json") -> dict[str, Any]:
    return {"post": {"requestBody": {"content": {ctype: {"schema": schema}}}}}


def _doc(paths: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"openapi": "3.0.0", "paths": paths, **extra}


def _obj(**props: Any) -> dict[str, Any]:
    return {"type": "object", "properties": {k: {"type": v} for k, v in props.items()}}


def test_f4_cap_overflow_is_counted_and_noted() -> None:
    paths = {f"/p{n}": _op(_obj(a="string")) for n in range(80)}
    bt = openapi.body_targets(_doc(paths), BASE)
    assert len(bt.targets) == 50 and bt.over_cap == 30
    assert any("30 body targets over the cap of 50" in n for n in bt.notes)


def test_f4_one_of_and_any_of_are_counted_not_silent() -> None:
    paths = {
        "/a": _op({"oneOf": [_obj(x="string"), _obj(y="string")]}),
        "/b": _op({"anyOf": [_obj(x="string")]}),
    }
    bt = openapi.body_targets(_doc(paths), BASE)
    assert not bt.targets and bt.composed == 2
    assert any("2 bodies use oneOf/anyOf" in n for n in bt.notes)


def test_f4_all_of_is_merged() -> None:
    schema = {"allOf": [_obj(a="string"), {"$ref": "#/components/schemas/B"}]}
    doc = _doc({"/m": _op(schema)}, components={"schemas": {"B": _obj(b="integer")}})
    bt = openapi.body_targets(doc, BASE)
    assert [t.params for t in bt.targets] == [("a",), ("b",)]
    assert json.loads(bt.targets[0].body) == {"a": "1", "b": 1}


def test_f4_swagger2_in_body_is_read() -> None:
    doc = {
        "swagger": "2.0",
        "consumes": ["application/json"],
        "paths": {
            "/s": {
                "post": {"parameters": [{"in": "body", "name": "b", "schema": _obj(k="string")}]}
            }
        },
    }
    bt = openapi.body_targets(doc, BASE)
    assert [t.params for t in bt.targets] == [("k",)] and bt.targets[0].url == BASE + "/s"


def test_f4_path_parameters_and_other_media_are_counted() -> None:
    paths = {
        "/u/{id}": _op(_obj(a="string")),
        "/x": _op({"type": "string"}, "application/xml"),
    }
    bt = openapi.body_targets(_doc(paths), BASE)
    assert not bt.targets and bt.templated_paths == 1 and bt.other_media == 1
    assert any("1 operations on {param} paths" in n for n in bt.notes)
    assert any("1 bodies in a media type other than" in n for n in bt.notes)


def test_f4_nested_credential_fields_are_counted() -> None:
    schema = {"type": "object", "properties": {"user": _obj(name="string", password="string")}}
    bt = openapi.body_targets(_doc({"/n": _op(schema)}), BASE)
    assert bt.credential_fields == 1 and bt.targets
    assert "password" not in bt.targets[0].body


def test_f4_unsafe_field_names_are_skipped_alone() -> None:
    props = {"--os-shell": "string", "a b": "string", "ok": "string", "also_ok": "integer"}
    for ctype in ("application/json", "application/x-www-form-urlencoded"):
        bt = openapi.body_targets(_doc({"/q": _op(_obj(**props), ctype)}), BASE)
        assert sorted(t.params for t in bt.targets) == [("also_ok",), ("ok",)]
        assert bt.unsafe_names == 2
        assert any("2 field names skipped" in n for n in bt.notes)
        for t in bt.targets:
            assert "--os-shell" not in t.body and "a b" not in t.body
            argv = sm.build_argv(sm.Target(t.url, t.params, body=t.body), sm.Limits(1, 1))
            sm.check_argv(argv, BASE)  # no sibling is refused for another field's name
