"""authenticated-target S4: the AJAX spider in every ZAP plan (criteria 18-20). Fake Docker; the
real run is in test_real_auth_login.py."""

from __future__ import annotations

from pathlib import Path

import yaml

from tests.test_auth_s1 import recipe_yaml, run_scan
from tests.test_auth_s2 import LOGIN, LoginDocker, login_dir, set_auth
from tests.test_s5_dynamic import entry

__all__ = ["login_dir"]


# S4: criteria 18-20
def test_every_plan_has_the_ajax_spider_after_the_spider_inside_the_plan_limit(
    login_dir: Path, tmp_path: Path
):
    for auth in (None, LOGIN):
        if auth is None:
            (login_dir / "assay.yaml").write_text(recipe_yaml(None))
        else:
            set_auth(login_dir, auth)
        docker = LoginDocker()
        doc, _ = run_scan(login_dir, tmp_path, docker, active=True)
        types = [j["type"] for j in docker.zap_plan["jobs"]]
        assert types.index("spiderAjax") == types.index("spider") + 1
        ajax = docker.zap_plan["jobs"][types.index("spiderAjax")]["parameters"]
        assert ajax["maxDuration"] == 5 and ajax["context"] == "assay"
        total = sum(
            j["parameters"].get("maxDuration", j["parameters"].get("maxScanDurationInMins", 0))
            for j in docker.zap_plan["jobs"]
            if j["type"] in ("spider", "spiderAjax", "passiveScan-wait", "activeScan")
        )
        assert docker.zap_plan["env"]["parameters"]["maxDuration"] > total * 60
        assert "zap: ajax spider" in entry(doc, "zap", "dast")["notes"]
        assert ("logoutAvoidance" in ajax) is (auth is not None)


def test_urls_the_ajax_spider_finds_land_in_dast_urls_txt(login_dir: Path, tmp_path: Path):
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    urls = (tmp_path / "f.run" / "dast" / "urls.txt").read_text()
    assert "http://web:80/robots.txt" in urls  # the export job feeds the file the stage keeps
    export = next(j for j in docker.zap_plan["jobs"] if j["type"] == "export")
    assert export["parameters"]["source"] == "all"  # every message, the AJAX spider's included
    types = [j["type"] for j in docker.zap_plan["jobs"]]
    assert types.index("spiderAjax") < types.index("export")


def test_the_zap_container_hands_the_plan_to_the_zap_user(login_dir: Path, tmp_path: Path):
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    create = next(c for c in docker.calls if c[:2] == ("container", "create") and "sh" in c)
    assert create[create.index("--user") + 1] == "root"
    assert "chown -R zap:zap /zap/wrk" in create[-1] and "--reuid=zap" in create[-1]


def test_yaml_plan_text_is_valid_yaml_with_special_characters(login_dir: Path, tmp_path: Path):
    users = {"user": {"username": "jim@x.io", "password": "p: 'q' #\"{x}\" 1234"}}
    set_auth(login_dir, {**LOGIN, "users": users})
    docker = LoginDocker()
    run_scan(login_dir, tmp_path, docker)
    ctx = docker.zap_plan["env"]["contexts"][0]
    assert ctx["users"][0]["credentials"]["password"] == "p: 'q' #\"{x}\" 1234"
    assert yaml.safe_load(yaml.safe_dump(docker.zap_plan)) == docker.zap_plan
