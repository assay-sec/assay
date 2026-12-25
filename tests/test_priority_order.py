"""priority-order S2-S5 (criteria 11-26): ordering, the comment lines, overview, finding, report."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from assay import pr_comment
from assay.gate import Baseline
from assay.insight.finding import build_finding_detail, render_finding
from assay.insight.overview import build_overview, rank_top, render_overview
from tests.test_pf_s1 import doc


def mk(n: int, severity: str = "high", kind: str = "sast", **extra: Any) -> dict[str, Any]:
    f: dict[str, Any] = {
        "id": f"{n:016x}",
        "kind": kind,
        "severity": severity,
        "state": "needs_validation",
        "title": f"t{n}",
        "sources": [{"tool": "x", "rule_id": "r"}],
        "location": {"path": f"src/{n}.py"},
    }
    f.update(extra)
    return f


KEV = {"v": 1, "status": "found", "canonical": "CVE-2021-23337", "kev": {"listed": True}}
EPSS = {
    "v": 1,
    "status": "found",
    "canonical": "CVE-2021-23337",
    "kev": {"listed": True},
    "epss": {"score": 0.61, "percentile": 0.9},
}


def image(n: int, severity: str = "high", fixed: str | None = None, name: str = "py:3") -> dict:
    return mk(
        n,
        severity,
        "image",
        cve=f"CVE-2024-{n}",
        state="confirmed",
        location={"image": name, "package": f"p{n}", "fixed_version": fixed},
    )


def ids(items: list[dict[str, Any]]) -> list[str]:
    return [i["id"] for i in items]


def test_kev_high_before_plain_critical() -> None:  # criterion 11
    plain, hot = mk(1, "critical"), mk(2, "high", intel=KEV)
    assert ids(rank_top([plain, hot], scored=True)) == [hot["id"], plain["id"]]


def test_equal_scores_fall_back_to_the_old_key_then_id() -> None:  # criterion 12
    a, b = mk(3, "high", title="b"), mk(4, "high", title="a")
    assert ids(rank_top([a, b], scored=True)) == [b["id"], a["id"]]  # title ascending, as before
    c, d = mk(6, "high", title="same"), mk(5, "high", title="same")
    assert ids(rank_top([c, d], scored=True)) == [d["id"], c["id"]]  # then the id


def test_base_image_goes_after_code() -> None:  # criterion 13
    crit_image, low_code = image(7, "critical"), mk(8, "low")
    assert ids(rank_top([crit_image, low_code], scored=True)) == [low_code["id"], crit_image["id"]]


def comment(findings: list[dict], base: list[dict] | None = None) -> tuple[dict, str]:
    model = pr_comment.build("r", doc(findings), None if base is None else Baseline("b", doc(base)))
    return model, pr_comment.render(model)


def test_top_risks_suffix() -> None:  # criterion 14
    f = mk(9, "medium", "sca", cve="CVE-2021-23337", intel=EPSS)
    f["location"] = {"path": "package-lock.json", "package": "x", "fixed_version": "4.2.17"}
    _, text = comment([f, mk(10, "low")])
    assert "(KEV, EPSS 0.61, fix 4.2.17)" in text
    top = text.split("### Top risks")[1]
    assert top.count("(KEV") == 1


def test_finding_detail_carries_the_priority(tmp_path: Path) -> None:  # criterion 15
    f = mk(11, "medium", "sca", cve="CVE-2021-23337", intel=EPSS)
    f["location"] = {"path": "p.json", "package": "x", "fixed_version": "4.2.17", "direct": True}
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(doc([f])))
    detail = build_finding_detail(tmp_path, path, f["id"])
    assert set(detail["priority"]) == {"score", "band", "why"}
    assert detail["priority"]["score"] == 88
    text = render_finding(detail)
    assert "priority: 88 (critical)" in text and "+25 kev" in text and "+40 severity" in text


def test_nothing_changes_for_the_gate_or_counts() -> None:  # criteria 16, 17
    fs = [mk(1, "critical"), mk(2, "high", intel=KEV), image(3, "critical"), mk(4, "low")]
    before = json.dumps(fs, sort_keys=True)
    _, text = comment(fs)
    assert json.dumps(fs, sort_keys=True) == before
    assert "critical 2, high 1, medium 0, low 1, info 0" in text


def test_image_summary_line_and_rows_stay() -> None:  # criteria 18, 19
    unfixed = [image(100 + i, "high" if i < 12 else "medium") for i in range(371)]
    model, text = comment([*unfixed, *[mk(i, "low") for i in range(1, 6)]])
    line = "`py:3`: 371 image packages with CVEs and no fix available (0 critical, 12 high)"
    assert text.count(line) == 1
    top = text.split("### Top risks")[1]
    assert not {f["id"] for f in unfixed} & set(ids(model["top"]))
    assert top.index(line) > top.index("t5")
    assert "high 12, medium 359" in text or "medium 359" in text  # the totals count every row
    assert len(unfixed) == 371


def test_fixed_image_ranks_before_unfixed_ones() -> None:  # criterion 20
    unfixed = [image(100 + i, "high") for i in range(20)]
    fixed = image(600, "medium", fixed="1.2.3")
    model, text = comment([*unfixed, fixed, mk(1, "low")])
    top = ids(model["top"])
    assert top[0] == mk(1, "low")["id"] and top[1] == fixed["id"]
    assert "20 image packages with CVEs and no fix available" in text
    assert "21 image packages" not in text


def run_doc(findings: list[dict]) -> dict:
    return {
        **doc(findings),
        "run": {"exit_code": 0, "finished_at": "2026-11-23T10:00:00Z", "id": "r"},
        "target": {"commit": "abc", "source": "."},
    }


def test_overview_lists_base_images_and_stale(tmp_path: Path) -> None:  # criteria 22, 25
    stale = [
        mk(
            200 + i,
            "low",
            "supply-chain",
            rule_id="dependency-stale",
            location={"path": "agent-skills/package-lock.json", "package": f"p{i}"},
        )
        for i in range(65)
    ]
    fs = [image(1, "critical"), image(2, "high"), *stale]
    run = tmp_path / ".assay" / "runs" / "r"
    run.mkdir(parents=True)
    path = run / "findings.json"
    path.write_text(json.dumps(run_doc(fs)))
    over = build_overview(tmp_path, path)
    assert over["base_images"] == [
        {"image": "py:3", "count": 2, "critical": 1, "high": 1, "os": 0, "lang": 0}
    ]
    assert over["stale_dependencies"] == [{"path": "agent-skills/package-lock.json", "count": 65}]
    text = render_overview(over)
    assert "py:3: 2 image packages with CVEs and no fix available (1 critical, 1 high)" in text
    assert "agent-skills/package-lock.json: 65 packages unmaintained for a long time" in text
    assert not {t["id"] for t in over["top"]} & {s["id"] for s in stale}
    assert all("priority" in t for t in over["top"])


def test_stale_one_line_and_rows_stay() -> None:  # criteria 23, 24
    stale = [
        mk(
            300 + i,
            "low",
            "supply-chain",
            rule_id="dependency-stale",
            location={"path": "agent-skills/package-lock.json", "package": f"p{i}"},
        )
        for i in range(65)
    ]
    new = mk(1, "high")
    model, text = comment([new, *stale], base=stale)  # the stale rows were already in the baseline
    line = "`agent-skills/package-lock.json`: 65 packages unmaintained for a long time (0 new)"
    assert text.count(line) == 1
    assert ids(model["new"]) == [new["id"]]
    assert "low 65" in text  # the totals still count every row
    assert len(stale) == 65 and all(s["severity"] == "low" for s in stale)


def test_intel_hint_once_and_not_with_intel() -> None:  # criterion 26
    hint = "KEV/EPSS not loaded: run assay intel update for exploitation data"
    _, off = comment([mk(1, "high"), mk(2, "low"), image(3, "high", fixed="1.0")])
    assert off.count(hint) == 1
    _, on = comment([mk(1, "high", intel=KEV)])
    assert hint not in on


def test_fixable_only_report(tmp_path: Path) -> None:  # criterion 21
    from tests.test_report_s1 import doc as rdoc
    from tests.test_report_s1 import finding as rfinding
    from tests.test_report_s1 import report

    fixed = rfinding(
        1, "sca", location={"path": "p.json", "package": "x", "fixed_version": "1.2.3"}
    )
    nofix = rfinding(2, "sca", location={"path": "p.json", "package": "y", "fixed_version": None})
    document = rdoc([fixed, nofix])
    code, _, _, every = report(tmp_path, document)
    assert code == 0 and fixed["id"] in every and nofix["id"] in every
    assert "view-note" not in every
    code, out, _, only = report(tmp_path, document, fixable_only=True)
    assert code == 0
    assert fixed["id"] in only and nofix["id"] not in only
    assert "left out 1 image/dependency findings without a fixed version (1 sca)" in only
    assert "left out" in out
    on_disk = json.loads((tmp_path / "findings.json").read_text())
    assert len(on_disk["findings"]) == 2


def test_docs_hold_the_table_and_the_sections() -> None:  # criterion 27
    root = Path(__file__).parent.parent
    ref = (root / "docs" / "reference.md").read_text()
    assert "| In the CISA KEV catalog (needs intel) | +25 |" in ref
    assert "base-image" in ref and "--fixable-only" in ref
    assert "### What to fix first" in (root / "docs" / "getting-started.md").read_text()
    assert "--fixable-only" in (root / "README.md").read_text()


# fix pass on PR #104 (blocker 1): an exploited image package is not base-image noise
def kev_image(n: int = 900, severity: str = "critical") -> dict[str, Any]:
    return {**image(n, severity), "intel": KEV}


def test_kev_image_is_scored_and_banded_like_any_other() -> None:
    from assay.insight import priority as prio

    result = prio.priority(kev_image())
    assert result["score"] == 100 and result["band"] == "critical"
    assert any("not treated as base-image noise" in w["text"] for w in result["why"])
    plain_image = image(901, "critical")
    assert prio.priority(plain_image)["score"] == 30
    assert prio.priority(plain_image)["band"] == "base-image"


def test_kev_image_is_not_last_in_rank_top_or_overview() -> None:
    kevimg, medium, low = kev_image(), mk(1, "medium"), mk(2, "low")
    assert ids(rank_top([kevimg, medium, low], scored=True))[0] == kevimg["id"]
    assert ids(rank_top([medium, low, kevimg], scored=True))[0] == kevimg["id"]


def test_kev_image_outranks_a_plain_high_code_finding_in_top_risks() -> None:
    kevimg, high = kev_image(), mk(1, "high")
    model, text = comment([high, kevimg, image(902, "critical")])
    assert ids(model["top"])[0] == kevimg["id"]
    assert "KEV" in text.split("### Top risks")[1]
    # the unfixed image without KEV still goes after code (AD-245) and stays a summary line
    assert ids(model["top"])[1] == high["id"]
    assert "`py:3`: 1 image package" in text


def test_epss_boundary_scores_and_prints_consistently() -> None:
    from assay.insight import priority as prio

    block = {"v": 1, "status": "found", "canonical": "CVE-2021-23337"}
    for score, capped, label in ((0.4999, True, "0.4999"), (0.5, False, "0.5")):
        f = {
            **image(903, "critical"),
            "intel": {**block, "epss": {"score": score, "percentile": 0.9}},
        }
        result = prio.priority(f)
        assert (result["band"] == "base-image") is capped
        assert f"EPSS {label}" in prio.suffix(result)
    low = {**image(904, "critical"), "intel": {**block, "epss": {"score": 0.4999}}}
    assert prio.priority(low)["score"] == 30


# fix pass on PR #104 (blocker 2): a stale row the PR introduces stays in the New list
def stale_row(n: int, path: str = "package-lock.json", days: int | None = 1095) -> dict[str, Any]:
    extra = {"evidence": f"the newest release is from 2020, more than {days} days before this run"}
    return mk(
        n,
        "low",
        "supply-chain",
        rule_id="dependency-stale",
        location={"path": path, "package": f"p{n}"},
        **(extra if days else {}),
    )


def test_new_stale_row_stays_in_new_and_is_marked_in_the_summary() -> None:
    base = [stale_row(1), stale_row(2), stale_row(3)]
    head = [*base, stale_row(4)]
    model, text = comment(head, base=base)
    assert ids(model["new"]) == [stale_row(4)["id"]]
    assert "No new findings" not in text
    assert "### New (1)" in text and "low 4 (+1)" in text
    assert "`package-lock.json`: 4 packages unmaintained for 1095 days or more (1 new)" in text


def test_stale_without_a_baseline_is_one_line_with_the_count() -> None:
    _, text = comment([stale_row(1), stale_row(2)])
    assert "`package-lock.json`: 2 packages unmaintained for 1095 days or more" in text
    assert "new)" not in text and "### New" not in text


def test_stale_threshold_unknown_says_no_number() -> None:
    _, text = comment([stale_row(1, days=None)])
    assert "1 package unmaintained for a long time" in text


# fix pass on PR #104 (should-fix a): the advice follows the Trivy class of the package
def klass_image(n: int, klass: str | None, name: str = "py:3") -> dict[str, Any]:
    f = image(n, "high", name=name)
    if klass:
        f["location"] = {**f["location"], "class": klass}
    return f


def test_base_image_line_follows_the_package_class() -> None:
    from assay.insight import priority as prio

    def line(*fs: dict[str, Any]) -> str:
        return prio.base_image_line(prio.base_images(fs)[0])

    assert line(klass_image(1, "os-pkgs")) == (
        "py:3: 1 image package with CVEs and no fix available (0 critical, 1 high); "
        "a newer base image may carry the fix"
    )
    assert line(klass_image(1, "lang-pkgs"), klass_image(2, "lang-pkgs")).endswith(
        "(0 critical, 2 high); update the dependency in the image"
    )
    mixed = line(klass_image(1, "os-pkgs"), klass_image(2, "lang-pkgs"))
    assert "newer base image may carry the fix for OS packages" in mixed
    assert "update the dependency in the image for language packages" in mixed
    old = line(klass_image(1, None))
    assert old == "py:3: 1 image package with CVEs and no fix available (0 critical, 1 high)"


def test_trivy_keeps_the_result_class_on_image_findings() -> None:
    from assay.tools import trivy

    text = Path("tests/fixtures/trivy/image-nginx.json").read_text()
    found = trivy.parse_image(text, "nginx")
    assert found and {f.location["class"] for f in found} == {"os-pkgs"}
    schema = json.loads(Path("schema/findings.v1.json").read_text())
    props = schema["$defs"]["finding"]["properties"]["location"]["properties"]
    assert "class" in props


def test_fixable_only_keeps_every_code_finding(tmp_path: Path) -> None:
    from tests.test_report_s1 import doc as rdoc
    from tests.test_report_s1 import finding as rfinding
    from tests.test_report_s1 import report

    code = rfinding(1, "sast", location={"path": "a.py", "line": 3})
    secret = rfinding(2, "secret", location={"path": "b.env", "line": 1})
    img = rfinding(3, "image", location={"image": "py:3", "package": "libc"})
    nofix = rfinding(4, "sca", location={"path": "p.json", "package": "y", "fixed_version": None})
    _, _, _, only = report(tmp_path, rdoc([code, secret, img, nofix]), fixable_only=True)
    assert code["id"] in only and secret["id"] in only
    assert img["id"] not in only and nofix["id"] not in only
    assert "left out 2 image/dependency findings without a fixed version (1 image, 1 sca)" in only


def test_summary_lines_put_data_in_code_spans() -> None:  # no autolink from an image or a path
    evil = image(950, "high", name="https://evil.example/x")
    evil_lock = stale_row(951, path="www.evil.example/package-lock.json")
    _, text = comment([evil, evil_lock, mk(1, "low")])
    assert "`https://evil.example/x`: 1 image package" in text
    assert "`www.evil.example/package-lock.json`: 1 package unmaintained" in text
    outside = re.sub(r"`[^`]*`", "", text)  # nothing outside a code span can autolink
    assert "evil.example" not in outside


def test_intel_hint_not_shown_for_code_only_findings() -> None:
    hint = "KEV/EPSS not loaded: run assay intel update for exploitation data"
    _, text = comment([mk(1, "high"), mk(2, "low")])
    assert "### Top risks" in text and hint not in text


def test_docs_table_and_code_constants_agree() -> None:
    """The factor table in docs/reference.md is parsed and compared with the code constants."""
    from assay.insight import priority as prio

    ref = (Path(__file__).parent.parent / "docs" / "reference.md").read_text()
    section = ref.split("## Priority: what to fix first")[1].split("\n## ")[0]
    rows = {}
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and len(cells) == 2 and not set(cells[0]) <= {"-", " "}:
            rows[cells[0]] = cells[1]

    def nums(label: str) -> list[float]:
        (cell,) = (v for k, v in rows.items() if k.startswith(label))
        return [float(n) for n in re.findall(r"-?\d+(?:\.\d+)?", cell)]

    assert nums("Severity") == [prio.BASE[s] for s in ("critical", "high", "medium", "low", "info")]
    assert nums("In the CISA KEV") == [prio.KEV_POINTS]
    (epss_label,) = (k for k in rows if k.startswith("EPSS"))
    assert [float(n) for n in re.findall(r"\d+\.\d+", epss_label)] == [
        prio.EPSS_HIGH,
        prio.EPSS_MID,
    ]
    assert nums("EPSS") == [prio.EPSS_HIGH_POINTS, prio.EPSS_MID_POINTS]
    assert nums("A replayed PoC") == [prio.POC_POINTS]
    assert nums("A fixed version exists") == [prio.FIX_POINTS]
    assert nums("Development-scope") == [prio.DEVELOPMENT_POINTS]
    assert nums("Direct dependency") == [prio.DIRECT_POINTS]
    assert nums("Noise hint") == [prio.NOISE_POINTS]
    assert nums("Image finding without") == [prio.BASE_IMAGE_CAP]
    bands = re.search(r"Bands: 80 or more critical, 60 high, 40 medium, 20 low", section)
    assert bands and tuple(f for f, _ in prio.BANDS) == (80, 60, 40, 20)
