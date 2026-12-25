"""app-controls S2 (criteria 11-20): Checkov and kube-linter from recorded real output.

The recordings in `tests/fixtures/iac/recorded/` are the real stdout of Checkov 3.4.3 and
kube-linter 0.8.3 on the fixture tree `tests/fixtures/iac/` (see `docs/reference.md`)."""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from assay import repo_tool_config, severity
from assay.config import OPT_IN_TOOLS, TOOLS, default_tools
from assay.redact import Redactor
from assay.runner import Outcome
from assay.scan import BINARY_TOOLS, STATIC_TOOLS
from assay.tools import checkov, iac_copy, kube_linter
from assay.tools.base import ToolContext

FIX = Path(__file__).parent / "fixtures" / "iac"
REC = FIX / "recorded"
CKV = (REC / "checkov-3.4.3.json").read_text(encoding="utf-8")
CKV_EMPTY = (REC / "checkov-3.4.3-empty.json").read_text(encoding="utf-8")
CKV_PARSE = (REC / "checkov-3.4.3-parse-error.json").read_text(encoding="utf-8")
KL = (REC / "kube-linter-0.8.3.json").read_text(encoding="utf-8")
KL_WARN = (REC / "kube-linter-0.8.3-unparsed.stderr").read_text(encoding="utf-8")


def by_path(findings, path: str) -> list[str]:
    return sorted(f.rule_id for f in findings if f.location["path"] == path)


# -- criterion 11: opt in -------------------------------------------------------------------------


def test_both_engines_are_opt_in_and_known() -> None:
    for name in ("checkov", "kube-linter"):
        assert name in TOOLS and name in OPT_IN_TOOLS and name not in default_tools()
        assert name in BINARY_TOOLS
    assert {n for n, _k, _f in STATIC_TOOLS} >= {"checkov", "kube-linter"}


# -- criteria 12, 13: closed argv, offline ---------------------------------------------------------


def test_checkov_argv_is_closed_and_offline() -> None:
    argv = checkov.argv()
    assert argv[:3] == ["checkov", "-d", "."]
    assert "--skip-download" in argv and "--skip-results-upload" in argv
    frameworks = argv[argv.index("--framework") + 1].split(",")
    assert frameworks == [
        "kubernetes",
        "helm",
        "terraform",
        "cloudformation",
        "dockerfile",
        "gitlab_ci",
        "circleci_pipelines",
        "bitbucket_pipelines",
        "azure_pipelines",
        "argo_workflows",
    ]
    assert not any(f == "secrets" or f.startswith("sca_") for f in frameworks)
    assert argv[argv.index("-o") + 1] == "json"
    assert not any(a.startswith("--bc-api-key") or a.startswith("--prisma") for a in argv)
    assert checkov.OFFLINE_ENV == {
        "CKV_SKIP_PACKAGE_UPDATE_CHECK": "True",
        "BC_SKIP_MAPPING": "TRUE",
    }


def test_the_environment_each_engine_gets_beyond_path_is_pinned(tmp_path: Path) -> None:
    """AGENTS.md registers exactly these (AD-299): an added variable fails here."""
    assert checkov.OFFLINE_ENV == {
        "CKV_SKIP_PACKAGE_UPDATE_CHECK": "True",
        "BC_SKIP_MAPPING": "TRUE",
    }
    work = tmp_path / "w"
    work.mkdir()
    assert checkov.run_env(context(tmp_path, work, None)) == {
        "CKV_SKIP_PACKAGE_UPDATE_CHECK": "True",
        "BC_SKIP_MAPPING": "TRUE",
        "HOME": str(work / "checkov-home"),
    }
    root = tree(tmp_path)
    probe = Probe(kube_linter.pinned_version() or "", KL, 1)
    kube_linter.run(context(root, tmp_path / "w2", probe))
    assert probe.env is None  # kube-linter gets PATH and HOME only


def test_kube_linter_argv_is_closed() -> None:
    argv = kube_linter.argv(kube_linter.CONFIG, Path("/w/copy"))
    assert argv == [
        "kube-linter",
        "lint",
        "-v",
        "--config",
        str(kube_linter.CONFIG),
        "--format",
        "json",
        "/w/copy",
    ]
    assert kube_linter.CONFIG.is_file() and kube_linter.CONFIG.name == "kube-linter.yaml"


# -- criterion 14, 20: findings and severity from the recorded output ----------------------------


def test_checkov_recorded_findings_per_fixture() -> None:
    found, seen, errors = checkov.parse(CKV)
    assert errors == 0
    assert sorted(seen) == [
        "bitbucket_pipelines",
        "circleci_pipelines",
        "gitlab_ci",
        "kubernetes",
        "terraform",
    ]
    # Kubernetes: the privileged container is high, the `latest` tag medium by the map
    priv = by_path(found, "k8s/privileged.yaml")
    assert "CKV_K8S_16" in priv and "CKV_K8S_14" not in priv  # image has a fixed tag
    assert "CKV_K8S_14" in by_path(found, "k8s/deployment.yaml")
    sev = {(f.rule_id, f.location["path"]): f.severity for f in found}
    assert sev[("CKV_K8S_16", "k8s/privileged.yaml")] == "high"
    assert sev[("CKV_K8S_14", "k8s/deployment.yaml")] == "low"  # hygiene
    assert sev[("CKV_K8S_8", "k8s/deployment.yaml")] == "low"  # liveness probe: hygiene
    assert sev[("CKV_K8S_22", "k8s/deployment.yaml")] == "medium"  # not in the map: medium
    # Terraform RDS with storage_encrypted = false
    assert sev[("CKV_AWS_16", "terraform/rds.tf")] == "high"
    # CircleCI: only the `latest` image; the volatile orb and `curl | bash` are NOT flagged
    assert by_path(found, "circleci/.circleci/config.yml") == ["CKV_CIRCLECIPIPELINES_1"]
    # not flagged by Checkov at all (recorded, not implied): Service LoadBalancer, plain Secret,
    # Ingress, GitLab CI `curl | sh` and `node:latest`, Azure secret variable, Bitbucket
    # unpinned pipe, Jenkinsfile
    for path in (
        "k8s/service-lb.yaml",
        "k8s/secret.yaml",
        "k8s/ingress.yaml",
        "gitlab/.gitlab-ci.yml",
        "azure/azure-pipelines.yml",
        "bitbucket/bitbucket-pipelines.yml",
        "jenkins/Jenkinsfile",
    ):
        assert by_path(found, path) == [], path


def test_checkov_finding_shape() -> None:
    found, _seen, _errors = checkov.parse(CKV)
    one = next(f for f in found if f.rule_id == "CKV_K8S_16")
    assert one.kind == "iac" and one.state == "needs_validation"
    assert one.location == {"path": "k8s/privileged.yaml", "line": 1}
    assert one.sources[0].tool == "checkov"
    assert one.evidence is not None
    assert "kubernetes: CKV_K8S_16 on Deployment.shop.agent (k8s/privileged.yaml:1)" in one.evidence
    ids = [f.id for f in found]
    assert len(ids) == len(set(ids))


def test_finding_id_includes_the_tool_so_trivy_ids_do_not_collide() -> None:
    from assay.model import finding_id

    found, _s, _e = checkov.parse(CKV)
    one = next(f for f in found if f.rule_id == "CKV_AWS_16")
    assert one.id == finding_id("iac", ["checkov", "CKV_AWS_16", "terraform/rds.tf", 1])
    trivy_style = finding_id("iac", ["terraform/rds.tf", "CKV_AWS_16", 1])
    assert one.id != trivy_style


def test_checkov_empty_and_unparsed_outputs() -> None:
    found, seen, errors = checkov.parse(CKV_EMPTY)
    assert (found, seen, errors) == ([], {}, 0)
    assert "none" in checkov.coverage_note(seen)
    found, seen, errors = checkov.parse(CKV_PARSE)
    assert errors == 1 and sorted(seen) == ["terraform"]
    gap = checkov.unparsed_finding(errors)
    assert gap.rule_id == "checkov-unparsed-input" and gap.severity == "medium"
    # the id carries the file: a second broken file is never the one a baseline already knows
    one, two = checkov.unparsed_finding(1, "a.tf"), checkov.unparsed_finding(1, "b.tf")
    assert len({one.id, two.id, gap.id}) == 3 and one.location["path"] == "a.tf"
    assert [f.location["path"] for f in checkov.unparsed_findings(3, ["a.tf", "b.tf"])] == [
        "a.tf",
        "b.tf",
        ".",
    ]
    listed = (
        '{"check_type": "terraform", "results": {"parsing_errors": ["/w/x/b.tf", "/w/x/a.tf"]}}'
    )
    assert checkov.parse_error_paths(listed, Path("/w/x")) == ["a.tf", "b.tf"]
    assert "--quiet" in checkov.argv() and "--quiet" not in checkov.argv(names=True)
    assert (
        kube_linter.no_objects_finding(["a.yaml"]).id
        != kube_linter.no_objects_finding(["b.yaml"]).id
    )
    with pytest.raises(ValueError):
        checkov.parse("not json")


def test_checkov_hygiene_checks_are_low_and_security_checks_keep_their_rating() -> None:
    hygiene = [f"CKV_K8S_{n}" for n in (8, 9, 10, 11, 12, 13, 14, 15, 43, 31, 38, 40)]
    hygiene += [f"CKV_AWS_{n}" for n in (118, 129, 157, 226, 293, 353)]
    hygiene += ["CKV2_AWS_30", "CKV2_AWS_60"]
    assert {severity.checkov(r) for r in hygiene} == {"low"}
    assert {
        severity.checkov(r) for r in ("CKV_K8S_22", "CKV_K8S_23", "CKV_K8S_28", "CKV_K8S_37")
    } == {"medium"}
    assert severity.checkov("CKV_AWS_161") == "medium"  # IAM database authentication
    for rule in (
        "CKV_K8S_16",
        "CKV_K8S_17",
        "CKV_K8S_18",
        "CKV_K8S_19",
        "CKV_K8S_27",
        "CKV_AWS_16",
    ):
        assert severity.checkov(rule) == "high"
    assert severity.checkov("CKV_K8S_20") == severity.checkov("CKV_K8S_29") == "medium"


def test_checkov_run_counts_the_findings_rated_low_as_hygiene(tmp_path: Path) -> None:
    probe = Probe(checkov.pinned_version() or "", CKV, 1)
    run = checkov.run(context(tree(tmp_path), tmp_path / "w", probe))
    low = [f for f in run.findings if severity.checkov_is_hygiene(f.rule_id)]
    assert low and {f.severity for f in low} == {"low"}
    assert any(f"{len(low)} finding(s) rated low as hygiene" in n for n in run.notes)


def test_checkov_severity_map() -> None:
    assert severity.checkov("CKV_K8S_16") == "high"
    assert severity.checkov("CKV_K8S_14") == "low"
    assert severity.checkov("CKV_NEW_999") == "medium"
    assert severity.checkov(None) == "medium"
    assert severity.checkov("CKV_K8S_14", "LOW") == "low"  # a reported rating wins


def test_kube_linter_recorded_findings_per_fixture() -> None:
    found = kube_linter.parse(KL, Path("/WORK/target"))
    assert "privileged-container" in by_path(found, "k8s/privileged.yaml")
    rules = {f.rule_id for f in found}
    assert {"privileged-container", "latest-tag", "exposed-services", "run-as-non-root"} <= rules
    sev = {f.rule_id: f.severity for f in found}
    assert sev["privileged-container"] == "high"
    assert sev["latest-tag"] == "medium"
    assert sev["unset-cpu-requirements"] == "low"
    assert by_path(found, "k8s/service-lb.yaml") == ["exposed-services"]
    # no engine finding for these (recorded): plain Secret, Ingress, every non-Kubernetes fixture
    for path in (
        "k8s/secret.yaml",
        "k8s/ingress.yaml",
        "gitlab/.gitlab-ci.yml",
        "jenkins/Jenkinsfile",
        "terraform/rds.tf",
    ):
        assert by_path(found, path) == [], path
    ids = [f.id for f in found]
    assert len(ids) == len(set(ids))
    assert severity.kube_linter("unknown-check") == "medium"


def test_kube_linter_finding_carries_file_and_line(tmp_path: Path) -> None:
    root = tmp_path / "copy"
    shutil.copytree(FIX, root)
    found = kube_linter.parse(KL.replace("/WORK/target", str(root)), root)
    one = next(f for f in found if f.rule_id == "privileged-container")
    assert one.location["path"] == "k8s/privileged.yaml"
    assert one.location["line"] == 2  # the `kind: Deployment` line of the object
    assert "k8s/privileged.yaml:2" in (one.evidence or "")
    assert one.kind == "iac" and one.sources[0].tool == "kube-linter"


def test_kube_linter_object_line_in_a_multi_document_file() -> None:
    text = (
        "kind: Service\nmetadata:\n  name: a\n---\n"
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: b\n"
    )
    assert kube_linter.object_line(text, "Service", "a") == 1
    assert kube_linter.object_line(text, "Service", "b") == 6
    assert kube_linter.object_line(text, "Service", "c") is None


def test_kube_linter_unparsed_inputs_from_recorded_stderr() -> None:
    found = kube_linter.unparsed_inputs(KL_WARN, Path("/WORK/target"))
    assert [p for p, _r in found] == ["k/bad.yaml"]
    assert "did not find expected" in found[0][1]


# -- criteria 15, 16: the sanitised copy -----------------------------------------------------------

TF = (
    'resource "aws_db_instance" "main" {\n'
    "  #checkov:skip=CKV_AWS_16: we accept it\n"
    "  storage_encrypted = false # checkov:skip=CKV_AWS_17:y\n"
    "}\n"
)
K8S = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  annotations:\n"
    "    checkov.io/skip1: CKV_K8S_16=reason\n"
    "    ignore-check.kube-linter.io/privileged-container: reason\n"
    "spec:\n  containers:\n    - name: c\n      image: x:1\n"
)
CFN = (
    "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
    "    Metadata:\n      checkov:\n        skip:\n          - id: CKV_AWS_18\n"
)


def test_blank_keeps_every_line_number_and_counts_each_marker_kind() -> None:
    for text in (TF, K8S, CFN):
        out, _n = iac_copy.blank(text.encode())
        assert len(out) == len(text.encode())
        assert out.count(b"\n") == text.encode().count(b"\n")
    out, counts = iac_copy.blank(TF.encode())
    assert counts == Counter({"checkov:skip": 2})
    assert b"checkov:skip=" not in out and b"xheckov:skip=" in out
    out, counts = iac_copy.blank(K8S.encode())
    assert counts == Counter({"checkov.io/skip": 1, "ignore-check.kube-linter.io": 1})
    assert b"checkov.io/skip" not in out and b"ignore-check.kube-linter.io/" not in out
    out, counts = iac_copy.blank(CFN.encode())
    assert counts == Counter({"checkov-metadata-skip": 1})
    assert b"checkov:" not in out


def test_build_leaves_out_config_files_and_blanks_markers(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "infra").mkdir(parents=True)
    (src / "infra" / "main.tf").write_text(TF)
    (src / "pod.yaml").write_text(K8S)
    (src / ".checkov.yaml").write_text("skip-check:\n  - CKV_K8S_16\n")
    (src / ".kube-linter.yaml").write_text("checks:\n  exclude: [privileged-container]\n")
    (src / "notes.txt").write_text("not infrastructure")
    (src / "link.yaml").symlink_to(src / "pod.yaml")
    files = [
        "infra/main.tf",
        "pod.yaml",
        ".checkov.yaml",
        ".kube-linter.yaml",
        "notes.txt",
        "link.yaml",
    ]
    copy = iac_copy.build("checkov", src, files, tmp_path / "copy", sanitize=True)
    assert copy.files == ["infra/main.tf", "pod.yaml"]
    assert copy.omitted == [".checkov.yaml", ".kube-linter.yaml"]
    assert not (copy.root / ".checkov.yaml").exists() and not (copy.root / "link.yaml").exists()
    assert copy.markers == Counter(
        {"checkov:skip": 2, "checkov.io/skip": 1, "ignore-check.kube-linter.io": 1}
    )
    assert "checkov:skip=" not in (copy.root / "infra" / "main.tf").read_text()
    # a trusted local run copies the user's own config and leaves the markers as written
    plain = iac_copy.build("checkov", src, files, tmp_path / "copy2", sanitize=False)
    assert plain.config == [".checkov.yaml", ".kube-linter.yaml"] and not plain.markers
    assert (plain.root / "infra" / "main.tf").read_text() == TF


def test_blank_changes_only_the_marker_token_never_the_rest_of_the_line() -> None:
    cases = {
        b"/* checkov:skip=CKV_AWS_16 */ x {}\n": b"/* xheckov:skip=CKV_AWS_16 */ x {}\n",
        b'args: ["--note=checkov:skip=x", "b"]\r\n': b'args: ["--note=xheckov:skip=x", "b"]\r\n',
        b'{"a": "bridgecrew:skip=X", "b": 1}': b'{"a": "xridgecrew:skip=X", "b": 1}',
        b"# cortex:skip=CKV_X: why\n": b"# xortex:skip=CKV_X: why\n",
    }
    for before, after in cases.items():
        out, counts = iac_copy.blank(before)
        assert out == after and sum(counts.values()) == 1


def test_a_file_that_stops_parsing_after_neutralising_is_scanned_as_written(
    tmp_path: Path, monkeypatch
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "pod.yaml").write_text(K8S)
    real = iac_copy.parses
    monkeypatch.setattr(
        iac_copy,
        "parses",
        lambda rel, blob: real(rel, blob) if b"checkov.io/skip" in blob else False,
    )
    copy = iac_copy.build("checkov", src, ["pod.yaml"], tmp_path / "copy", sanitize=True)
    assert copy.unneutralised == ["pod.yaml"] and not copy.markers
    assert (copy.root / "pod.yaml").read_text() == K8S  # the original, markers and all
    notes = iac_copy.config_notes("checkov", copy, True, None)
    assert any("pod.yaml: markers could not be neutralised safely" in n for n in notes)
    found, _ = iac_copy.gap_findings("checkov", copy)
    assert [f.rule_id for f in found] == ["checkov-neutralisation-failed"]
    assert found[0].location["path"] == "pod.yaml" and found[0].severity == "medium"


def test_parses_reads_yaml_documents_and_json() -> None:
    assert iac_copy.parses("a.yaml", b"a: 1\n---\nb: 2\n") is True
    assert iac_copy.parses("a.yaml", b"a: [1,\n") is False
    assert iac_copy.parses("a.tf.json", b'{"a": 1}') is True
    assert iac_copy.parses("a.json", b'{"a": ') is False
    assert iac_copy.parses("a.tf", b"resource {") is None


def test_a_file_over_the_limit_is_a_candidate_a_note_and_a_finding(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    pod = "# pad\n" * (iac_copy.MAX_FILE_BYTES // 6 + 10) + K8S
    (src / "pod.yaml").write_text(pod)
    assert iac_copy.candidates("kube-linter", src, ["pod.yaml"]) == ["pod.yaml"]
    copy = iac_copy.build("kube-linter", src, ["pod.yaml"], tmp_path / "copy", sanitize=False)
    assert copy.files == [] and [p for p, _ in copy.oversize] == ["pod.yaml"]
    notes = iac_copy.config_notes("kube-linter", copy, False, None)
    assert any("pod.yaml" in n and "were not analysed" in n for n in notes)
    found, _ = iac_copy.gap_findings("kube-linter", copy)
    assert [(f.rule_id, f.location["path"], f.state) for f in found] == [
        ("iac-file-not-analysed", "pod.yaml", "needs_validation")
    ]
    assert str(len(pod)) in found[0].evidence


def test_a_symlinked_or_unreadable_manifest_is_noted_and_is_a_candidate(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "real.yaml").write_text(K8S)
    (src / "link.yaml").symlink_to(src / "real.yaml")
    assert iac_copy.candidates("kube-linter", src, ["link.yaml"]) == ["link.yaml"]
    copy = iac_copy.build("kube-linter", src, ["link.yaml"], tmp_path / "copy", sanitize=True)
    assert copy.symlinks == ["link.yaml"] and copy.files == []
    notes = iac_copy.config_notes("kube-linter", copy, True, None)
    assert any("symlinks are not followed" in n and "link.yaml" in n for n in notes)
    assert iac_copy.candidates("kube-linter", src, ["gone.yaml", "notes.txt"]) == []


def test_gap_findings_are_per_file_capped_and_counted(tmp_path: Path) -> None:
    copy = iac_copy.Copy(tmp_path)
    copy.oversize = [(f"f{i:02d}.yaml", 9) for i in range(25)]
    found, notes = iac_copy.gap_findings("checkov", copy)
    assert len(found) == 20 and len({f.id for f in found}) == 20
    assert any("5 more file(s)" in n for n in notes)


def test_each_engine_reads_only_its_files() -> None:
    assert iac_copy.reads("checkov", "a/Dockerfile.dev", b"FROM x")
    assert iac_copy.reads("checkov", "x.tf", b"")
    assert not iac_copy.reads("checkov", "Jenkinsfile", b"pipeline {}")
    assert not iac_copy.reads("checkov", "package.json", b'{"name": "x"}')
    assert iac_copy.reads("checkov", "t.json", b'{"AWSTemplateFormatVersion": "2010"}')
    assert iac_copy.reads("kube-linter", "d.yaml", b"apiVersion: v1\nkind: Pod\n")
    assert not iac_copy.reads("kube-linter", "ci.yml", b"stages:\n  - build\n")
    assert iac_copy.reads("kube-linter", "chart/templates/_helpers.tpl", b"{{ x }}")


# -- the adapters on a fake runner -----------------------------------------------------------------


class Probe:
    """A runner that answers the version probe, records the working directory and what it holds,
    and answers the engine with a recorded output."""

    def __init__(self, version: str, stdout: str, rc: int, stderr: str = "") -> None:
        self.version, self.stdout, self.rc, self.stderr = version, stdout, rc, stderr
        self.calls: list[list[str]] = []
        self.cwd_files: list[str] = []
        self.cwd: Path | None = None
        self.env: Mapping[str, str] | None = None

    def __call__(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        timeout: float = 0,
        extra_env: Mapping[str, str] | None = None,
    ) -> Outcome:
        self.calls.append(list(argv))
        if list(argv)[1] in ("--version", "version"):
            return Outcome(0, self.version + "\n")
        self.cwd, self.env = cwd, extra_env
        if cwd is not None:
            self.cwd_files = sorted(
                p.relative_to(cwd).as_posix() for p in cwd.rglob("*") if p.is_file()
            )
        return Outcome(self.rc, self.stdout, self.stderr)


def context(root: Path, work: Path, runner, harden: bool = False) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(
        root, False, False, False, False, runner, Redactor(), work, harden_tool_config=harden
    )


def tree(tmp_path: Path) -> Path:
    root = tmp_path / "t"
    shutil.copytree(FIX, root)
    (root / "k8s" / "privileged.yaml").write_text(
        (FIX / "k8s" / "privileged.yaml")
        .read_text()
        .replace(
            "          securityContext:\n",
            "          securityContext:\n            #checkov:skip=CKV_K8S_16: x\n",
        )
    )
    (root / ".checkov.yaml").write_text("skip-check:\n  - CKV_K8S_16\n")
    (root / ".kube-linter.yaml").write_text("checks:\n  exclude: [privileged-container]\n")
    return root


def test_checkov_runs_on_a_sanitised_copy_when_hardened(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe(checkov.pinned_version() or "", CKV, 1)
    run = checkov.run(context(root, tmp_path / "w", probe, harden=True))
    assert run.status == "ran" and run.version == checkov.pinned_version()
    assert ".checkov.yaml" not in probe.cwd_files and ".kube-linter.yaml" not in probe.cwd_files
    assert "jenkins/Jenkinsfile" not in probe.cwd_files
    assert "k8s/privileged.yaml" in probe.cwd_files
    assert probe.cwd is not None and probe.cwd != root  # never the scanned folder
    assert probe.env == {**checkov.OFFLINE_ENV, "HOME": str(tmp_path / "w" / "checkov-home")}
    assert "checkov:skip=" not in (probe.cwd / "k8s" / "privileged.yaml").read_text()
    text = "\n".join(run.notes)
    assert (
        "neutralized in a sanitised copy (2 config file(s) left out, 1 marker(s) blanked)" in text
    )
    assert "CI/CD not covered: Jenkins (Jenkinsfile), Tekton, Drone, Buildkite, TeamCity" in text
    assert "frameworks scanned: " in text and "kubernetes (" in text
    assert any(f.rule_id == "CKV_K8S_16" for f in run.findings)


def test_checkov_trusted_run_declares_that_it_honours_the_users_files(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe(checkov.pinned_version() or "", CKV, 1)
    run = checkov.run(context(root, tmp_path / "w", probe, harden=False))
    assert ".checkov.yaml" in probe.cwd_files
    assert any("repo config honoured: .checkov.yaml" in n for n in run.notes)


def test_a_version_that_is_not_the_pin_stays_sanitised_and_notes_the_mismatch(
    tmp_path: Path,
) -> None:
    root = tree(tmp_path)
    probe = Probe("9.9.9", CKV, 1)
    run = checkov.run(context(root, tmp_path / "w", probe, harden=True))
    assert run.status == "ran"
    assert f"version 9.9.9 is not the pinned {checkov.pinned_version()}" in run.notes
    assert ".checkov.yaml" not in probe.cwd_files  # never fail open on version mismatch


def test_checkov_skips_when_there_is_nothing_to_read(tmp_path: Path) -> None:
    root = tmp_path / "t"
    (root / "jenkins").mkdir(parents=True)
    (root / "jenkins" / "Jenkinsfile").write_text("pipeline {}\n")
    (root / "package.json").write_text("{}")
    probe = Probe("3.4.3", CKV_EMPTY, 0)
    run = checkov.run(context(root, tmp_path / "w", probe))
    assert run.status == "skipped"
    assert run.reason == "no Kubernetes, Terraform, CloudFormation or pipeline file in the target"
    assert [c for c in probe.calls if c[1] not in ("--version", "version")] == []


def test_a_missing_binary_is_a_clear_failure(tmp_path: Path) -> None:
    def missing(argv, **_kw):
        return Outcome(127, "", "not installed", missing=True)

    root = tree(tmp_path)
    run = checkov.run(context(root, tmp_path / "w", missing))
    assert run.status == "failed"
    assert run.reason == "checkov is not installed; run assay install --tools checkov"
    run = kube_linter.run(context(root, tmp_path / "w2", missing))
    assert run.reason == "kube-linter is not installed; run assay install --tools kube-linter"


def test_checkov_failing_after_output_keeps_what_was_read(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe("3.4.3", CKV, 2, "Traceback: boom")
    run = checkov.run(context(root, tmp_path / "w", probe))
    assert run.status == "failed" and run.keep_findings and run.findings
    assert any("kept" in n and "partial" in n for n in run.notes)


def test_checkov_parse_errors_become_a_finding(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe("3.4.3", CKV_PARSE, 0)
    run = checkov.run(context(root, tmp_path / "w", probe))
    assert run.status == "ran"
    assert [f.rule_id for f in run.findings] == ["checkov-unparsed-input"]
    assert any("could not parse 1 input file(s)" in n for n in run.notes)


def test_kube_linter_runs_from_an_empty_cwd_with_assays_config(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe(kube_linter.pinned_version() or "", KL, 1)
    run = kube_linter.run(context(root, tmp_path / "w", probe, harden=True))
    assert run.status == "ran"
    argv = probe.calls[-1]
    assert argv[argv.index("--config") + 1] == str(kube_linter.CONFIG)
    assert probe.cwd_files == []  # the working directory is empty
    assert probe.cwd is not None and probe.cwd != root
    assert any("2 config file(s) left out" in n for n in run.notes)
    assert not any("honoured" in n for n in run.notes)


def test_kube_linter_trusted_run_honours_and_declares_the_users_config(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe(kube_linter.pinned_version() or "", KL, 1)
    run = kube_linter.run(context(root, tmp_path / "w", probe, harden=False))
    argv = probe.calls[-1]
    assert argv[argv.index("--config") + 1].endswith("/.kube-linter.yaml")
    assert any(".kube-linter.yaml replaces Assay's kube-linter.yaml" in n for n in run.notes)


def test_kube_linter_empty_output_is_a_gap_not_a_clean_bill(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe(kube_linter.pinned_version() or "", "", 0, "Warning: no valid objects found.\n")
    run = kube_linter.run(context(root, tmp_path / "w", probe))
    assert run.status == "ran"
    assert [f.rule_id for f in run.findings] == ["kube-linter-no-objects"]
    assert any("found no valid Kubernetes object" in n for n in run.notes)


def test_kube_linter_names_a_file_it_could_not_load(tmp_path: Path) -> None:
    root = tree(tmp_path)
    probe = Probe(kube_linter.pinned_version() or "", KL, 1)
    copy_path = str(tmp_path / "w" / "kube-linter-copy" / "k8s" / "broken.yaml")
    probe.stderr = f"Warning: failed to load object from {copy_path}: failed to decode: yaml\n"
    run = kube_linter.run(context(root, tmp_path / "w", probe))
    gaps = [f for f in run.findings if f.rule_id == "kube-linter-unparsed-input"]
    assert [f.location["path"] for f in gaps] == ["k8s/broken.yaml"]


def test_kube_linter_skips_without_kubernetes_files(tmp_path: Path) -> None:
    root = tmp_path / "t"
    (root / "terraform").mkdir(parents=True)
    (root / "terraform" / "rds.tf").write_text((FIX / "terraform" / "rds.tf").read_text())
    probe = Probe("0.8.3", KL, 0)
    run = kube_linter.run(context(root, tmp_path / "w", probe))
    assert run.status == "skipped" and run.reason == iac_copy.SKIP_REASON


# -- the head-config ledger ------------------------------------------------------------------------


def test_ledger_lists_each_neutralised_file_and_marker(tmp_path: Path) -> None:
    root = tree(tmp_path)
    files = ["k8s/privileged.yaml", "k8s/deployment.yaml"]
    held = repo_tool_config.detect(
        root,
        True,
        files,
        iac_running={"checkov", "kube-linter"},
        iac_closed={"checkov", "kube-linter"},
    )
    assert held is not None
    states = {(f["tool"], f["path"]): f["state"] for f in held["files"]}
    assert states[("checkov", ".checkov.yaml")] == "neutralized"
    assert states[("kube-linter", ".kube-linter.yaml")] == "neutralized"
    assert held["inline_neutralized"] == {"checkov:skip": 1}
    shown = repo_tool_config.parts(held)
    assert ".checkov.yaml" in shown["neutralized"]
    assert shown["inline_neutralized"] == ["checkov:skip x1"]


def test_ledger_says_active_when_the_engine_is_not_closed(tmp_path: Path) -> None:
    root = tree(tmp_path)
    held = repo_tool_config.detect(
        root, True, ["k8s/privileged.yaml"], iac_running={"checkov"}, iac_closed=set()
    )
    assert held is not None
    assert [(f["tool"], f["state"]) for f in held["files"]] == [("checkov", "active")]
    assert "inline_neutralized" not in held
    # an engine that does not run lists nothing
    other = repo_tool_config.detect(root, True, [], iac_running=set(), iac_closed=set())
    assert other is None or not any(
        f["tool"] in ("checkov", "kube-linter") for f in other.get("files", [])
    )


def test_ledger_ignores_iac_files_when_the_scan_is_not_hardened(tmp_path: Path) -> None:
    root = tree(tmp_path)
    held = repo_tool_config.detect(root, False, [], iac_running={"checkov"}, iac_closed=set())
    assert held is not None and held["mode"] == "honored"
    assert "inline_neutralized" not in held
    assert repo_tool_config.parts(held)["neutralized"] == []
    assert json.dumps(held)


# -- the whole scan (criteria 11, 15, 16) -------------------------------------------------------


def _scan(tmp_path: Path, versions: dict[str, str], tools: list[str], baseline: bool = True):
    from assay.config import ScanOptions
    from assay.gate import Baseline
    from assay.globalconfig import GlobalConfig
    from tests.conftest import FakeRunner, git, run_cli
    from tests.test_hct_s1 import base

    repo = tmp_path / "repo"
    shutil.copytree(FIX, repo, ignore=shutil.ignore_patterns("recorded"))
    (repo / ".checkov.yaml").write_text("skip-check:\n  - CKV_K8S_16\n")
    (repo / "k8s" / "privileged.yaml").write_text(
        (FIX / "k8s" / "privileged.yaml")
        .read_text()
        .replace(
            "metadata:\n  name: agent\n",
            "metadata:\n  name: agent\n  annotations:\n    checkov.io/skip1: CKV_K8S_16=x\n",
            1,
        )
    )
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c")

    def handler(name: str, out: str, rc: int):
        def handle(argv: list[str]) -> Outcome:
            if argv[1] in ("--version", "version"):
                return Outcome(0, versions[name] + "\n")
            return Outcome(rc, out)

        return handle

    runner = FakeRunner(
        {name: handler(name, CKV if name == "checkov" else KL, 1) for name in versions}
    )
    opts = ScanOptions(
        target=str(repo),
        tools=tools,
        out=tmp_path / "f.json",
        history=False,
        baseline=Baseline("b", base("high", tools)) if baseline else None,
    )
    result = run_cli(opts, runner, global_config=GlobalConfig())
    return runner, json.loads((tmp_path / "f.json").read_text()), result


def test_neither_engine_runs_unless_named(tmp_path: Path) -> None:
    runner, doc, _ = _scan(tmp_path, {}, ["trivy"], baseline=False)
    assert not [c for c in runner.calls if c[0] in ("checkov", "kube-linter")]
    names = {t["tool"]: t["status"] for t in doc["coverage"]}
    assert names["checkov"] == "skipped" and names["kube-linter"] == "skipped"


def test_a_baseline_scan_neutralises_both_engines_and_records_it(tmp_path: Path) -> None:
    versions = {"checkov": checkov.pinned_version(), "kube-linter": kube_linter.pinned_version()}
    _runner, doc, _ = _scan(tmp_path, versions, ["checkov", "kube-linter"])
    held = doc["run"]["repo_config"]["tool_files"]
    assert held["mode"] == "neutralized"
    states = {(f["tool"], f["path"]): f["state"] for f in held["files"]}
    assert states == {("checkov", ".checkov.yaml"): "neutralized"}
    assert held["inline_neutralized"] == {"checkov.io/skip": 1}
    tools = {t["tool"]: t for t in doc["coverage"]}
    assert tools["checkov"]["status"] == tools["kube-linter"]["status"] == "ran"
    rules = {f["rule_id"] for f in doc["findings"]}
    assert {"CKV_K8S_16", "privileged-container"} <= rules


def test_a_pin_mismatch_still_neutralises_the_files_and_says_so(tmp_path: Path) -> None:
    _runner, doc, _ = _scan(tmp_path, {"checkov": "9.9.9"}, ["checkov"])
    held = doc["run"]["repo_config"]["tool_files"]
    assert [(f["path"], f["state"]) for f in held["files"]] == [(".checkov.yaml", "neutralized")]
    assert held["inline_neutralized"] == {"checkov.io/skip": 1}
    notes = next(t for t in doc["coverage"] if t["tool"] == "checkov")["notes"]
    assert f"version 9.9.9 is not the pinned {checkov.pinned_version()}" in notes


def test_two_engines_on_the_same_file_are_never_merged_away() -> None:
    from assay.merge import merge_by_id

    ckv, _s, _e = checkov.parse(CKV)
    kl = kube_linter.parse(KL, Path("/WORK/target"))
    merged = merge_by_id([*ckv, *kl])
    assert len(merged) == len(ckv) + len(kl)
    assert {s.tool for f in merged for s in f.sources} == {"checkov", "kube-linter"}


def test_every_decision_number_in_state_appears_once() -> None:
    """A plan-time row and its build row once both carried AD-299 to AD-301 (and disagreed)."""
    state = (Path(__file__).parent.parent / ".specs" / "STATE.md").read_text(encoding="utf-8")
    numbers = re.findall(r"^\| (AD-\d+) \|", state, re.M)
    repeated = sorted(n for n, c in Counter(numbers).items() if c > 1)
    assert numbers and not repeated, repeated
