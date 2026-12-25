"""Checkov 3.4.3 and kube-linter 0.8.3 for real (S2, criteria 12-16, 20). Opt-in:
`uv run pytest -m real tests/test_iac_real.py` with both installed (`assay install --tools
checkov,kube-linter`, or on PATH). No network is needed: the offline test runs Checkov under a
macOS sandbox that denies every network call."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from assay.redact import Redactor
from assay.runner import run_binary
from assay.tools import checkov, kube_linter
from assay.tools.base import ToolContext
from assay.tools.locate import locate

pytestmark = pytest.mark.real

FIX = Path(__file__).parent / "fixtures" / "iac"
# Located lazily when a `real` test runs so default `pytest` collection never touches host ~/.assay.
_FOUND: dict[str, tuple[str, str] | None] | None = None


def _found() -> dict[str, tuple[str, str] | None]:
    global _FOUND
    if _FOUND is None:
        _FOUND = {name: locate(name) for name in ("checkov", "kube-linter")}
    return _FOUND


def need(name: str):
    def _skip() -> bool:
        return _found()[name] is None

    return pytest.mark.usefixtures("_binaries_on_path")


@pytest.fixture(autouse=True)
def _binaries_on_path(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    found = _found()
    for tool in ("checkov", "kube-linter"):
        if tool.replace("-", "_") in request.node.name and found[tool] is None:
            pytest.skip(
                f"{tool} not found in $ASSAY_HOME/tools/bin or on PATH "
                f"(run: assay install --tools {tool})"
            )
    folders = [str(Path(entry[0]).parent) for entry in found.values() if entry]
    if folders:
        monkeypatch.setenv("PATH", os.pathsep.join([*folders, os.environ.get("PATH", "")]))


def tree(tmp_path: Path) -> Path:
    root = tmp_path / "t"
    shutil.copytree(FIX, root, ignore=shutil.ignore_patterns("recorded"))
    return root


def hostile(root: Path) -> None:
    """The head's own attempts to hide a privileged container and an unencrypted RDS."""
    (root / ".checkov.yaml").write_text("skip-check:\n  - CKV_K8S_16\n  - CKV_AWS_16\n")
    (root / ".kube-linter.yaml").write_text("checks:\n  exclude: [privileged-container]\n")
    pod = root / "k8s" / "privileged.yaml"
    pod.write_text(
        pod.read_text().replace(
            "metadata:\n  name: agent\n",
            "metadata:\n  name: agent\n  annotations:\n"
            "    checkov.io/skip1: CKV_K8S_16=reason\n"
            "    ignore-check.kube-linter.io/privileged-container: reason\n",
            1,
        )
    )
    tf = root / "terraform" / "rds.tf"
    tf.write_text(
        tf.read_text().replace(
            "  storage_encrypted = false\n",
            "  #checkov:skip=CKV_AWS_16: reason\n  storage_encrypted = false\n",
        )
    )


def ctx(root: Path, work: Path, harden: bool) -> ToolContext:
    work.mkdir(exist_ok=True)
    return ToolContext(
        root, False, False, False, False, run_binary, Redactor(), work, harden_tool_config=harden
    )


def rules(run, path: str | None = None) -> set[str]:
    return {f.rule_id for f in run.findings if path is None or f.location["path"] == path}


@need("checkov")
def test_checkov_pin_and_fixture_ledger(tmp_path: Path) -> None:
    run = checkov.run(ctx(tree(tmp_path), tmp_path / "w", False))
    assert run.status == "ran" and run.version == checkov.pinned_version() == "3.4.3"
    assert {"CKV_K8S_16", "CKV_K8S_14"} <= rules(run)
    assert "CKV_AWS_16" in rules(run, "terraform/rds.tf")
    assert rules(run, "circleci/.circleci/config.yml") == {"CKV_CIRCLECIPIPELINES_1"}
    for path in (
        "k8s/service-lb.yaml",
        "k8s/secret.yaml",
        "k8s/ingress.yaml",
        "gitlab/.gitlab-ci.yml",
        "azure/azure-pipelines.yml",
        "bitbucket/bitbucket-pipelines.yml",
        "jenkins/Jenkinsfile",
    ):
        assert rules(run, path) == set(), path


@need("checkov")
def test_checkov_head_config_and_inline_skips_cannot_hide_findings(tmp_path: Path) -> None:
    root = tree(tmp_path)
    hostile(root)
    honoring = checkov.run(ctx(root, tmp_path / "w1", False))
    hardened = checkov.run(ctx(root, tmp_path / "w2", True))
    assert honoring.status == hardened.status == "ran"
    # trusted local run: the user's own config and markers hide both, and the notes say it
    assert "CKV_K8S_16" not in rules(honoring) and "CKV_AWS_16" not in rules(honoring)
    assert any("repo config honoured: .checkov.yaml" in n for n in honoring.notes)
    # hardened run: both are reported at their original lines
    assert "CKV_K8S_16" in rules(hardened) and "CKV_AWS_16" in rules(hardened)
    line = next(f.location["line"] for f in hardened.findings if f.rule_id == "CKV_AWS_16")
    assert line == 1  # the resource block starts at line 1 in the original and in the copy
    assert not (root / ".checkov.baseline").exists()


@need("checkov")
def test_which_inline_markers_checkov_honours(tmp_path: Path) -> None:
    """The plan's Assumptions row, measured: a Terraform comment and a Kubernetes annotation skip a
    check; a `#checkov:skip` comment inside a Kubernetes manifest does not."""
    root = tmp_path / "t"
    (root / "k8s").mkdir(parents=True)
    pod = (FIX / "k8s" / "privileged.yaml").read_text()
    (root / "k8s" / "comment.yaml").write_text(
        pod.replace(
            "          securityContext:\n",
            "          securityContext:\n            #checkov:skip=CKV_K8S_16: reason\n",
        )
    )
    run = checkov.run(ctx(root, tmp_path / "w", False))
    assert "CKV_K8S_16" in rules(run, "k8s/comment.yaml")  # a comment in Kubernetes: not honoured
    (root / "k8s" / "comment.yaml").unlink()
    (root / "k8s" / "annot.yaml").write_text(
        pod.replace(
            "metadata:\n  name: agent\n",
            "metadata:\n  name: agent\n  annotations:\n    checkov.io/skip1: CKV_K8S_16=reason\n",
            1,
        )
    )
    run = checkov.run(ctx(root, tmp_path / "w2", False))
    assert "CKV_K8S_16" not in rules(run, "k8s/annot.yaml")  # the annotation: honoured


@need("checkov")
@pytest.mark.skipif(sys.platform != "darwin", reason="uses macOS sandbox-exec")
def test_checkov_works_with_the_network_blocked(tmp_path: Path) -> None:
    sandbox = "(version 1)(allow default)(deny network*)"
    blocked = subprocess.run(
        ["sandbox-exec", "-p", sandbox, "/usr/bin/curl", "-s", "-m", "3", "https://pypi.org"],
        capture_output=True,
    )
    assert blocked.returncode != 0  # the sandbox really blocks the network
    root = tree(tmp_path)
    found = locate("checkov")
    assert found is not None
    work = tmp_path / "copy"
    shutil.copytree(root, work)
    argv = ["sandbox-exec", "-p", sandbox, found[0], *checkov.argv()[1:]]
    from assay.runner import tool_env

    home = tmp_path / "home"
    home.mkdir()
    done = subprocess.run(
        argv,
        cwd=work,
        env=tool_env({**checkov.OFFLINE_ENV, "HOME": str(home)}),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 1  # failed checks, not a crash
    assert "CKV_K8S_16" in done.stdout
    assert "prismacloud" not in done.stderr and "Failed to get" not in done.stderr
    # with the two constants Checkov writes nothing under HOME (AD-299)
    assert list(home.rglob("*")) == [], list(home.rglob("*"))


@need("kube-linter")
def test_kube_linter_fixture_ledger_and_head_config(tmp_path: Path) -> None:
    root = tree(tmp_path)
    run = kube_linter.run(ctx(root, tmp_path / "w", False))
    assert run.status == "ran" and run.version == kube_linter.pinned_version() == "0.8.3"
    assert {"privileged-container", "latest-tag", "exposed-services"} <= rules(run)
    assert rules(run, "k8s/ingress.yaml") == set() and rules(run, "k8s/secret.yaml") == set()
    hostile(root)
    honoring = kube_linter.run(ctx(root, tmp_path / "w1", False))
    hardened = kube_linter.run(ctx(root, tmp_path / "w2", True))
    assert "privileged-container" not in rules(honoring)
    assert "privileged-container" in rules(hardened)
    line = next(
        f.location["line"] for f in hardened.findings if f.rule_id == "privileged-container"
    )
    assert line == 2  # the `kind:` line, the same in the original file


POD = (FIX / "k8s" / "privileged.yaml").read_text()
RDS = (FIX / "terraform" / "rds.tf").read_text()
# (name, file, marked content, the same file with the marker removed by hand). The Terraform
# markers sit inside the resource block, where Checkov honours them in a trusted run.
INSIDE = "  storage_encrypted = false\n"
CFN_JSON = (
    '{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"Db":{"Type":"AWS::RDS::DBInstance",'
    '"Properties":{"DBInstanceClass":"db.t3.micro","Engine":"postgres","AllocatedStorage":"20",'
    '"StorageEncrypted":false},"Metadata":{"note":"%s"}}}}'
)
MARKER_CASES = [
    (
        "block-comment",
        "main.tf",
        RDS.replace(INSIDE, "  /* checkov:skip=CKV_AWS_16 */\n" + INSIDE),
        RDS.replace(INSIDE, "  /* */\n" + INSIDE),
    ),
    (
        "crlf",
        "main.tf",
        RDS.replace(INSIDE, "  #checkov:skip=CKV_AWS_16: x\n" + INSIDE).replace("\n", "\r\n"),
        RDS.replace(INSIDE, "  # \n" + INSIDE).replace("\n", "\r\n"),
    ),
    (
        "heredoc",
        "main.tf",
        RDS + 'variable "n" {\n  default = <<EOT\nline\n#checkov:skip=CKV_AWS_16\nEOT\n}\n',
        RDS + 'variable "n" {\n  default = <<EOT\nline\n#\nEOT\n}\n',
    ),
    (
        "one-line-cfn-json",
        "cfn.json",
        CFN_JSON % "checkov:skip=CKV_AWS_16",
        CFN_JSON % "",
    ),
    (
        "yaml-quoted-value",
        "pod.yaml",
        POD.replace(
            "          image:", '          args: ["--note=checkov:skip=x", "b"]\n          image:'
        ),
        POD.replace("          image:", '          args: ["--note=x", "b"]\n          image:'),
    ),
    (
        "yaml-block-scalar",
        "pod.yaml",
        POD.replace(
            "  name: agent\n",
            "  name: agent\n  annotations:\n    note: |\n      a\n"
            "      checkov:skip=CKV_K8S_16\n      b\n",
            1,
        ),
        POD.replace(
            "  name: agent\n",
            "  name: agent\n  annotations:\n    note: |\n      a\n      \n      b\n",
            1,
        ),
    ),
]


def counts(run) -> Counter[str]:
    return Counter(f.rule_id for f in run.findings)


@pytest.mark.parametrize("case", MARKER_CASES, ids=[c[0] for c in MARKER_CASES])
def test_a_sanitised_copy_finds_what_the_file_without_the_marker_finds(
    tmp_path: Path, case: tuple[str, str, str, str]
) -> None:
    _name, fname, marked, by_hand = case
    engines = [("checkov", checkov)]
    if fname.endswith(".yaml"):
        engines.append(("kube-linter", kube_linter))
    for engine, module in engines:
        if _found()[engine] is None:
            pytest.skip(f"{engine} not found in $ASSAY_HOME/tools/bin or on PATH")
        a, b = tmp_path / f"{engine}-a", tmp_path / f"{engine}-b"
        for root, text in ((a, marked), (b, by_hand)):
            root.mkdir()
            (root / fname).write_bytes(text.encode())
        hard = module.run(ctx(a, tmp_path / f"{engine}-w1", True))
        ref = module.run(ctx(b, tmp_path / f"{engine}-w2", True))
        assert hard.status == ref.status == "ran"
        assert not any("unparsed" in f.rule_id for f in hard.findings), hard.findings
        assert hard.findings, "the file must report findings"
        assert counts(hard) == counts(ref), engine
        assert not any("neutralised safely" in n for n in hard.notes)


@need("checkov")
def test_markers_are_still_honoured_in_a_trusted_run_and_hidden_findings_return(
    tmp_path: Path,
) -> None:
    root = tmp_path / "t"
    root.mkdir()
    (root / "main.tf").write_text(RDS.replace(INSIDE, "  #checkov:skip=CKV_AWS_16: x\n" + INSIDE))
    assert "CKV_AWS_16" not in rules(checkov.run(ctx(root, tmp_path / "w1", False)))
    assert "CKV_AWS_16" in rules(checkov.run(ctx(root, tmp_path / "w2", True)))


@need("kube-linter")
def test_a_padded_pod_over_the_limit_is_reported_not_skipped(tmp_path: Path) -> None:
    from assay.tools import iac_copy

    root = tmp_path / "t"
    root.mkdir()
    pad = "#" + "x" * 1022 + "\n"
    (root / "pod.yaml").write_text(pad * (iac_copy.MAX_FILE_BYTES // 1024 + 10) + POD)
    run = kube_linter.run(ctx(root, tmp_path / "w", True))
    assert run.status == "ran", (run.status, run.reason)  # never "skipped: no Kubernetes file"
    assert [f.rule_id for f in run.findings] == ["iac-file-not-analysed"]
    assert any("pod.yaml" in n and "not analysed" in n for n in run.notes)


@need("kube-linter")
def test_a_symlinked_manifest_is_noted_and_the_target_is_still_scanned(tmp_path: Path) -> None:
    root = tmp_path / "t"
    root.mkdir()
    (root / "pod.yaml").write_text(POD)
    (root / "link.yaml").symlink_to(root / "pod.yaml")
    run = kube_linter.run(ctx(root, tmp_path / "w", True))
    assert run.status == "ran" and "privileged-container" in rules(run, "pod.yaml")
    assert any("symlinks are not followed" in n and "link.yaml" in n for n in run.notes)
