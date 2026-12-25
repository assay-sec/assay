"""attack-box-pinning S1/S2: the rules the box Dockerfile must keep, parsed as text (no Docker).

Criteria 1-9, 12-18 and 42 of the feature."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from assay.dynamic.docker import DockerOps
from assay.hunt import box_image as bi
from assay.hunt import session as session_mod
from assay.runner import Outcome

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "docker" / "attack-box" / "Dockerfile"
TEXT = DOCKERFILE.read_text(encoding="utf-8")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def args() -> dict[str, str]:
    """Every `ARG NAME=value` of the Dockerfile (the last one wins; stages repeat versions)."""
    return dict(re.findall(r"^ARG (\w+)=(\S+)$", TEXT, re.M))


def logical_lines(text: str) -> list[str]:
    """The Dockerfile with backslash continuations joined, comments dropped."""
    joined = re.sub(r"\\\n\s*", " ", text)
    return [ln for ln in joined.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def test_c1_per_arch_sha256_args_are_the_plan_values() -> None:
    a = args()
    assert a["FFUF_SHA256_AMD64"] == (
        "fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5"
    )
    assert a["FFUF_SHA256_ARM64"] == (
        "6ae920d09d5202762fca21967a460c6fb88135bdfa806bee4d3d2c430dcedeea"
    )
    assert a["NUCLEI_SHA256_AMD64"] == (
        "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"
    )
    assert a["NUCLEI_SHA256_ARM64"] == (
        "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"
    )
    for name in ("FFUF", "NUCLEI"):
        for arch in ("AMD64", "ARM64"):
            assert HEX64.match(a[f"{name}_SHA256_{arch}"]), f"{name}_SHA256_{arch}"


def test_c2_sha256sum_uses_the_arch_value_and_unknown_arch_fails() -> None:
    assert 'amd64) ffuf_sha="$FFUF_SHA256_AMD64"; nuclei_sha="$NUCLEI_SHA256_AMD64"' in TEXT
    assert 'arm64) ffuf_sha="$FFUF_SHA256_ARM64"; nuclei_sha="$NUCLEI_SHA256_ARM64"' in TEXT
    assert 'echo "unsupported arch $TARGETARCH"' in TEXT
    assert 'echo "${ffuf_sha}  $f" | sha256sum -c -' in TEXT
    assert 'echo "${nuclei_sha}  $f" | sha256sum -c -' in TEXT


def test_c3_the_hash_check_precedes_extraction_of_each_asset() -> None:
    for check, extract in (
        ('echo "${ffuf_sha}', "tar -xzf"),
        ('echo "${nuclei_sha}', "unzip -q"),
    ):
        assert TEXT.index(check) < TEXT.index(extract)
    # the downloaded asset is checked before it is unpacked, and the check is not `|| true`d
    assert "sha256sum -c - ||" not in TEXT


def test_c4_no_checksums_file_is_read() -> None:
    assert "checksums" not in TEXT
    assert 'grep -F " $2"' not in TEXT


def test_c5_pip_only_with_require_hashes_from_the_requirements_files() -> None:
    pips = [ln for ln in logical_lines(TEXT) if "pip install" in ln]
    assert pips, "the Dockerfile must install semgrep and sqlmap"
    for ln in pips:
        for part in re.split(r"&&", ln):
            if "pip install" in part:
                assert "--require-hashes" in part and " -r " in part, part
    assert "COPY src/assay/tools/requirements/semgrep-${SEMGREP_VERSION}.txt" in TEXT
    assert "COPY src/assay/tools/requirements/sqlmap-${SQLMAP_VERSION}.txt" in TEXT


def test_c5_a_bare_pip_install_would_be_caught() -> None:
    bad = "RUN pip install foo==1\n"
    assert any("--require-hashes" not in ln for ln in logical_lines(bad) if "pip install" in ln)


def test_c6_one_version_across_dockerfile_manifest_and_requirements_names() -> None:
    manifest = json.loads((ROOT / "src/assay/tools/manifest.json").read_text())["tools"]
    a = args()
    for tool in ("semgrep", "sqlmap"):
        v = a[f"{tool.upper()}_VERSION"]
        assert manifest[tool]["version"] == v, f"{tool}: Dockerfile {v} vs manifest"
        assert (ROOT / "src/assay/tools/requirements" / f"{tool}-{v}.txt").is_file(), (
            f"{tool}: Dockerfile {v} but no requirements file {tool}-{v}.txt"
        )


def test_c7_context_is_the_repository_root_and_ops_build_gets_the_dockerfile(
    tmp_path: Path,
) -> None:
    assert session_mod.BOX_CONTEXT == bi.SOURCE_ROOT == ROOT
    assert (ROOT / bi.BOX_DOCKERFILE_REL).is_file()
    assert "COPY src/assay/tools/requirements/" in TEXT
    seen: list[list[str]] = []

    def run(argv: list[str], timeout: float = 0) -> Outcome:
        seen.append(argv)
        return Outcome(0)

    DockerOps(run).build("t:1", Path("/r/Dockerfile"), Path("/r"), build_args={"A": "1", "B": "2"})
    assert seen[0] == [
        "docker", "build", "-f", "/r/Dockerfile", "-t", "t:1",
        "--build-arg", "A=1", "--build-arg", "B=2", "/r",
    ]  # fmt: skip


def test_box_image_builds_with_the_recipe_digest_from_the_root() -> None:
    built: list[tuple] = []

    class Ops:
        def image_exists(self, image: str) -> bool:
            return False

        def build(self, tag, dockerfile, context, build_args=None):
            built.append((tag, dockerfile, context, build_args))
            return Outcome(0)

    out = bi.box_image(Ops(), ROOT)  # type: ignore[arg-type]
    assert out.state == "built"
    digest = bi.recipe_digest(ROOT)
    assert built == [
        (bi.BOX_IMAGE, ROOT / "docker/attack-box/Dockerfile", ROOT, {"ASSAY_BOX_RECIPE": digest})
    ]
    assert HEX64.match(digest)


def test_box_image_does_not_build_when_present_and_a_missing_source_raises(
    tmp_path: Path,
) -> None:
    class Present:
        def image_exists(self, image: str) -> bool:
            return True

        def inspect_images(self, refs):
            return None  # the daemon cannot be asked: uninspected, no build (and no build method)

    assert bi.box_image(Present(), ROOT).state == "uninspected"  # type: ignore[arg-type]
    with pytest.raises(OSError):
        bi.recipe_digest(tmp_path)


def test_c8_both_from_lines_are_pinned_by_digest() -> None:
    froms = re.findall(r"^FROM (\S+)", TEXT, re.M)
    assert len(froms) == 2
    for ref in froms:
        assert re.search(r"@sha256:[0-9a-f]{64}$", ref), ref
        assert "latest" not in ref


def test_c9_setuid_and_setgid_are_stripped_and_checked() -> None:
    assert "find / -xdev -perm /6000 -type f -exec chmod a-s {} +" in TEXT
    assert '[ -z "$(find / -xdev -perm /6000 -type f)" ]' in TEXT


def test_c10_smoke_check_names_every_tool_and_the_manifest() -> None:
    for tool in ("curl", "jq", "python3", "ffuf", "nuclei", "semgrep", "sqlmap"):
        assert re.search(rf"ver {tool} ", TEXT), tool
    for pinned in ("FFUF", "NUCLEI", "SEMGREP", "SQLMAP"):
        assert f"${{{pinned}_VERSION}}" in TEXT
    assert "/opt/assay/box-tools.json" in TEXT
    assert "{schema: 1, image_version: $iv, tools: $tools," in TEXT
    # the smoke check runs as hunter, not as root
    assert TEXT.index("USER hunter") < TEXT.index("smoke check as hunter")


def test_c42_no_copy_dot_no_add_and_dockerignore_lists_the_big_folders() -> None:
    for ln in logical_lines(TEXT):
        assert not re.match(r"ADD\b", ln), ln
        assert not re.match(r"COPY\s+(--\S+\s+)*\.(\s|/)", ln), ln
    ignored = (ROOT / ".dockerignore").read_text().split()
    for entry in ("examples/", "benchmark/", "docs/", "schedule.log"):
        assert entry in ignored, entry


def test_c42_the_manual_build_hint_names_the_root_context(monkeypatch, tmp_path: Path) -> None:
    class Ops:
        def container(self, *args: str, timeout: float = 0) -> Outcome:
            return Outcome(1)

    sess = object.__new__(session_mod.HuntSession)
    sess.ops = Ops()  # type: ignore[assignment]
    monkeypatch.setattr(session_mod, "BOX_DOCKERFILE", tmp_path / "missing")
    why = sess._ensure_box_image()
    assert why is not None
    assert why.endswith("docker build -f docker/attack-box/Dockerfile -t assay-attack-box:0.1.0 .")


def test_c12_templates_pinned_by_tag_and_commit_cloned_by_tag() -> None:
    a = args()
    assert a["NUCLEI_TEMPLATES_TAG"] == "v10.5.4"
    assert a["NUCLEI_TEMPLATES_COMMIT"] == "e7a2f7f0267cc447568b0463bf398a85685e6793"
    assert re.fullmatch(r"[0-9a-f]{40}", a["NUCLEI_TEMPLATES_COMMIT"])
    assert 'git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_TAG"' in TEXT
    assert "git -C /out/templates rev-parse HEAD" in TEXT


def test_c13_a_moved_tag_fails_the_build_naming_both_hashes() -> None:
    assert '[ "$got" = "$NUCLEI_TEMPLATES_COMMIT" ]' in TEXT
    assert (
        'echo "nuclei-templates $NUCLEI_TEMPLATES_TAG: expected $NUCLEI_TEMPLATES_COMMIT, '
        'got $got" >&2; exit 1' in TEXT
    )
    assert TEXT.index("rev-parse HEAD") < TEXT.index("rm -rf /out/templates/.git")


def test_c14_count_floor_is_10000_and_checked_twice() -> None:
    assert args()["NUCLEI_TEMPLATES_MIN"] == "10000"
    assert '[ "$n" -ge "$NUCLEI_TEMPLATES_MIN" ]' in TEXT  # YAML files in the clone
    assert '[ "$count" -ge "$NUCLEI_TEMPLATES_MIN" ]' in TEXT  # what `nuclei -tl` lists


def test_c15_no_git_dir_no_update_flag_root_owned_and_not_writable() -> None:
    assert "rm -rf /out/templates/.git" in TEXT
    for flag in ("-update-templates", " -ut", "nuclei -up"):
        assert flag not in TEXT, flag
    assert "chown -R root:root /opt/nuclei /opt/nuclei-templates" in TEXT
    assert "chmod -R go-w /opt/nuclei /opt/nuclei-templates" in TEXT
    # nothing after the chmod gives hunter ownership of the tree
    assert "hunter /opt/nuclei-templates" not in TEXT


def test_c16_nuclei_on_path_is_a_wrapper_that_always_passes_duc() -> None:
    m = re.search(r"printf '(#!/bin/sh\\nexec [^']*)' > (\S+)", TEXT)
    assert m, "the wrapper is written by printf"
    body, path = m.group(1), m.group(2)
    assert "exec /opt/nuclei/bin/nuclei -duc " in body
    assert path == "/usr/local/bin/nuclei"
    assert "COPY --from=tools /out/nuclei/nuclei /opt/nuclei/bin/nuclei" in TEXT
    # the real binary is never copied to a directory that is on PATH, and PATH is not extended
    assert "/out/bin/ " in TEXT and "/out/nuclei/nuclei /usr/local" not in TEXT
    assert not re.search(r"^ENV PATH", TEXT, re.M)
    assert "mv nu/nuclei /out/bin/" not in TEXT


def test_c17_the_manifest_count_comes_from_nuclei_tl_not_a_literal() -> None:
    assert "count=$(nuclei -tl -silent" in TEXT
    assert '--argjson count "$count"' in TEXT
    assert "nuclei_templates: {tag: $tag, commit: $commit, count: $count}" in TEXT
    assert 'io.assay.box.templates="${NUCLEI_TEMPLATES_TAG}"' in TEXT


def test_c18_the_mechanism_is_named_and_the_templates_exist_once() -> None:
    comment = "\n".join(ln for ln in TEXT.splitlines() if ln.startswith("#"))
    assert ".templates-config.json" in comment and "nuclei-templates-directory" in comment
    assert "NUCLEI_TEMPLATES_DIR" in comment  # named as the candidate that is NOT the mechanism
    assert len(re.findall(r"git clone", "\n".join(logical_lines(TEXT)))) == 1
    assert len(re.findall(r"COPY --from=tools /out/templates ", TEXT)) == 1
    assert "ln -s /opt/nuclei-templates" not in TEXT
    cfg = '{"nuclei-templates-directory":"/opt/nuclei-templates"}'
    assert cfg in TEXT and "/home/hunter/.config/nuclei/.templates-config.json" in TEXT


@pytest.mark.docker
def test_c11_real_build_has_the_seven_tools_and_no_setuid_file() -> None:
    import subprocess

    tag = "assay-attack-box-test:0.1.0"
    subprocess.run(
        ["docker", "build", "-f", str(DOCKERFILE), "-t", tag, str(ROOT)], check=True, timeout=3600
    )
    out = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--user", "root", tag, "sh", "-c",
         "cat /opt/assay/box-tools.json; find / -xdev -perm /6000 -type f"],
        check=True, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    doc, _, setuid = out.stdout.partition("\n")
    manifest = json.loads(doc)
    names = {t["name"] for t in manifest["tools"]}
    assert names == {"curl", "jq", "python3", "ffuf", "nuclei", "semgrep", "sqlmap"}
    assert setuid.strip() == ""
    assert manifest["nuclei_templates"]["count"] >= 10000


@pytest.mark.docker
def test_c15_c17_real_templates_are_offline_and_not_writable() -> None:
    import subprocess

    tag = "assay-attack-box-test:0.1.0"

    def sh(user: str, cmd: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--user", user, tag, "sh", "-c", cmd],
            capture_output=True, text=True, timeout=300,
        )  # fmt: skip

    assert sh("hunter", "touch /opt/nuclei-templates/x").returncode != 0
    listed = sh("hunter", "nuclei -tl -silent | wc -l")
    count = int(sh("hunter", "jq .nuclei_templates.count /opt/assay/box-tools.json").stdout)
    assert listed.returncode == 0 and int(listed.stdout) == count
    err = sh("hunter", "nuclei -tl -silent >/dev/null").stderr
    assert "not installed" not in err and "installing" not in err


INSTRUCTIONS = {
    "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT", "VOLUME",
    "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL",
}  # fmt: skip


def test_every_dockerfile_line_is_an_instruction_or_a_continuation() -> None:
    """A RUN line missing its trailing backslash makes the next line an unknown instruction."""
    continued = False
    for number, line in enumerate(DOCKERFILE.read_text().splitlines(), 1):
        stripped = line.strip()
        if not continued and stripped and not stripped.startswith("#"):
            word = stripped.split()[0].upper()
            assert word in INSTRUCTIONS, f"line {number} starts with {word!r}"
        if stripped and not stripped.startswith("#"):
            continued = stripped.endswith("\\")
