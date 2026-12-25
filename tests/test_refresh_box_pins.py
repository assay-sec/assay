"""attack-box-pinning S5 (criteria 34-41): the pin refresh script, with fakes and no network."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "refresh_box_pins", ROOT / "scripts/refresh_box_pins.py"
)
assert spec and spec.loader
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)

DOCKERFILE = (ROOT / "docker/attack-box/Dockerfile").read_text()
OLD_NUCLEI = hashlib.sha256(b"nuclei-old").hexdigest()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Net:
    """A fake release: asset bytes by URL, the API json and checksums files by tool."""

    def __init__(self, data: dict[str, bytes], digests: dict[str, str] | None = None) -> None:
        self.data, self.digests, self.urls = dict(data), digests or {}, []

    def __call__(self, url: str) -> bytes:
        self.urls.append(url)
        if url in self.data:
            return self.data[url]
        if url.startswith("https://api.github.com/"):
            assets = [{"name": n, "digest": f"sha256:{d}"} for n, d in self.digests.items()]
            return json.dumps({"assets": assets}).encode()
        raise rp.NotFound(url)


def asset_url(tool: str, version: str, arch: str) -> str:
    repo, tpl = rp.TOOLS[tool]
    return (
        f"https://github.com/{repo}/releases/download/v{version}/{tpl.format(v=version, arch=arch)}"
    )


@pytest.fixture
def df(tmp_path: Path) -> Path:
    path = tmp_path / "Dockerfile"
    path.write_text(DOCKERFILE)
    return path


def run(df: Path, net: Net, *argv: str, ls=None) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = rp.main(
        ["--dockerfile", str(df), *argv],
        fetch=net,
        ls_remote=ls or (lambda r, t: ""),
        out=lines.append,
    )
    return code, lines


def test_c34_a_new_nuclei_version_rewrites_only_its_three_lines(df: Path) -> None:
    amd, arm = b"amd-bytes", b"arm-bytes"
    net = Net(
        {asset_url("nuclei", "3.11.2", "amd64"): amd, asset_url("nuclei", "3.11.2", "arm64"): arm}
    )
    code, lines = run(df, net, "--tool", "nuclei", "--version", "3.11.2")
    assert code == 0
    assert f"nuclei 3.11.2 linux-amd64 {sha(amd)}" in lines
    assert f"nuclei 3.11.2 linux-arm64 {sha(arm)}" in lines
    old, new = DOCKERFILE.splitlines(), df.read_text().splitlines()
    changed = [n for o, n in zip(old, new, strict=True) if o != n]
    assert changed == [  # the version ARG is declared in two build stages
        "ARG NUCLEI_VERSION=3.11.2",
        f"ARG NUCLEI_SHA256_AMD64={sha(amd)}",
        f"ARG NUCLEI_SHA256_ARM64={sha(arm)}",
        "ARG NUCLEI_VERSION=3.11.2",
    ]


def pinned_net() -> Net:
    """Assets whose bytes hash to the values the Dockerfile pins (they cannot be forged, so the
    test pins a copy of the Dockerfile to the fake bytes instead)."""
    return Net(
        {
            asset_url(t, v, a): f"{t}-{a}".encode()
            for t, v in (("ffuf", "2.1.0"), ("nuclei", "3.11.1"))
            for a in rp.ARCHES
        }
    )


def pin_to(df: Path, net: Net) -> None:
    text = df.read_text()
    for t in rp.TOOLS:
        for a in rp.ARCHES:
            v = rp.read_arg(text, rp.arg_name(t, "VERSION"))
            text = rp.set_args(
                text, {rp.arg_name(t, "SHA256", a): sha(net.data[asset_url(t, v, a)])}
            )
    df.write_text(text)


def test_c35_same_version_changed_bytes_exits_1_and_writes_nothing(df: Path, capsys) -> None:
    net = pinned_net()
    pin_to(df, net)
    before = df.read_bytes()
    net.data[asset_url("nuclei", "3.11.1", "arm64")] = b"swapped"
    code, _ = run(df, net)
    assert code == 1 and df.read_bytes() == before
    err = capsys.readouterr().err
    assert "nuclei 3.11.1 arm64" in err and sha(b"nuclei-arm64") in err and sha(b"swapped") in err


def test_c35_same_version_same_bytes_exits_0_with_no_change(df: Path) -> None:
    net = pinned_net()
    pin_to(df, net)
    before = df.read_bytes()
    assert run(df, net)[0] == 0 and df.read_bytes() == before


def test_c36_a_published_digest_that_differs_exits_1_and_the_absent_one_is_skipped(
    df: Path,
) -> None:
    net = pinned_net()
    net.digests = {"nuclei_3.11.1_linux_amd64.zip": "0" * 64}
    pin_to(df, net)
    before = df.read_bytes()
    code, _ = run(df, net, "--tool", "nuclei")
    assert code == 1 and df.read_bytes() == before
    code, lines = run(df, pinned_net(), "--tool", "ffuf")  # no API digest, no checksums file
    assert any("no published digest" in ln for ln in lines)


def test_c36_the_checksums_file_is_used_as_a_cross_check_when_present(df: Path) -> None:
    net = pinned_net()
    pin_to(df, net)
    name = "ffuf_2.1.0_linux_amd64.tar.gz"
    url = "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_checksums.txt"
    net.data[url] = f"{'1' * 64}  {name}\n".encode()
    assert run(df, net, "--tool", "ffuf")[0] == 1
    net.data[url] = (
        f"{sha(b'ffuf-amd64')}  {name}\n"
        f"{sha(b'ffuf-arm64')}  ffuf_2.1.0_linux_arm64.tar.gz\n".encode()
    )
    assert run(df, net, "--tool", "ffuf")[0] == 0


def test_c37_check_writes_nothing_and_exits_1_on_any_difference(df: Path) -> None:
    net = pinned_net()
    pin_to(df, net)
    before = df.read_bytes()
    assert run(df, net, "--check")[0] == 0
    net.data[asset_url("ffuf", "2.1.0", "amd64")] = b"other"
    assert run(df, net, "--check")[0] == 1 and df.read_bytes() == before


def test_c38_a_lightweight_tag_gives_the_plain_commit_and_an_annotated_one_the_peeled(
    df: Path,
) -> None:
    light = "e7a2f7f0267cc447568b0463bf398a85685e6793"
    assert rp.resolve_tag(lambda r, t: f"{light}\trefs/tags/{t}\n", "v10.5.4") == light
    tag_obj, peeled = "a" * 40, "b" * 40
    both = f"{tag_obj}\trefs/tags/v9\n{peeled}\trefs/tags/v9^{{}}\n"
    assert rp.resolve_tag(lambda r, t: both, "v9") == peeled
    with pytest.raises(rp.NetworkError):
        rp.resolve_tag(lambda r, t: "", "v0.0.1")


def test_c38_templates_rewrites_tag_and_commit_and_an_unknown_tag_exits_2(df: Path) -> None:
    commit = "c" * 40
    code, lines = run(
        df, Net({}), "--templates", "v10.5.5", ls=lambda r, t: f"{commit}\trefs/tags/{t}\n"
    )
    assert code == 0
    text = df.read_text()
    assert (
        "ARG NUCLEI_TEMPLATES_TAG=v10.5.5" in text
        and f"ARG NUCLEI_TEMPLATES_COMMIT={commit}" in text
    )
    assert any("e7a2f7f0267cc447568b0463bf398a85685e6793" in ln and commit in ln for ln in lines)
    before = df.read_bytes()
    assert run(df, Net({}), "--templates", "v9.9.9", ls=lambda r, t: "")[0] == 2
    assert df.read_bytes() == before


def test_c39_c40_help_documents_exit_codes_tofu_and_the_procedure(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        rp.main(["--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    for needle in ("Exit codes", "Trust on first use", "assay install --images", "generate-hashes"):
        assert needle in text
    header = DOCKERFILE.split("\nARG ", 1)[0]
    assert "refresh_box_pins.py" in header and "trust on first use" in header.lower()
    assert "exit" in header.lower()


@pytest.mark.parametrize(
    "flag,value", [("--version", "1;rm"), ("--tool", "Nuclei"), ("--tool", "x y")]
)
def test_c40_a_bad_tool_or_version_exits_2_before_any_request(df: Path, flag, value) -> None:
    net = Net({})
    assert run(df, net, flag, value)[0] == 2
    assert net.urls == []


def test_c40_a_good_version_is_accepted() -> None:
    assert rp.VERSION_RE.match("3.11.2")


def test_c41_only_official_https_hosts_and_redirects_are_checked() -> None:
    rp.check_url("https://github.com/x")
    rp.check_url("https://objects.githubusercontent.com/x")
    rp.check_url("https://api.github.com/x")
    for bad in (
        "https://evil.example/x",
        "http://github.com/x",
        "https://github.com.evil.example/",
    ):
        with pytest.raises(rp.NetworkError):
            rp.check_url(bad)
    with pytest.raises(rp.NetworkError):
        rp._Redirects().redirect_request(None, None, 302, "x", {}, "https://evil.example/a")  # type: ignore[arg-type]


def test_c41_a_download_above_the_cap_is_refused() -> None:
    class Body:
        def __init__(self, n: int) -> None:
            self.left = n

        def read(self, k: int) -> bytes:
            got = min(k, self.left)
            self.left -= got
            return b"x" * got

    assert len(rp.read_capped(Body(1024), 2048)) == 1024
    with pytest.raises(rp.NetworkError, match="larger"):
        rp.read_capped(Body(3 * 1024 * 1024), 2 * 1024 * 1024)
    assert rp.MAX_BYTES == 200 * 1024 * 1024


def test_c41_a_network_error_exits_2_and_a_crash_after_the_temp_write_keeps_the_old_file(
    df: Path, monkeypatch
) -> None:
    def refuse(url: str) -> bytes:
        raise rp.NetworkError("refused")

    before = df.read_bytes()
    assert rp.main(["--dockerfile", str(df)], fetch=refuse, out=lambda s: None) == 2
    assert df.read_bytes() == before
    net = Net({asset_url("nuclei", "3.11.2", a): a.encode() for a in rp.ARCHES})

    def boom(src, dst):
        raise OSError("crash")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        rp.write_atomic(df, "new")
    assert df.read_bytes() == before
    assert [p.name for p in df.parent.iterdir()] == [df.name]  # no temp file left behind
    assert run(df, net, "--tool", "nuclei", "--version", "3.11.2")[0] == 2
    assert df.read_bytes() == before


def test_c36_a_rate_limited_api_falls_back_to_the_checksums_file(df: Path) -> None:
    net = pinned_net()
    pin_to(df, net)
    name = "ffuf_2.1.0_linux_amd64.tar.gz"
    url = "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_checksums.txt"
    net.data[url] = f"{'1' * 64}  {name}\n".encode()

    def limited(u: str) -> bytes:
        if u.startswith("https://api.github.com/"):
            raise rp.RateLimited(u)
        return net(u)

    assert rp.published_digest(limited, "ffuf", "2.1.0", name) == "1" * 64
    assert run(df, limited, "--tool", "ffuf")[0] == 1  # type: ignore[arg-type]


def test_c36_rate_limited_and_no_checksums_file_exits_2(df: Path) -> None:
    net = pinned_net()
    pin_to(df, net)

    def down(u: str) -> bytes:
        if u.startswith("https://api.github.com/"):
            raise rp.RateLimited(u)
        if u.endswith("_checksums.txt"):
            raise rp.NetworkError(u)
        return net(u)

    assert run(df, down, "--tool", "ffuf")[0] == 2  # type: ignore[arg-type]
