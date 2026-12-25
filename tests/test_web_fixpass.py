"""web-mode fix pass (review P1, P3-P5, P7, P8, P10, P11). No model, Docker or network."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from assay.chat import files
from assay.chat.store import ChatStore
from assay.chat.tempdirs import MARKER, mark_expiry, reap_stale
from assay.redact import REPLACEMENT, Redactor, mask_secrets
from tests.conftest import FakeRunner, gitleaks_handler
from tests.test_web_s3 import tools_for
from tests.timing_support import assert_scales_linearly
from tests.web_support import PORT, RUN_B, fid, make_client, make_repo, post_headers

AWS_ID = "AKIAIOSFODNN7EXAMPLE"
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90\n-----END RSA PRIVATE KEY-----"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"


@pytest.mark.parametrize(
    ("text", "gone"),
    [
        ("password=hunter2hunter2", "hunter2hunter2"),
        ("DB_PASSWORD: s3cr3tvalue", "s3cr3tvalue"),
        ('"api_key": "abcd1234efgh"', "abcd1234efgh"),
        ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI", "wJalrXUtnFEMI"),
        ("client_secret = topsecretvalue", "topsecretvalue"),
        ("PRIVATE_KEY=zzzzzzzz1111", "zzzzzzzz1111"),
        ("postgres://admin:S3cr3tPassw0rd@db/app", "S3cr3tPassw0rd"),
        (f"id {AWS_ID} here", AWS_ID),
        (f"before\n{PEM}\nafter", "MIIBOgIBAAJBAKj34GkxFhD90"),
        (f"jwt {JWT}", JWT),
        ("Authorization: Bearer abcdef0123456789", "abcdef0123456789"),
    ],
)
def test_mask_secrets_table(text: str, gone: str) -> None:
    masked = mask_secrets(text)
    assert gone not in masked and REPLACEMENT in masked
    assert mask_secrets(masked) == masked  # idempotent


def test_mask_secrets_leaves_plain_text() -> None:
    plain = "page=2 name = widget\nhttp://host/path user@host"
    assert mask_secrets(plain) == plain
    assert mask_secrets("postgres://u:p@h/db") == f"postgres://u:{REPLACEMENT}@h/db"
    assert mask_secrets("before\n" + PEM + "\nafter").endswith("\nafter")


@pytest.mark.parametrize(
    "name",
    [
        ".env", ".env.local", ".ENV", "server.pem", "a.KEY", "c.p12", "c.pfx", "s.jks",
        "s.keystore", "id_rsa", "id_rsa.pub", "id_ed25519", "id_ecdsa", ".npmrc", ".pypirc",
        ".netrc", ".git-credentials", "credentials", "credentials.json", "x.tfstate",
        "prod.tfvars", "Credentials.JSON",
    ],
)  # fmt: skip
def test_read_repo_file_deny_list(tmp_path: Path, name: str) -> None:
    repo = make_repo(tmp_path)
    (repo / "sub").mkdir()
    (repo / "sub" / name).write_text("harmless\n", encoding="utf-8")
    (repo / "ok.txt").write_text("harmless\n", encoding="utf-8")
    (repo / "link").symlink_to(repo / "sub" / name)
    tools = tools_for(repo)
    for path in (f"sub/{name}", "link"):
        got = tools.read_repo_file(path)
        assert "content" not in got and "credentials" in got["error"], path
    assert tools.read_repo_file("ok.txt")["content"] == "harmless\n"


def test_deny_list_does_not_apply_to_run_files(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    run = repo / ".assay" / "runs" / RUN_B
    (run / "tools").mkdir(parents=True, exist_ok=True)
    (run / "tools" / "credentials.json").write_text("{}", encoding="utf-8")
    assert tools_for(repo).read_run_file("tools/credentials.json")["content"] == "{}"


def test_reviewer_examples_are_masked_without_gitleaks_help(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "cfg.txt").write_text(
        f"password=hunter2hunter2\nurl=postgres://u:p4ssw0rd@h/db\nid={AWS_ID}\n", encoding="utf-8"
    )
    log = repo / ".assay" / "runs" / RUN_B / "tools"
    log.mkdir(parents=True, exist_ok=True)
    (log / "x.log").write_text("password=hunter2hunter2 postgres://u:p4ssw0rd@h/db\n")
    tools = tools_for(repo)  # Gitleaks finds nothing
    for result in (tools.read_repo_file("cfg.txt"), tools.read_run_file("tools/x.log")):
        text = result["content"]
        for secret in ("hunter2hunter2", "p4ssw0rd", AWS_ID):
            assert secret not in text
        assert REPLACEMENT in text


def test_gitleaks_unavailable_or_failing_refuses_reads(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "a.txt").write_text("hello\n", encoding="utf-8")
    log = repo / ".assay" / "runs" / RUN_B
    (log / "tools").mkdir(parents=True, exist_ok=True)
    (log / "tools" / "x.log").write_text("hello\n", encoding="utf-8")
    broken = FakeRunner(handlers={"gitleaks": gitleaks_handler("", rc=1, stderr="boom")})
    for runner in (FakeRunner(), broken):
        tools = tools_for(repo, runner)
        for got in (tools.read_repo_file("a.txt"), tools.read_run_file("tools/x.log")):
            assert got == {"error": "secret scanning unavailable"}


def test_host_port_is_checked(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    other = PORT + 1
    for host in (f"localhost:{other}", f"127.0.0.1:{other}", "localhost", "127.0.0.1"):
        assert client.get("/api/runs", headers={"Host": host}).status_code == 421, host
    assert client.get("/api/runs", headers={"Host": f"localhost:{PORT}"}).status_code == 200


def test_dotdot_inside_the_root_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x\n", encoding="utf-8")
    text, why = files.read_confined(repo, "src/../src/app.py")
    assert text is None and "'..'" in str(why)
    assert "error" in tools_for(repo).read_repo_file("src/../src/app.py")


def test_chat_store_append_masks_on_its_own(tmp_path: Path) -> None:
    store = ChatStore(tmp_path)
    secret = "registered-value-123"
    store.append(
        "abcdef012345",
        {"event": "user", "data": {"text": f"{secret} password=hunter2hunter2"}},
        Redactor([secret]),
    )
    raw = (tmp_path / ".assay" / "chats" / "abcdef012345.jsonl").read_text(encoding="utf-8")
    assert secret not in raw and "hunter2hunter2" not in raw
    assert json.loads(raw)["data"]["text"].count(REPLACEMENT) == 2


def test_note_card_updates_from_put_response() -> None:
    from assay.web import app as web_app

    # web-redesign S4 moved the note editor from the findings cards to the finding page
    js = (Path(web_app.__file__).parent / "static" / "finding-page.js").read_text(encoding="utf-8")
    body = js.split("function noteCard", 1)[1]
    assert "show(note)" in body.split("msg.textContent = t('note_saved')")[0]
    assert "saved.textContent = note ? t('note_label')" in js and "innerHTML" not in js


def test_error_bodies_carry_no_absolute_paths(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    client, _ = make_client(repo)
    res = client.put(
        f"/api/notes/{fid(99)}", json={"status": "accepted", "text": "t"}, headers=post_headers()
    )
    assert res.status_code == 422
    assert str(tmp_path) not in res.text and str(repo.resolve()) not in res.text
    assert str(Path.home()) not in res.text and ".assay/runs" in res.text


def test_favicon_is_204_and_fields_have_ids(tmp_path: Path) -> None:
    client, _ = make_client(make_repo(tmp_path))
    assert client.get("/favicon.ico").status_code == 204
    from assay.web import app as web_app

    root = Path(web_app.__file__).parent / "static"
    for name in ("dom.js", "chat.js"):  # the field helper moved to dom.js (web-redesign)
        assert "e.name = e.id" in (root / name).read_text(encoding="utf-8")


def test_reap_stale_removes_expired_and_old_unmarked_only(tmp_path: Path) -> None:
    now = time.time()
    expired = tmp_path / "assay-chat-read-expired"
    fresh = tmp_path / "assay-chat-fresh"
    old_unmarked = tmp_path / "assay-chat-old"
    new_unmarked = tmp_path / "assay-chat-new"
    other = tmp_path / "unrelated"
    for folder in (expired, fresh, old_unmarked, new_unmarked, other):
        folder.mkdir()
        (folder / "f").write_text("x", encoding="utf-8")
    mark_expiry(expired, now=now - 3 * 24 * 3600)
    mark_expiry(fresh, now=now)
    assert (fresh / MARKER).is_file()
    os.utime(old_unmarked, (now - 48 * 3600, now - 48 * 3600))
    removed = reap_stale(tmp_path, now=now)
    assert sorted(removed) == ["assay-chat-old", "assay-chat-read-expired"]
    assert fresh.exists() and new_unmarked.exists() and other.exists()


def test_mask_output_folder_is_removed_and_marked(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    seen: list[list[str]] = []

    def handler(argv: list[str]):
        seen.append([p.name for p in Path(argv[2]).iterdir()])
        return gitleaks_handler("[]", rc=0)(argv)

    runner = FakeRunner(handlers={"gitleaks": handler})
    text, why = files.mask_output("hello", Redactor(), runner)
    assert (text, why) == ("hello", None)
    assert MARKER in seen[0] and not list(tmp_path.glob("assay-chat-*"))


@pytest.mark.speed
def test_mask_secrets_is_linear_on_large_input() -> None:
    # a quadratic scan would take 64x as long on 8x the input; judged by ratio, not by seconds
    # with a key word the key and value rule reads the text; without one it is skipped, which is
    # so fast that only a larger text can be timed
    assert_scales_linearly(lambda n: mask_secrets("token " + "x" * n), 25_600)
    assert_scales_linearly(lambda n: mask_secrets("token " + "a-" * n), 12_500)
    assert_scales_linearly(lambda n: mask_secrets("x" * n), 100_000)
    assert_scales_linearly(lambda n: mask_secrets("a-" * n), 50_000)


def test_some_lines_of_a_private_key_are_masked_though_they_do_not_look_like_one(
    tmp_path: Path,
) -> None:
    body = ["MIIEowIBAAKCAQEA" + ch * 48 for ch in "abcdef"]
    key = "\n".join(["-----BEGIN RSA PRIVATE KEY-----", *body, "-----END RSA PRIVATE KEY-----"])
    repo = make_repo(tmp_path)
    (repo / "notes.txt").write_text(f"first\n{key}\nlast\n")
    got = tools_for(repo).read_repo_file("notes.txt", "4-6")["content"]
    assert not any(line in got for line in body)
    assert tools_for(repo).read_repo_file("notes.txt", "1-1")["content"] == "first"
    assert tools_for(repo).read_repo_file("notes.txt", "10-10")["content"] == "last"
    assert "error" in tools_for(repo).read_repo_file("notes.txt", "x")
