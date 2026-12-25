"""web-ux S4 (checks C36-C40, and the code excerpt of C33-C35 that batch 1 closed): a patch is a
diff the agent shows and the user copies; no route, tool or function applies it."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from assay.chat.actions import MAX_DIFF_BYTES, MAX_DIFF_LINES, MAX_PATCHES
from assay.web.app import STATIC
from tests.chat_support import events_of
from tests.js_support import run_node
from tests.test_wux_s3 import act, ask, nothing_ran, setup, suggest
from tests.web_support import fid

SRC = Path(__file__).parent.parent / "src" / "assay"
SECRET = "sk-ant-api03-SUPERSECRETVALUE1234567890"
DIFF = "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-print('hello')\n+print('hello, world')\n"


def patches(*calls: tuple[Any, ...]):
    answers: list[Any] = []

    def script(tools: Any, sink: Any) -> None:
        sink({"type": "assistant", "text": "A fix."})
        for args in calls:
            answers.append(tools.propose_patch(*args))

    script.answers = answers  # type: ignore[attr-defined]
    return script


def tree_hashes(repo: Path) -> dict[str, str]:
    """Every file of the target outside the Assay's own `.assay` folder."""
    return {
        str(p.relative_to(repo)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(repo.rglob("*"))
        if p.is_file() and ".assay" not in p.relative_to(repo).parts
    }


# -- C36 ---------------------------------------------------------------------------------------


def test_valid_patch_is_shown_and_logged(tmp_path: Path) -> None:
    script = patches((fid(1), "src/app.py", DIFF))
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    assert script.answers[0]["n"] == 1 and "error" not in script.answers[0]
    shown = events_of(chat, "patch_proposed")
    assert shown == [{"n": 1, "finding_id": fid(1), "path": "src/app.py", "diff": DIFF}]
    stored = (repo / ".assay" / "chats" / f"{chat.id}.jsonl").read_text()
    assert "patch_proposed" in stored


def test_plain_headers_without_a_and_b_are_accepted(tmp_path: Path) -> None:
    plain = DIFF.replace("a/src/app.py", "src/app.py").replace("b/src/app.py", "src/app.py")
    script = patches((fid(1), "src/app.py", plain))
    client, hub, _repo, _docker, _ = setup(tmp_path, script)
    ask(client, hub)
    assert "error" not in script.answers[0]


def test_the_page_marks_added_and_removed_lines_by_class() -> None:
    chat_js = (STATIC / "chat.js").read_text(encoding="utf-8")
    body = chat_js.split("function addPatch", 1)[1].split("function line", 1)[0]
    assert "diffLines(d.diff)" in body and "'dl ' + l.cls" in body
    assert "h('div', 'dl ' + l.cls, l.text)" in body  # the diff line enters as textContent
    css = (STATIC / "dashboard.css").read_text(encoding="utf-8")
    assert "pre.patch .add" in css and "pre.patch .del" in css
    run_node("patch.test.mjs", "diff lines get one class each")


# -- C37 ---------------------------------------------------------------------------------------


def refusals() -> list[tuple[str, tuple[Any, ...]]]:
    big = (
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x\n+" + "y" * (MAX_DIFF_BYTES + 1) + "\n"
    )
    long = DIFF + "+z\n" * MAX_DIFF_LINES
    two = DIFF + "--- a/src/other.py\n+++ b/src/other.py\n@@ -1 +1 @@\n-a\n+b\n"
    return [
        ("credentials file", (fid(1), ".env", DIFF.replace("src/app.py", ".env"))),
        ("a .git path", (fid(1), ".git/config", DIFF.replace("src/app.py", ".git/config"))),
        ("a parent path", (fid(1), "../x.py", DIFF.replace("src/app.py", "../x.py"))),
        ("an absolute path", (fid(1), "/etc/passwd", DIFF.replace("src/app.py", "/etc/passwd"))),
        ("a missing file", (fid(1), "src/none.py", DIFF.replace("src/app.py", "src/none.py"))),
        ("21 KB", (fid(1), "src/app.py", big)),
        ("401+ lines", (fid(1), "src/app.py", long)),
        ("two files", (fid(1), "src/app.py", two)),
        (
            "other header",
            (fid(1), "src/app.py", DIFF.replace("+++ b/src/app.py", "+++ b/outro.py")),
        ),
        ("prose", (fid(1), "src/app.py", "please change print to say hello, world")),
        ("no hunk", (fid(1), "src/app.py", "--- a/src/app.py\n+++ b/src/app.py\n")),
        ("git headers", (fid(1), "src/app.py", "diff --git a/src/app.py b/src/app.py\n" + DIFF)),
        ("unknown finding", ("f" * 16, "src/app.py", DIFF)),
        ("empty", (fid(1), "src/app.py", "")),
    ]


def test_invalid_patches_are_errors_and_show_nothing(tmp_path: Path) -> None:
    cases = refusals()
    script = patches(*[args for _name, args in cases])
    client, hub, repo, _docker, _ = setup(tmp_path, script)
    config = repo / "assay.yaml"
    config.write_text(config.read_text().replace("max_steps: 10", "max_steps: 60"))
    before = tree_hashes(repo)
    chat = ask(client, hub)
    for (name, _args), answer in zip(cases, script.answers, strict=True):
        assert "error" in answer, name
    assert events_of(chat, "patch_proposed") == []
    assert tree_hashes(repo) == before


def test_the_sixth_patch_is_refused(tmp_path: Path) -> None:
    script = patches(*[(fid(1), "src/app.py", DIFF)] * 7)
    client, hub, _repo, _docker, _ = setup(tmp_path, script)
    chat = ask(client, hub)
    assert [("error" in a) for a in script.answers] == [False] * MAX_PATCHES + [True, True]
    assert len(events_of(chat, "patch_proposed")) == MAX_PATCHES == 5


# -- C38 ---------------------------------------------------------------------------------------


def test_the_diff_is_masked_before_it_is_shown_or_stored(tmp_path: Path) -> None:
    leaky = DIFF.replace("+print('hello, world')", f"+KEY = '{SECRET}'")
    script = patches((fid(1), "src/app.py", leaky))
    client, hub, repo, _docker, _ = setup(tmp_path, script, env={"ANTHROPIC_API_KEY": SECRET})
    chat = ask(client, hub)
    shown = events_of(chat, "patch_proposed")[0]["diff"]
    assert SECRET not in shown and "KEY" in shown
    stored = (repo / ".assay" / "chats" / f"{chat.id}.jsonl").read_text()
    assert SECRET not in stored
    assert SECRET not in json.dumps(chat.snapshot(0))


def test_no_target_file_changes_after_a_full_fake_conversation(tmp_path: Path) -> None:
    """C38 and C47: suggestions, patches, a click and a dismissal; the target is untouched and
    nothing ran without a click."""

    def conversation(tools: Any, sink: Any) -> None:
        sink({"type": "assistant", "text": "Here is a fix and some next steps."})
        tools.propose_patch(fid(1), "src/app.py", DIFF)
        tools.suggest_action("rescan", fid(1), "Scan again")
        tools.suggest_action("test_finding", fid(1), "Test it")
        tools.suggest_action("mark_note", fid(1), "Mark", "accepted")
        tools.suggest_action("fix_guide", fid(1), "Guide")

    client, hub, repo, docker, _ = setup(tmp_path, conversation)
    before = tree_hashes(repo)
    chat = ask(client, hub)
    nothing_ran(repo, docker, client)  # no task, note, scan or container without a click
    assert tree_hashes(repo) == before
    assert act(client, chat, 3).status_code == 202  # a click that writes only notes.json
    assert act(client, chat, 1, "dismiss").status_code == 202
    assert tree_hashes(repo) == before  # the target's files are the same, byte for byte
    assert (repo / "src" / "app.py").read_text() == "print('hello')\n"


# -- C39 (the copy button is Node-tested) ------------------------------------------------------


def test_copy_button_success_and_failure_paths() -> None:
    run_node("patch.test.mjs", "copy")
    chat_js = (STATIC / "chat.js").read_text(encoding="utf-8")
    assert "copyText(d.diff, window.navigator.clipboard)" in chat_js
    assert "selectAllChildren(pre)" in chat_js and "t('copy_manual')" in chat_js
    from assay.web.i18n import UI

    assert UI["en"]["copy_manual"] == "copy with Ctrl-C" and UI["pt-BR"]["copied"] == "copiado"


# -- C40 ---------------------------------------------------------------------------------------


def test_no_route_tool_or_function_applies_a_patch(tmp_path: Path) -> None:
    from assay.chat.tools import DESCRIPTIONS, READ_TOOLS

    script = suggest()
    client, _hub, _repo, _docker, _ = setup(tmp_path, script)
    for route in client.app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", None) or set()
        assert "apply" not in path.lower() and "patch" not in path.lower(), path
        assert "PATCH" not in methods, path
    assert not [name for name in READ_TOOLS if "apply" in name or name.startswith("write")]
    assert all("apply" not in name for name in DESCRIPTIONS)

    banned = re.compile(
        r"git\s+apply|\"apply\"|'apply'|\bpatch\s+-p|unidiff|whatthepatch|\bdef\s+apply\w*|"
        r"\bapply_patch|Path\([^)]*\)\.write_(text|bytes)\(repo",
        re.IGNORECASE,
    )
    hits: list[str] = []
    for folder in ("chat", "web"):
        for path in sorted((SRC / folder).rglob("*.py")):
            for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if (
                    banned.search(text)
                    and "never applies" not in text
                    and "apply a patch" not in text
                ):
                    hits.append(f"{path.relative_to(SRC)}:{number}: {text.strip()}")
    assert not hits, hits
    for path in sorted((SRC / "web" / "static").glob("*.js")):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"/apply|method:\s*'PATCH'|applyPatch", text), path.name
