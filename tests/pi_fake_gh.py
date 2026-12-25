"""A fake `gh` for the post-comment tests: `gh api` against a JSON state file, never GitHub.

State keys: `issue_comments` and `review_comments` (lists of comment objects), `fail` (a map of
`"METHOD route-regex"` to an HTTP status that route answers with, exit 1 and a gh-like stderr),
`calls` (appended: method, path, body, whether the token was in argv). Pages: a GET with
`--paginate` prints the list as two JSON arrays, like gh does."""

from __future__ import annotations

import json
import os
from pathlib import Path

FAKE = r"""#!/usr/bin/env python3
import json, os, re, sys
state_path = os.environ["FAKE_GH_STATE"]
state = json.load(open(state_path))
argv = sys.argv[1:]
assert argv[0] == "api", argv
method, paginate, body, path = "GET", False, None, None
i = 1
while i < len(argv):
    a = argv[i]
    if a == "-X":
        method = argv[i + 1]; i += 2
    elif a == "--paginate":
        paginate = True; i += 1
    elif a == "--input":
        body = json.load(open(argv[i + 1])); i += 2
        if method == "GET":
            method = "POST"
    else:
        path = a; i += 1
route = path.split("?")[0]
token = os.environ.get("GH_TOKEN", "")
leaked = bool(token) and token in " ".join(argv)
state.setdefault("calls", []).append(
    {"method": method, "path": route, "body": body, "token_in_argv": leaked}
)
def save():
    json.dump(state, open(state_path, "w"))
for key, status in state.get("fail", {}).items():
    m, rx = key.split(" ", 1)
    if m == method and re.search(rx, route):
        save()
        leak = " token=" + token if state.get("leak") else ""
        tail = state.get("stderr_tail", "")
        msg = f"gh: Resource not accessible by integration (HTTP {status}){leak}{tail}"
        sys.stderr.write(msg + "\n")
        sys.exit(1)
m = re.fullmatch(r"repos/([^/]+/[^/]+)/(issues|pulls)/(\d+)/comments", route)
m2 = re.fullmatch(r"repos/([^/]+/[^/]+)/(issues|pulls)/comments/(\d+)", route)
bot = state.get("bot", "github-actions[bot]")
if m and method == "GET":
    items = state["issue_comments" if m.group(2) == "issues" else "review_comments"]
    half = len(items) // 2
    print(json.dumps(items[:half])); print(json.dumps(items[half:]))
elif m and method == "POST":
    key = "issue_comments" if m.group(2) == "issues" else "review_comments"
    new = {"id": 1000 + len(state[key]), "user": {"login": bot}, **body}
    state[key].append(new)
    print(json.dumps(new))
elif m2 and method == "PATCH":
    key = "issue_comments" if m2.group(2) == "issues" else "review_comments"
    for c in state[key]:
        if c["id"] == int(m2.group(3)):
            c.update(body)
    print("{}")
else:
    sys.stderr.write(f"gh: Not Found (HTTP 404) {method} {route}\n")
    save(); sys.exit(1)
save()
"""


def install(bindir: Path, state: Path, data: dict) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    gh = bindir / "gh"
    gh.write_text(FAKE)
    gh.chmod(0o755)
    state.write_text(json.dumps({"issue_comments": [], "review_comments": [], **data}))


def env_for(bindir: Path, state: Path) -> dict[str, str]:
    return {"PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_GH_STATE": str(state)}


def calls(state: Path) -> list[dict]:
    return json.loads(state.read_text()).get("calls", [])
