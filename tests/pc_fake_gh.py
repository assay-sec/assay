"""A fake `gh` for the post-check tests: `gh api` against a JSON state file, never GitHub.

State keys: `check_runs` (the Check runs created, annotations appended by PATCH like the real API),
`fail` (a map of `"METHOD route-regex"` to an HTTP status that route answers with, exit 1, a
gh-like stderr), `fail_nth` (a map of `"METHOD route-regex"` to a list of 1-based call numbers of
that route that fail with `fail_status`),
`leak` (echo the token in the error), `error_text` (the error message, replacing the
default one) and `calls` (appended: method, path, body, whether the token was in argv)."""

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
method, body, path = "GET", None, None
i = 1
while i < len(argv):
    a = argv[i]
    if a == "-X":
        method = argv[i + 1]; i += 2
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
def refuse(status):
    save()
    leak = " token=" + token if state.get("leak") else ""
    msg = state.get("error_text") or "Resource not accessible by integration"
    sys.stderr.write(f"gh: {msg} (HTTP {status}){leak}\n")
    sys.exit(1)
seen = state.setdefault("seen", {})
for key, status in state.get("fail", {}).items():
    m, rx = key.split(" ", 1)
    if m == method and re.search(rx, route):
        refuse(status)
for key, nths in state.get("fail_nth", {}).items():
    m, rx = key.split(" ", 1)
    if m == method and re.search(rx, route):
        seen[key] = seen.get(key, 0) + 1
        if seen[key] in nths:
            refuse(state.get("fail_status", 422))
runs = state.setdefault("check_runs", [])
if method == "POST" and re.fullmatch(r"repos/[^/]+/[^/]+/check-runs", route):
    run = {"id": 500 + len(runs), **body}
    runs.append(run)
    print(json.dumps({"id": run["id"]}))
elif method == "PATCH" and re.fullmatch(r"repos/[^/]+/[^/]+/check-runs/(\d+)", route):
    cid = int(route.rsplit("/", 1)[1])
    run = next(r for r in runs if r["id"] == cid)
    out = body.get("output", {})
    run["output"] = {**run["output"], **{k: v for k, v in out.items() if k != "annotations"},
                     "annotations": run["output"]["annotations"] + out.get("annotations", [])}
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
    state.write_text(json.dumps({"check_runs": [], **data}))


def env_for(bindir: Path, state: Path) -> dict[str, str]:
    return {"PATH": f"{bindir}:{os.environ['PATH']}", "FAKE_GH_STATE": str(state)}


def calls(state: Path) -> list[dict]:
    return json.loads(state.read_text()).get("calls", [])
