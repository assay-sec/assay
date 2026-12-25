"""The probe program: standard library only, no model, no import from `assay` except the pure rule
file `accesslib.py`, which sits next to this file in the container.

It runs inside a container on the run's internal network (`python agent.py plan.json`; the plan
is copied in as a file because it holds the throwaway password) or in-process in tests. It reads a
plan of closed operations, sends the requests to `plan["base_url"]` only, and prints one JSON
document: for every request a ledger record (method, path, content form, body template with
`<user>`/`<password>` placeholders, status, milliseconds, a hash of the normalised body, its
first 200 cleaned characters). A response body is never returned and a throwaway value is
replaced by its placeholder in every text that leaves this program. Cookies live in memory only
and never leave it (a record carries cookie names)."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import sys
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urlsplit

try:
    from assay.controls.probes import accesslib
except ImportError:  # in the probe container the file is copied next to this one
    import accesslib  # type: ignore[no-redef]

SNIPPET = 200
BODY_READ = 65536
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")


def _fill(text: str, values: dict[str, str]) -> str:
    for name, value in values.items():
        text = text.replace(f"<{name}>", value)
    return text


PLACEHOLDER = {
    "user": "user",
    "ghost": "user",
    "burst": "user",
    "existing": "user",
    "password": "password",
    "wrong": "password",
}


def _normalise(text: str, pairs: list[tuple[str, str]]) -> str:
    """Replace each throwaway value (longest first) by the placeholder of its role."""
    for value, name in sorted(pairs, key=lambda p: -len(p[0])):
        if value:
            text = text.replace(value, f"<{name}>")
    return text


def _body(req: dict[str, Any], values: dict[str, str]) -> tuple[bytes | None, str, str | None]:
    """(bytes to send, recorded template, content type)."""
    form = req.get("form")
    fields = [(str(k), str(v)) for k, v in req.get("fields") or []]
    if form == "json":
        template = json.dumps(dict(fields), separators=(",", ":"))
        sent = json.dumps({k: _fill(v, values) for k, v in fields}, separators=(",", ":"))
        return sent.encode(), template, "application/json"
    if form == "form":
        template = urlencode(fields, safe="<>@")
        sent = urlencode([(k, _fill(v, values)) for k, v in fields])
        return sent.encode(), template, "application/x-www-form-urlencoded"
    return None, "", None


class Session:
    def __init__(self, plan: dict[str, Any]) -> None:
        parts = urlsplit(plan["base_url"])
        self.host = parts.hostname or ""
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.https = parts.scheme == "https"
        self.vars: dict[str, str] = dict(plan.get("vars") or {})
        self.timeout = float(plan.get("request_timeout", 8))
        self.lockout = [t.lower() for t in plan.get("lockout_texts") or []]
        self.jar: dict[str, str] = {}
        self.n = 0

    def send(self, req: dict[str, Any], op_id: str) -> dict[str, Any]:
        override = dict(req.get("vars") or {})
        values = {**self.vars, **override}
        for placeholder, source in (req.get("use") or {}).items():
            values[placeholder] = self.vars.get(source, "")
        # only the throwaway values are scrubbed from what leaves; a weak literal is public text
        secret = [(v, PLACEHOLDER[n]) for n, v in self.vars.items() if n in PLACEHOLDER]
        secret.append((values.get("user", ""), "user"))
        user_suffix = None
        if "user" in override and override["user"].startswith(self.vars.get("user", "\0")):
            user_suffix = override["user"][len(self.vars["user"]) :]
        method = str(req.get("method", "GET")).upper()
        path = str(req.get("path", "/"))
        body, template, ctype = _body(req, values)
        headers = {"Connection": "close", "Accept": "*/*", "User-Agent": "assay-probe"}
        if ctype:
            headers["Content-Type"] = ctype
        if req.get("send_session") and self.jar:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        self.n += 1
        rec: dict[str, Any] = {
            "i": self.n,
            "op": op_id,
            "label": req.get("label"),
            "method": method,
            "path": path,
            "form": req.get("form"),
            "body_template": template,
            "status": None,
            "use": req.get("use"),
            "user_suffix": user_suffix,
            "password_literal": override.get("password"),
        }
        started = time.perf_counter()
        try:
            if not path.startswith("/"):
                raise ValueError("path")
            cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
            conn = cls(self.host, self.port, timeout=self.timeout)
            try:
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read(BODY_READ)
                hdrs = resp.getheaders()
                status = resp.status
            finally:
                conn.close()
        except Exception as exc:
            rec["ms"] = int((time.perf_counter() - started) * 1000)
            rec.update(error=type(exc).__name__, hash=None, snippet="", retry_after=False)
            rec.update(lockout=False, hsts=None, cookies=[])
            return rec
        rec["ms"] = int((time.perf_counter() - started) * 1000)
        text = raw.decode("utf-8", "replace")
        norm = _normalise(text, secret)
        rec["status"] = status
        rec["hash"] = hashlib.sha256(norm.encode()).hexdigest()[:16]
        rec["snippet"] = _CTRL.sub(" ", norm[:SNIPPET]).strip()
        low = {k.lower(): v for k, v in hdrs}
        rec["retry_after"] = "retry-after" in low
        rec["lockout"] = any(t in norm.lower()[:4000] for t in self.lockout)
        rec["hsts"] = low.get("strict-transport-security")
        rec["location"] = _normalise(low.get("location", ""), secret)[:120] or None
        cookies = [(k, v) for k, v in hdrs if k.lower() == "set-cookie"]
        rec["cookies"] = sorted({v.split("=", 1)[0].strip() for _k, v in cookies})
        if req.get("capture"):
            for _k, v in cookies:
                pair = v.split(";", 1)[0]
                name, eq, val = pair.partition("=")
                if eq:
                    self.jar[name.strip()] = val.strip()
        if req.get("json_body") and status == 200:
            try:
                rec["json"] = json.loads(text) if len(raw) < BODY_READ else None
            except ValueError:
                rec["json"] = None
        return rec


# -- access probes (access-probes): GET only, headers come from the plan, no body ever leaves ------


def _split(line: str) -> tuple[str, str]:
    name, _, value = line.partition(":")
    return name.strip(), value.strip()


def _fetch(s: Session, path: str, header: str | None = None, origin: str | None = None) -> dict:
    """One GET. Returns the facts of the answer; the cleaned body text stays in `_text` for the
    caller's similarity and is dropped before anything is recorded."""
    headers = {"Connection": "close", "Accept": "*/*", "User-Agent": "assay-probe"}
    if header:
        name, value = _split(header)
        headers[name] = value
    if origin is not None:
        headers["Origin"] = origin
    out: dict[str, Any] = {"path": path, "method": "GET", "status": None, "_text": ""}
    try:
        if not path.startswith("/"):
            raise ValueError("path")
        cls = http.client.HTTPSConnection if s.https else http.client.HTTPConnection
        conn = cls(s.host, s.port, timeout=s.timeout)
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(BODY_READ)
            hdrs = resp.getheaders()
            out["status"] = resp.status
        finally:
            conn.close()
    except Exception as exc:
        out["error"] = type(exc).__name__
        return out
    s.n += 1
    low = {k.lower(): v for k, v in hdrs}
    out["length"] = len(raw)
    out["_text"] = raw.decode("utf-8", "replace")
    out["norm_len"] = len(accesslib.normalise(out["_text"]))
    location = urlsplit(low.get("location", "")).path
    out["location"] = location[:120] or None  # a path only: never a query or a host
    out["acao"] = low.get("access-control-allow-origin", "")[:100]
    out["acac"] = low.get("access-control-allow-credentials", "")[:20]
    return out


def _record(s: Session, op_id: str, label: str, got: dict, base: dict | None = None) -> dict:
    rec = {
        "i": s.n,
        "op": op_id,
        "label": label,
        "method": "GET",
        "path": got["path"],
        "status": got["status"],
        "length": got.get("length"),
        "norm_len": got.get("norm_len"),
        "similarity": None,
        "location": got.get("location"),
        "acao": got.get("acao"),
        "acac": got.get("acac"),
    }
    if got.get("error"):
        rec["error"] = got["error"]
    if base is not None and got["status"] is not None:
        rec["similarity"] = round(accesslib.similarity(base["_text"], got["_text"]), 4)
    return rec


def op_access(
    s: Session,
    op: dict[str, Any],
    plan: dict[str, Any],
    clock: Callable[[], float] = time.perf_counter,
) -> dict[str, Any]:
    """Each object path: GET with `user`, then (when that is a usable baseline) GET with `other`
    and GET with no credentials. The op's time budget is checked before every request, so no
    request starts after it ran out (criterion 11); what was not sent is counted by the caller."""
    sessions = plan["sessions"]
    oid = str(op["id"])
    records: list[dict[str, Any]] = []
    started = clock()
    budget = float(op.get("budget_s", 90))

    def out_of_time() -> bool:
        return clock() - started >= budget

    for path in op["paths"]:
        if out_of_time():
            return {"id": oid, "op": "access", "records": records, "truncated": True}
        base = _fetch(s, path, sessions["user"])
        records.append(_record(s, oid, "user", base))
        if not accesslib.baseline_ok(records[-1]):
            continue
        if out_of_time():
            return {"id": oid, "op": "access", "records": records, "truncated": True}
        records.append(_record(s, oid, "other", _fetch(s, path, sessions["other"]), base))
        if out_of_time():
            return {"id": oid, "op": "access", "records": records, "truncated": True}
        records.append(_record(s, oid, "anon", _fetch(s, path), base))
    return {"id": oid, "op": "access", "records": records, "truncated": False}


def op_jwt(s: Session, op: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    """The first path that answers 2xx with the token and 401 or 403 without it, then the
    tampered tokens against it."""
    user = plan["sessions"]["user"]
    oid = str(op["id"])
    out: dict[str, Any] = {"id": oid, "op": "jwt", "records": [], "endpoint": None}
    chosen: tuple[str, dict] | None = None
    for path in op["paths"]:
        token = _fetch(s, path, user)
        anon = _fetch(s, path)
        out["records"].append(_record(s, oid, "token", token))
        out["records"].append(_record(s, oid, "anon", anon))
        if accesslib.baseline_ok(out["records"][-2]) and anon["status"] in (401, 403):
            chosen = (path, token)
            break
    if chosen is None:
        return out
    path, token = chosen
    out["endpoint"] = path
    none_accepted = False
    for label, header, _tampered in accesslib.tamper_variants(user):
        if label in accesslib.NONE_LABELS and none_accepted:
            continue
        got = _fetch(s, path, header)
        rec = _record(s, oid, label, got, token)
        out["records"].append(rec)
        if label in accesslib.NONE_LABELS and accesslib.same(rec):
            none_accepted = True
    return out


def op_cors(s: Session, op: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    """Up to `max` paths that answer 2xx with the session, each asked again with a foreign origin
    and with `Origin: null`, the session header on every request."""
    user = plan["sessions"]["user"]
    oid = str(op["id"])
    out: dict[str, Any] = {"id": oid, "op": "cors", "records": [], "tested": 0}
    for path in op["paths"]:
        if out["tested"] >= int(op.get("max", 10)):
            break
        base = _fetch(s, path, user)
        out["records"].append(_record(s, oid, "session", base))
        if not accesslib.ok(base["status"]):
            continue
        out["tested"] += 1
        for label, origin in (("foreign", accesslib.CORS_ORIGIN), ("null", "null")):
            out["records"].append(_record(s, oid, label, _fetch(s, path, user, origin)))
    return out


def _token_from(kind: str, name: str, status: int, headers: list, text: str) -> str | None:
    if kind == "json":
        try:
            data: Any = json.loads(text)
        except ValueError:
            return None
        for part in name.split("."):
            if isinstance(data, dict) and part in data:
                data = data[part]
            elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
                data = data[int(part)]
            else:
                return None
        return str(data) if isinstance(data, str | int | float) and data != "" else None
    if kind == "header":
        return next((v for k, v in headers if k.lower() == name.lower() and v), None)
    for k, v in headers:
        if k.lower() == "set-cookie":
            cname, eq, cvalue = v.split(";", 1)[0].partition("=")
            if eq and cname.strip() == name and cvalue.strip():
                return cvalue.strip()
    return None


def log_in(s: Session, spec: dict[str, Any]) -> dict[str, str] | str:
    """The session header of `user` and `other` from a login block of the plan (the replay logs
    both in again on the clean target), or the reason it failed (no secret in it)."""
    sessions: dict[str, str] = {}
    for who, creds in spec["users"].items():
        fields = {spec["username_field"]: creds[0], spec["password_field"]: creds[1]}
        if spec["format"] == "json":
            body, ctype = json.dumps(fields), "application/json"
        else:
            body, ctype = urlencode(fields), "application/x-www-form-urlencoded"
        try:
            cls = http.client.HTTPSConnection if s.https else http.client.HTTPConnection
            conn = cls(s.host, s.port, timeout=s.timeout)
            try:
                conn.request(
                    "POST",
                    spec["url"],
                    body=body.encode(),
                    headers={"Content-Type": ctype, "Connection": "close"},
                )
                resp = conn.getresponse()
                text = resp.read(BODY_READ).decode("utf-8", "replace")
                headers, status = resp.getheaders(), resp.status
            finally:
                conn.close()
        except Exception:
            return f"{who}: no answer"
        if not 200 <= status < 400:
            return f"{who}: status {status}"
        kind, _, name = spec["token_from"].partition(":")
        token = _token_from(kind, name, status, headers, text)
        if token is None:
            return f"{who}: missing {spec['token_from']}"
        sessions[who] = spec["send"].replace("{token}", token)
    return sessions


def limited(rec: dict[str, Any], first: dict[str, Any] | None = None) -> bool:
    """A limit status, a Retry-After header, or a lockout text that is not form help text: the
    text counts on a non-2xx answer, or when the first answer of the sequence did not have it."""
    if rec.get("status") in (429, 423) or rec.get("retry_after"):
        return True
    if not rec.get("lockout"):
        return False
    status = rec.get("status")
    if isinstance(status, int) and not 200 <= status < 300:
        return True
    return first is not None and rec is not first and not first.get("lockout")


def run_op(s: Session, op: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    kind = op.get("op")
    oid = str(op.get("id"))
    out: dict[str, Any] = {"id": oid, "op": kind, "records": []}
    not_there = set(plan.get("not_there") or (404, 405, 415))
    if kind == "find_shape":
        fallback: tuple[dict[str, Any], str] | None = None
        weak_status = set(op.get("prefer_not") or ())
        for shape in op["shapes"]:
            req = {
                "method": op.get("method", "POST"),
                "path": op["path"],
                "form": shape["form"],
                "fields": shape["fields"],
                "label": shape["name"],
            }
            rec = s.send(req, oid)
            out["records"].append(rec)
            if rec["status"] is not None and rec["status"] not in not_there:
                if rec["status"] not in weak_status:
                    out["shape"] = shape["name"]
                    return out
                fallback = fallback or (rec, shape["name"])
        out["shape"] = fallback[1] if fallback else None
    elif kind == "sequence":
        window = op.get("window_s")
        started = time.perf_counter()
        for req in op["requests"]:
            if window is not None and time.perf_counter() - started > float(window):
                out["truncated"] = True
                break
            rec = s.send(req, oid)
            out["records"].append(rec)
            if op.get("stop_on_limit") and limited(rec, out["records"][0]):
                break
            status = rec.get("status")
            if op.get("stop_on_ok") and status is not None and 200 <= status < 300:
                break
            if op.get("stop_not_in") and status not in op["stop_not_in"]:
                break
            if req.get("pause_ms"):
                time.sleep(int(req["pause_ms"]) / 1000)
    elif kind == "get_json":
        for path in op["paths"]:
            rec = s.send({"method": "GET", "path": path, "json_body": True}, oid)
            out["records"].append(rec)
            if isinstance(rec.get("json"), dict):
                break
    elif kind == "access":
        return op_access(s, op, plan)
    elif kind == "jwt":
        return op_jwt(s, op, plan)
    elif kind == "cors":
        return op_cors(s, op, plan)
    else:
        out["error"] = "unknown operation"
    return out


def run(plan: dict[str, Any]) -> dict[str, Any]:
    s = Session(plan)
    if plan.get("login"):  # the replay: both identities log in again on the clean target
        got = log_in(s, plan["login"])
        if isinstance(got, str):
            return {"error": f"login failed: {got}", "results": []}
        plan = {**plan, "sessions": got}
    results = []
    for op in plan.get("ops") or []:
        try:
            results.append(run_op(s, op, plan))
        except Exception as exc:  # one operation failing never hides the others
            results.append(
                {
                    "id": str(op.get("id")),
                    "op": op.get("op"),
                    "records": [],
                    "error": type(exc).__name__,
                }
            )
    return {"results": results}


def replay_main(plan: dict[str, Any]) -> int:
    """The access replay: exit 0 only when the verdict named by `plan["replay"]` holds again. It
    prints statuses and the verdict, never a header or a body."""
    doc = run(plan)
    records = [r for res in doc.get("results") or [] for r in res.get("records") or []]
    if doc.get("error"):
        print(f"replay: {doc['error']}")
    held = accesslib.replay_holds(plan["replay"], records) if not doc.get("error") else False
    shown = [
        {k: r.get(k) for k in ("label", "path", "status", "length", "similarity")} for r in records
    ]
    print("ASSAY_REPLAY_RECORDS " + json.dumps(shown))
    print(f"replay {plan['replay']['rule']}: {'holds' if held else 'differs'}")
    return 0 if held else 1


def main(argv: list[str]) -> int:
    with open(argv[1], encoding="utf-8") as fh:
        plan = json.load(fh)
    if plan.get("replay"):
        return replay_main(plan)
    json.dump(run(plan), sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
