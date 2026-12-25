"""Criterion 34: a probe finding carries a PoC in the hunter's format (an `sh` script that exits 0
when the proof holds) and is replayed by `assay.hunt.replay.replay_all` with no model call: first
with the target stopped (it must fail), then against a freshly recreated target (it must exit 0).
The script sends the recorded requests, exits 0 only when the status sequence equals the
recorded one and prints what it saw; for a weak-password or enumeration finding the replay is
confirmed only when the acceptance verdict, or the same discriminator, holds again. It makes its
own throwaway user and password, so no credential is ever written."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from assay.controls.probes import accesslib, judge
from assay.controls.probes import shapes as S
from assay.controls.probes.judge import ProbeResult
from assay.hunt.candidate import Candidate
from assay.hunt.replay import ReplaySession, replay_all
from assay.redact import Redactor

REPLAYED = "replayed: same status sequence"
DIFFERED = "replay differed"

_PROGRAM = r"""
import hashlib, http.client, json, os, re, sys, secrets, time
from urllib.parse import parse_qsl, urlencode, urlsplit

PLAN = json.loads(PLAN_JSON)
EXPECTED = PLAN["expected"]
parts = urlsplit(os.environ["TARGET_URL"])
V = {"user": "assay_" + secrets.token_hex(4), "password": "Aa1!" + secrets.token_hex(8),
     "ghost": "assay_" + secrets.token_hex(4), "wrong": "Zz9#" + secrets.token_hex(8),
     "burst": "assay_" + secrets.token_hex(4)}
ROLE = {"password": "password", "wrong": "password"}
got = []
seen = []

def norm(text, vals):
    pairs = [(v, ROLE.get(k, "user")) for k, v in V.items()] + [(vals["user"], "user")]
    for v, name in sorted(pairs, key=lambda p: -len(p[0])):
        text = text.replace(v, "<%s>" % name)
    return text

for r in PLAN["requests"]:
    vals = dict(V)
    for ph, src in (r.get("use") or {}).items():
        vals[ph] = V[src]
    if r.get("user_suffix"):
        vals["user"] = V["user"] + r["user_suffix"]
    if r.get("password_literal"):
        vals["password"] = r["password_literal"]
    def fill(t):
        for k, v in vals.items():
            t = t.replace("<%s>" % k, v)
        return t
    body, headers = None, {"Connection": "close"}
    if r["form"] == "json":
        body = json.dumps({k: fill(v) for k, v in json.loads(r["body_template"]).items()})
        headers["Content-Type"] = "application/json"
    elif r["form"] == "form":
        body = urlencode([(k, fill(v)) for k, v in parse_qsl(r["body_template"])])
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    rec = {"label": r.get("label"), "status": None}
    try:
        c = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=8)
        t0 = time.perf_counter()
        c.request(r["method"], r["path"], body=body, headers=headers)
        resp = c.getresponse()
        raw = resp.read(65536)
        rec["ms"] = int((time.perf_counter() - t0) * 1000)
        text = norm(raw.decode("utf-8", "replace"), vals)
        hdrs = resp.getheaders()
        rec["status"] = resp.status
        rec["hash"] = hashlib.sha256(text.encode()).hexdigest()[:16]
        rec["snippet"] = re.sub(r"[\x00-\x1f\x7f]+", " ", text[:200]).strip()
        rec["cookies"] = sorted({v.split("=", 1)[0].strip() for k, v in hdrs
                                 if k.lower() == "set-cookie"})
        low = {k.lower(): v for k, v in hdrs}
        rec["location"] = norm(low.get("location", ""), vals)[:120] or None
        rec["retry_after"] = "retry-after" in low
        rec["lockout"] = any(t in text.lower()[:4000] for t in PLAN["lockout_texts"])
        c.close()
    except Exception:
        pass
    got.append(rec["status"])
    seen.append(rec)
print("expected", EXPECTED)
print("got     ", got)
print("ASSAY_REPLAY_RECORDS " + json.dumps(seen))
sys.exit(0 if got == EXPECTED else 1)
"""


ACCESS_PLAN_MARK = "# assay-access-plan: "
ACCESS_CWE = {
    accesslib.RULE_BOLA: "CWE-639",
    accesslib.RULE_JWT_NONE: "CWE-347",
    accesslib.RULE_JWT_SIGNATURE: "CWE-347",
    accesslib.RULE_CORS_REFLECTED: "CWE-942",
    accesslib.RULE_CORS_NULL: "CWE-942",
}


def access_poc(result: ProbeResult, key: str) -> str:
    """The PoC of an access finding. It holds no secret: the program and the plan (logins, the
    replay verdict) are files that `StackReplay` copies into the container, and the script says
    which plan by `key` (the finding id)."""
    return (
        f"# assay access probe PoC for {result.rule} on {result.endpoint}\n"
        "# exit 0 only when the same verdict holds on the clean target after both identities log\n"
        "# in again (<identity-user>, <identity-other>); the plan with the logins is a 0600 file\n"
        f"{ACCESS_PLAN_MARK}{key}\n"
        "python -B /tmp/agent.py /tmp/plan.json\n"
    )


def poc_script(result: ProbeResult, key: str = "") -> str:
    """The PoC `sh` text of one probe result (no secret: placeholders and a closed list only)."""
    if result.extra.get("access_replay"):
        return access_poc(result, key)
    requests = [
        {
            k: r.get(k)
            for k in (
                "method",
                "path",
                "form",
                "body_template",
                "use",
                "user_suffix",
                "password_literal",
                "label",
            )
        }
        for r in result.records
    ]
    plan = json.dumps(
        {
            "requests": requests,
            "expected": result.expected,
            "lockout_texts": list(S.LOCKOUT_TEXTS),
        },
        sort_keys=True,
    )
    program = _PROGRAM.replace("PLAN_JSON", repr(plan))
    return (
        f"# assay probe PoC for {result.rule} on {result.endpoint}\n"
        "# exit 0 only when the status sequence of the recorded requests repeats;\n"
        "# the throwaway user and password are generated here, never stored\n"
        "python3 - <<'ASSAY_PROBE_POC'" + program + "ASSAY_PROBE_POC\n"
    )


RECORDS_MARK = "ASSAY_REPLAY_RECORDS "


def replayed_records(log: str) -> list[dict] | None:
    """The records the PoC printed in its last run (the clean target), or None."""
    for line in reversed(log.splitlines()):
        if line.startswith(RECORDS_MARK):
            try:
                data = json.loads(line[len(RECORDS_MARK) :])
            except ValueError:
                return None
            return data if isinstance(data, list) else None
    return None


def recheck(result: ProbeResult, log: str) -> str | None:
    """Why a replay whose status sequence matched still does not prove the finding, or None.
    The replay measures the SAME discriminator the probe used: the acceptance verdict of every
    weak password, or the status, body hash or timing difference of the enumeration."""
    if result.rule not in (judge.RULE_WEAK, judge.RULE_ENUM):
        return None
    got = replayed_records(log)
    if got is None:
        return "the replay did not report its responses"
    if result.rule == judge.RULE_WEAK:
        again = [judge.password_outcome(r) for r in got]
        if again != result.extra.get("outcomes"):
            return "the acceptance verdict differed"
        return None
    ex = [r for r in got if r.get("label") == "existing"]
    gh = [r for r in got if r.get("label") == "ghost"]
    redo = judge.enumeration(result.endpoint or "", ex, gh)
    if redo is None:
        return "the existing and the non-existing user answered alike"
    missing = set(result.extra.get("discriminators") or []) - set(redo.extra["discriminators"])
    if missing:
        return f"the {', '.join(sorted(missing))} difference was not measured again"
    return None


@dataclass
class ReplayNote:
    confirmed: bool
    note: str


@dataclass
class Replayed:
    notes: dict[str, ReplayNote] = field(default_factory=dict)  # finding id -> outcome
    pocs: dict[str, str] = field(default_factory=dict)  # finding id -> PoC text
    logs: dict[str, str] = field(default_factory=dict)  # finding id -> replay log text


def baseline_reason(log: str) -> str | None:
    """`baseline <status>` when the replayed access probe could not read the object with the first
    account (criterion 17: the object is absent after the restart), else None."""
    got = replayed_records(log)
    user = next((r for r in got or [] if r.get("label") == "user"), None)
    if user is None or accesslib.ok(user.get("status")):
        return None
    return f"baseline {user.get('status')}"


_CODE_TEXT = {"time_limit": "time limit reached"}


def _note_for(code: str) -> str:
    """The note of a finding whose replay was discarded; `code` is a hunt reason code (AD-319)."""
    if code == "not_reproduced":
        return DIFFERED
    if code in ("target_not_ready", "timeout"):
        return f"replay could not run: {code.replace('_', ' ')}"
    return f"{DIFFERED} ({_CODE_TEXT.get(code, code.replace('_', ' '))})"


def replay_findings(
    session: ReplaySession,
    items: Sequence[tuple[str, ProbeResult, str]],
    work: Path,
    redactor: Redactor,
    timeout_s: int = 120,
) -> Replayed:
    """`items`: (finding id, result, severity). Every finding is replayed in one pass (the
    target is stopped once and recreated once per PoC), through the hunter's replay."""
    out = Replayed()
    cands = []
    for fid, res, sev in items:
        cands.append(
            Candidate(
                fid,
                res.detail or "probe",
                "dast",
                sev,
                ACCESS_CWE.get(str(res.rule), "CWE-307"),
                {
                    "method": "GET" if res.extra.get("access_replay") else "POST",
                    "url": res.endpoint,
                    "param": None,
                },
                res.detail or "",
                poc_script(res, fid),
            )
        )
        out.pocs[fid] = poc_script(res, fid)
    if not cands:
        return out
    done = replay_all(session, cands, work, "run", redactor, timeout_s=timeout_s)
    for cand, _path in done.reproduced:
        out.notes[cand.id] = ReplayNote(True, REPLAYED)
    for cand, reason in done.discarded:
        out.notes[cand.id] = ReplayNote(False, _note_for(reason))
    for cand in cands:
        log = work / "replays" / f"{cand.id}.log"
        if log.is_file():
            out.logs[cand.id] = log.read_text(encoding="utf-8", errors="replace")
    for fid, note in list(out.notes.items()):
        if (
            not note.confirmed
            and note.note == DIFFERED
            and ACCESS_PLAN_MARK in out.pocs.get(fid, "")
        ):
            why = baseline_reason(out.logs.get(fid, ""))
            if why is not None:
                out.notes[fid] = ReplayNote(False, f"{DIFFERED} ({why})")
    results = {fid: res for fid, res, _sev in items}
    for fid, note in list(out.notes.items()):
        if note.confirmed and fid in results:
            why = recheck(results[fid], out.logs.get(fid, ""))
            if why is not None:
                out.notes[fid] = ReplayNote(False, f"{DIFFERED} ({why})")
    return out


class Unavailable:
    """A replay session for a target that is gone: nothing runs, every PoC is `not ready`."""

    def stop_target(self) -> None:  # pragma: no cover - trivial
        return None

    def run_poc(
        self, script: str, timeout_s: int, name: str, nonce: str | None = None
    ) -> tuple[int, str, bool]:
        return 1, "target not reachable", False

    def restart(self) -> str:
        return "not_ready"
