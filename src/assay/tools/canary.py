"""The out-of-band callback probe (oob-canary, AD-335..AD-339). Everything that changes an outcome
is pure and lives here: the receiver's argv, the token and the request path, the choice of
parameters from the URLs ZAP exported, the validation of the (untrusted) hit log, the rule that
decides whether a hit proves a check and the finding. `assay.dynamic.canary_stage` only runs
containers and applies what these functions decide."""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, unquote_plus, urlsplit

from assay.model import Finding, Source, finding_id
from assay.tools.zap import EVIDENCE_MAX

NAME = "canary"
RULE_ID = "canary-ssrf"
ALIAS = "assay-canary"
PORT = 8080
PATH_PREFIX = "/c/"
USER = "65534:65534"
HEADER_NAMES = (
    "host",
    "user-agent",
    "referer",
    "content-type",
    "content-length",
    "x-forwarded-for",
    "origin",
)
VALUE_MAX = 200
READ_MAX = 2 * 1024 * 1024
LINES_MAX = 2000
LINE_MAX = 4096
UA_MAX = 80
PARAM_MAX = 80
NAME_WORDS = frozenset(
    {
        "url", "uri", "link", "src", "dest", "destination", "redirect", "return", "next",
        "callback", "webhook", "image", "img", "avatar", "fetch", "host", "domain", "site",
        "proxy", "feed", "target", "endpoint",
    }
)  # fmt: skip
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SAFE_START = re.compile(r"[A-Za-z0-9_]")


# -- the receiver ------------------------------------------------------------------------------


def mint_token() -> str:
    """128 bits, 22 characters of `[A-Za-z0-9_-]`, never reused (AD-336)."""
    return secrets.token_urlsafe(16)


def canary_url(token: str) -> str:
    return f"http://{ALIAS}:{PORT}{PATH_PREFIX}{token}"


def receiver_argv(name: str, network: str, image: str, script: str) -> list[str]:
    """`docker <argv>`: the receiver of AD-335. No `-p`, no mount, no second network."""
    return [
        "run", "-d", "--name", name, "--network", network, "--network-alias", ALIAS,
        "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--pids-limit", "64", "--memory", "128m", "--cpus", "0.5",
        "--log-opt", "max-size=2m", "--log-opt", "max-file=1",
        image, "python", "-I", "-c", script,
    ]  # fmt: skip


def reserved_name(services: dict[str, dict]) -> str | None:
    """Why the recipe cannot share the network with the receiver: it already uses the name
    `assay-canary` as a service, container name, hostname or network alias (criterion 4)."""
    for name, svc in services.items():
        if name == ALIAS:
            return f"service {name}"
        for key in ("container_name", "hostname"):
            if str(svc.get(key) or "") == ALIAS:
                return f"{key} of service {name}"
        nets = svc.get("networks")
        if isinstance(nets, dict):
            for net in nets.values():
                aliases = net.get("aliases") if isinstance(net, dict) else None
                if isinstance(aliases, list) and ALIAS in [str(a) for a in aliases]:
                    return f"alias of service {name}"
    return None


# -- the parameters ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Candidate:
    path: str
    name: str
    url: str
    query: tuple[tuple[str, str], ...]  # the pairs as ZAP found them (raw)

    def label(self) -> str:
        return f"{self.path} ({self.name})"


@dataclass
class Selection:
    candidates: list[Candidate]
    skipped_cap: list[Candidate] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)  # reason -> count
    unsafe: list[tuple[str, str]] = field(default_factory=list)  # (path, name)


def name_words(name: str) -> list[str]:
    """The lowercased words of a parameter name, split on `_ - .` and camelCase."""
    words: list[str] = []
    for part in re.split(r"[_.\-]", name):
        words.extend(w.lower() for w in _WORD.findall(part))
    return words


def looks_like_url_param(name: str, value: str) -> bool:
    """A name with a word of the closed list, or a value that is an http(s) URL with a host."""
    if NAME_WORDS.intersection(name_words(name)):
        return True
    try:
        split = urlsplit(unquote_plus(value))
        return split.scheme in ("http", "https") and bool(split.hostname)
    except ValueError:
        return False


def _origin(url: str) -> tuple[str, str | None, int | None] | None:
    try:
        split = urlsplit(url)
        return split.scheme, split.hostname, split.port
    except ValueError:
        return None


def _pairs(query: str) -> tuple[tuple[str, str], ...]:
    pairs = []
    for piece in query.split("&"):
        if piece:
            name, _, value = piece.partition("=")
            pairs.append((name, value))
    return tuple(pairs)


def select_params(zap_urls: str, base_url: str, max_params: int) -> Selection:
    """The GET query parameters of the URLs ZAP exported that look like a URL or host, on the
    origin of `base_url` only: one candidate per (path, name), sorted by that key, the first
    `max_params` kept, the rest named. Every skip is counted by reason (criteria 13-15)."""
    found: dict[tuple[str, str], Candidate] = {}
    skipped: dict[str, int] = {}
    unsafe: set[tuple[str, str]] = set()
    base = _origin(base_url)
    for raw in sorted({line.strip() for line in zap_urls.splitlines() if line.strip()}):
        if any(ord(c) < 0x21 or ord(c) == 0x7F for c in raw):
            skipped["unsafe_url"] = skipped.get("unsafe_url", 0) + 1
            continue
        try:
            split = urlsplit(raw)
            split.port  # noqa: B018 (raises ValueError on a bad port)
        except ValueError:
            skipped["unsafe_url"] = skipped.get("unsafe_url", 0) + 1
            continue
        pairs = _pairs(split.query)
        if not pairs:
            continue
        if _origin(raw) != base:
            skipped["off_origin"] = skipped.get("off_origin", 0) + 1
            continue
        if split.fragment or "@" in split.netloc:
            skipped["fragment_or_userinfo"] = skipped.get("fragment_or_userinfo", 0) + 1
            continue
        path = split.path or "/"
        for name, value in pairs:
            if not _SAFE_START.match(name):
                unsafe.add((path, name))
                skipped["unsafe_name"] = skipped.get("unsafe_name", 0) + 1
            elif (path, name) not in found and looks_like_url_param(name, value):
                found[(path, name)] = Candidate(path, name, raw, pairs)
    ordered = [found[k] for k in sorted(found)]
    return Selection(ordered[:max_params], ordered[max_params:], skipped, sorted(unsafe))


def request_path(candidate: Candidate, token: str) -> str:
    """The path and query of the one GET of a check: the parameter's value (the first pair of that
    name) is the canary URL encoded as one value; every other pair stays as ZAP found it."""
    value = quote(canary_url(token), safe="")
    done = False
    parts = []
    for name, old in candidate.query:
        if not done and name == candidate.name:
            parts.append(f"{name}={value}")
            done = True
        else:
            parts.append(f"{name}={old}")
    return candidate.path + "?" + "&".join(parts)


# -- the hit log (untrusted) -------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    t: float
    ip: str
    method: str
    path: str
    headers: dict[str, str]

    def to_json(self) -> dict:
        return {"t": self.t, "ip": self.ip, "m": self.method, "p": self.path, "h": self.headers}


@dataclass
class Hits:
    hits: list[Hit] = field(default_factory=list)
    dropped_lines: int = 0  # lines of the log that were not a valid hit
    receiver_dropped: int = 0  # the receiver's own count of hits it stopped recording
    notes: list[str] = field(default_factory=list)


def _valid_ip(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _hit(obj: object) -> Hit | None:
    if not isinstance(obj, dict):
        return None
    t, ip, m, p, h = (obj.get(k) for k in ("t", "ip", "m", "p", "h"))
    if isinstance(t, bool) or not isinstance(t, int | float):
        return None
    if not _valid_ip(ip) or not isinstance(m, str) or not isinstance(p, str):
        return None
    if not isinstance(h, dict) or not all(isinstance(v, str) for v in h.values()):
        return None
    clean = {k: v[:VALUE_MAX] for k, v in h.items() if k in HEADER_NAMES}
    return Hit(float(t), str(ip), m[:16], p[:VALUE_MAX], clean)


def parse_hits(text: str) -> Hits:
    """The receiver's log, bounded and validated (criterion 11): at most 2 MiB and 2000 lines,
    a line over 4096 bytes, not a JSON object of the shape of AD-336, or with an `ip` that is not
    an address, is dropped and counted. The record is rebuilt from the known keys only."""
    out = Hits()
    data = text.encode("utf-8", "replace")
    if len(data) > READ_MAX:
        data = data[:READ_MAX]
        out.notes.append("canary: hit log cut at 2 MiB")
    lines = data.decode("utf-8", "replace").splitlines()
    if len(lines) > LINES_MAX:
        lines = lines[:LINES_MAX]
        out.notes.append(f"canary: hit log cut at {LINES_MAX} lines")
    for line in lines:
        if not line.strip():
            continue
        if len(line.encode("utf-8", "replace")) > LINE_MAX:
            out.dropped_lines += 1
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            out.dropped_lines += 1
            continue
        if isinstance(obj, dict) and set(obj) == {"dropped"}:
            count = obj["dropped"]
            if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                out.receiver_dropped = max(out.receiver_dropped, count)
            else:
                out.dropped_lines += 1
            continue
        hit = _hit(obj)
        if hit is None:
            out.dropped_lines += 1
        else:
            out.hits.append(hit)
    if out.dropped_lines:
        out.notes.append(f"canary: {out.dropped_lines} log line(s) were not valid hits and dropped")
    return out


def path_carries(path: str, token: str) -> bool:
    """A query string the target appends (`/c/<token>?x=1`) still carries the token (AD-366)."""
    path = path.split("?", 1)[0]
    return path == f"{PATH_PREFIX}{token}" or path.startswith(f"{PATH_PREFIX}{token}/")


def count_note(tested: int, skipped: int) -> str:
    return f"canary: {tested} tested, {skipped} skipped"


def parse_service_labels(ps_output: str) -> dict[str, str]:
    """`docker ps --no-trunc --format '{{.ID}}<TAB>{{.Label "com.docker.compose.service"}}'` ->
    {container id: compose service}. A container without the label (the receiver, the probe
    containers, ZAP) has an empty second column and is left out."""
    out: dict[str, str] = {}
    for line in ps_output.splitlines():
        cid, _, service = line.partition("\t")
        if cid.strip() and service.strip():
            out[cid.strip()] = service.strip()
    return out


def parse_addresses(inspect_json: str, ps_output: str, services: list[str]) -> dict[str, str]:
    """`docker network inspect --format '{{json .Containers}}'` (id -> addresses) joined with the
    compose service label of each container -> {address: service}, for the target's own services
    only. The container name is never used, so `container_name` and Compose v1 names work. The
    receiver, the probe containers and ZAP carry no such label, so their addresses never count
    as the target's (AD-336, AD-359). An unreadable input gives {}."""
    try:
        containers = json.loads(inspect_json)
    except ValueError:
        return {}
    if not isinstance(containers, dict):
        return {}
    labels = parse_service_labels(ps_output)
    known = set(services)
    out: dict[str, str] = {}
    for cid, info in containers.items():
        service = labels.get(str(cid))
        if not isinstance(info, dict) or service is None or service not in known:
            continue
        for key in ("IPv4Address", "IPv6Address"):
            raw = str(info.get(key) or "").split("/")[0]
            if _valid_ip(raw):
                out[str(ipaddress.ip_address(raw))] = service
    return out


@dataclass(frozen=True)
class Attribution:
    verdict: str  # target | foreign | none
    hit: Hit | None = None
    service: str | None = None


def attribute(hits: list[Hit], token: str, addresses: dict[str, str]) -> Attribution:
    """A hit proves a check only when its path carries the token and its source is an address of
    one of the target's services. A hit with the token from anywhere else is `foreign` and never
    counts; no hit with the token is `none` (AD-336)."""
    foreign: Hit | None = None
    for hit in hits:
        if not path_carries(hit.path, token):
            continue
        ip = str(ipaddress.ip_address(hit.ip))
        if ip in addresses:
            return Attribution("target", hit, addresses[ip])
        foreign = foreign or hit
    return Attribution("foreign", foreign) if foreign else Attribution("none")


# -- the hunter oracle (S3, AD-340) ------------------------------------------------------------

OOB_HIT, OOB_NO_HIT, OOB_UNAVAILABLE = "hit", "no_hit", "unavailable"
STOPPED_NOTE = "canary: hit while the target was stopped"


def base_url() -> str:
    """`CANARY_URL`: the receiver's base URL; a PoC calls `$CANARY_URL/c/$CANARY_TOKEN`."""
    return f"http://{ALIAS}:{PORT}"


def oob_result(hits: list[Hit], token: str, addresses: dict[str, str]) -> str:
    """Criterion 31: `hit` only for a hit that carries this replay's token and comes from an
    address of one of the target's services; the PoC box calling the receiver itself is a hit
    from another source, so `no_hit`. Never `unavailable`: that is the receiver's state."""
    return OOB_HIT if attribute(hits, token, addresses).verdict == "target" else OOB_NO_HIT


def hit_while_stopped(hits: list[Hit], token: str) -> bool:
    """Criterion 33: any hit with the token of a run made while the target was stopped. No
    target service can have sent it, so it is never counted, only noted."""
    return any(path_carries(h.path, token) for h in hits)


# -- the finding -------------------------------------------------------------------------------


def _printable(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def evidence_text(
    candidate: Candidate, hit: Hit, service: str, *, replay_missed: bool = False
) -> str:
    """Parameter and method, the source address and service, the logged method and path (the
    token is not a secret) and the user-agent cut at 80 characters; no other header
    (criterion 27)."""
    ua = _printable(hit.headers.get("user-agent", ""))[:UA_MAX]
    text = (
        f"param {_printable(candidate.name)[:PARAM_MAX]} (GET); callback from {hit.ip} "
        f"(service {_printable(service)[:PARAM_MAX]}): {_printable(hit.method)} "
        f"{_printable(hit.path)}; user-agent: {ua}"
    )
    suffix = "; replay: no hit" if replay_missed else ""
    return text[: EVIDENCE_MAX - len(suffix)] + suffix


def to_finding(
    candidate: Candidate, hit: Hit, service: str, *, confirmed: bool, replay_missed: bool = False
) -> Finding:
    """`dast` CWE-918, `medium`; `needs_validation` after the first hit, `confirmed` after a
    replay hit with a new token. The id holds neither the token nor an address (AD-338)."""
    return Finding(
        id=finding_id("dast", ["GET", candidate.path, candidate.name, RULE_ID]),
        kind="dast",
        severity="medium",
        state="confirmed" if confirmed else "needs_validation",
        title="Server-side request forgery: the target called back to Assay's receiver",
        rule_id=RULE_ID,
        sources=[Source(NAME, RULE_ID)],
        location={"method": "GET", "url": candidate.url, "param": candidate.name},
        cwe=["CWE-918"],
        evidence=evidence_text(
            candidate, hit, service, replay_missed=replay_missed and not confirmed
        ),
    )


def hits_jsonl(hits: list[Hit], mask: Callable[[str], str]) -> str:
    """The run directory's `dast/canary/hits.jsonl`: each validated hit as one JSON line, masked
    by the run's Redactor. The raw log is never written (criterion 12)."""
    return "".join(mask(json.dumps(h.to_json())) + "\n" for h in hits)


# -- what a reader sees (S4) -------------------------------------------------------------------

EXPLAIN = (
    "The target made an HTTP request to Assay's own receiver after parameter {param} was set to "
    "its address."
)
ONE_CALLBACK = "One callback seen; the replay did not repeat it."
PR_PROOF = "server-side request forgery (CWE-918) proven by a callback inside the isolated network"
MEANING_NOTE = (
    "canary: parameters tested are those whose name or value looks like a URL or host; "
    "others are not tested"
)


def is_canary(finding: Mapping[str, Any]) -> bool:
    sources = finding.get("sources") or []
    return finding.get("rule_id") == RULE_ID and any(
        isinstance(s, Mapping) and s.get("tool") == NAME for s in sources
    )


def _param(finding: Mapping[str, Any]) -> str:
    loc = finding.get("location") or {}
    return _printable(str(loc.get("param") or ""))[:PARAM_MAX]


def explanation(finding: Mapping[str, Any]) -> str | None:
    """The sentence every reader shows for a canary finding (criterion 35); None for any other."""
    if not is_canary(finding):
        return None
    text = EXPLAIN.format(param=_param(finding))
    if finding.get("state") == "needs_validation":
        text += " " + ONE_CALLBACK
    return text


def display_evidence(finding: Mapping[str, Any], evidence: str | None = None) -> str | None:
    """The explanation, then the evidence of criterion 27, for a canary finding; the evidence
    unchanged for any other finding. `evidence` defaults to the finding's own."""
    if evidence is None:
        evidence = finding.get("evidence")
    text = explanation(finding)
    if text is None:
        return evidence
    return text + ("\n" + evidence if evidence else "")


def pr_parts(finding: Mapping[str, Any]) -> dict[str, str] | None:
    """The parameter and the path (never the token) the PR comment names (criterion 36)."""
    if not is_canary(finding):
        return None
    loc = finding.get("location") or {}
    try:
        path = urlsplit(str(loc.get("url") or "")).path or "/"
    except ValueError:
        path = "/"
    return {"param": _param(finding), "path": _printable(path)[:200]}


def not_run_text(status: str | None, reason: str | None) -> str | None:
    """`canary: not run: <reason>` for a ledger entry that did not run (criterion 37)."""
    if status not in ("failed", "skipped"):
        return None
    return f"{NAME}: not run: {reason or status}"


def caps_note(cfg: Any) -> str:
    """The recipe's caps in the run's notes, as AD-272 does for sqlmap (criterion 38)."""
    return (
        f"canary: caps max_params {cfg.max_params}, wait_seconds {cfg.wait_seconds}, "
        f"total_seconds {cfg.total_seconds}"
    )
