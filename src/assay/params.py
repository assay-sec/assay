"""Hidden-parameter discovery (param-xss S1, AD-341, AD-342): the rules, all pure, and the small
program that applies them from inside a container.

This file is stdlib only on purpose: `assay.dynamic.params_stage` copies this very file into a
throwaway container on the run's `--internal` network and runs it (`python params.py plan.json`),
so the rules that the tests pin on the host are the rules that run there. The host never sends a
request itself (it has no route to the internal network).

What "accepted by the application" means (door 2): the name's marker (`asy` + 8 hex of sha256 of
the name) comes back in the response body, or the status or length of a batch response differs
from a stable baseline by more than `max(2 x jitter, 16)` bytes. Nothing here makes a finding."""

from __future__ import annotations

import hashlib
import html
import http.client
import json
import re
import statistics
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus, urlsplit

VERSION = "1"
USER_AGENT = f"assay-param-discovery/{VERSION}"
NAME_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\[\]-]{0,63}$")
STATIC_EXTENSIONS = frozenset(
    {"js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "map"}
)
MAX_URL_CHARS = 2000
BASELINE_REQUESTS = 3
JITTER_SHARE = 0.20
MIN_THRESHOLD = 16
MAX_DEPTH = 6
MAX_BODY = 1_000_000
HEADER_FILE = "/opt/header"  # the session header as a file inside the container (never argv)


class RefusedURL(ValueError):
    """A request URL that is not on the origin of the run's `base_url`. Nothing is sent."""


# -- paths and names -----------------------------------------------------------------------------


@dataclass(frozen=True)
class PathSelection:
    paths: list[str]
    cut: list[str] = field(default_factory=list)  # eligible paths over `max_paths`, named
    off_origin: int = 0
    static: int = 0


def _origin(url: str) -> tuple[str, str | None, int | None] | None:
    try:
        u = urlsplit(url)
        return (u.scheme, u.hostname, u.port)
    except ValueError:
        return None


def select_paths(zap_urls: str, base_url: str, max_paths: int) -> PathSelection:
    """One path per URL of the origin of `base_url` (the query dropped), static assets left out,
    sorted, the first `max_paths`; the rest is returned named, never silently dropped."""
    base = _origin(base_url)
    found: set[str] = set()
    off_origin = static = 0
    for line in zap_urls.splitlines():
        raw = line.strip()
        if not raw:
            continue
        if _origin(raw) != base:
            off_origin += 1
            continue
        path = urlsplit(raw).path or "/"
        last = path.rsplit("/", 1)[-1]
        if "." in last and last.rsplit(".", 1)[1].lower() in STATIC_EXTENSIONS:
            static += 1
            continue
        found.add(path)
    ordered = sorted(found)
    return PathSelection(ordered[:max_paths], ordered[max_paths:], off_origin, static)


@dataclass(frozen=True)
class Names:
    names: list[str]
    cut: int = 0  # valid names over `max_names`
    invalid: int = 0


def candidate_names(wordlist_text: str, known: set[str] | frozenset[str], max_names: int) -> Names:
    """Valid names in file order, without duplicates and without the names the path's own query
    already has, at most `max_names`; the valid ones over the cap are counted."""
    seen: set[str] = set(known)
    kept: list[str] = []
    cut = invalid = 0
    for line in wordlist_text.splitlines():
        name = line.strip()
        if not NAME_PATTERN.match(name):
            invalid += 1
            continue
        if name in seen:
            continue
        seen.add(name)
        if len(kept) < max_names:
            kept.append(name)
        else:
            cut += 1
    return Names(kept, cut, invalid)


def marker(name: str) -> str:
    return "asy" + hashlib.sha256(name.encode()).hexdigest()[:8]


def query_of(names: list[str]) -> str:
    return "&".join(f"{n}={marker(n)}" for n in names)


def make_batches(
    names: list[str], path: str, batch_size: int, max_url_chars: int = MAX_URL_CHARS
) -> list[list[tuple[str, str]]]:
    """Batches of (name, marker) of at most `batch_size` names whose `path?query` is at most
    `max_url_chars` characters. Same input, same batches."""
    batches: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    size = len(path) + 1
    for name in names:
        pair = (name, marker(name))
        add = len(name) + 1 + len(pair[1]) + (1 if current else 0)
        if current and (len(current) >= batch_size or size + add > max_url_chars):
            batches.append(current)
            current, size = [], len(path) + 1
            add = len(name) + 1 + len(pair[1])
        current.append(pair)
        size += add
    if current:
        batches.append(current)
    return batches


# -- baseline and comparison -------------------------------------------------------------------


@dataclass(frozen=True)
class Baseline:
    statuses: frozenset[int]
    median: int
    jitter: int
    stable: bool
    reason: str = ""


def baseline_stats(responses: list[tuple[int, int]]) -> Baseline:
    """`responses` are (status, length) of identical requests with no added parameter."""
    statuses = frozenset(s for s, _ in responses)
    lengths = [n for _, n in responses]
    median = int(statistics.median(lengths)) if lengths else 0
    jitter = (max(lengths) - min(lengths)) if lengths else 0
    if len(statuses) != 1:
        return Baseline(statuses, median, jitter, False, "unstable baseline")
    if jitter > JITTER_SHARE * median if median else jitter > 0:
        return Baseline(statuses, median, jitter, False, "unstable baseline")
    return Baseline(statuses, median, jitter, True)


def differs(base: Baseline, status: int, length: int) -> bool:
    if status not in base.statuses:
        return True
    return abs(length - base.median) > max(2 * base.jitter, MIN_THRESHOLD)


def echo_free_length(resp: Response, names: list[str]) -> int:
    """Length of the answer with the request text Assay sent (the query, every name, value and
    marker, raw, URL-encoded and HTML-escaped) cut out, so a page that prints its query never
    differs from its baseline by the echo alone (AD-362)."""
    if not resp.body:
        return resp.length
    pieces = {query_of(names)}
    for n in names:
        pieces.update((n, marker(n), f"{n}={marker(n)}"))
    forms: set[str] = set()
    for piece in pieces:
        forms.update((piece, quote(piece, safe=""), quote_plus(piece), html.escape(piece)))
    stripped = resp.body
    for piece in sorted(forms, key=len, reverse=True):
        if piece:
            stripped = stripped.replace(piece, "")
    return resp.length - (len(resp.body.encode()) - len(stripped.encode()))


def analyze_reflection(batch: list[tuple[str, str]], body: str) -> tuple[bool, list[str]]:
    """(echoes_query, reflected names). A batch of 2 or more whose every marker is in the body is
    a page that prints its own query: no name is accepted by reflection then."""
    hit = [name for name, mark in batch if mark in body]
    if len(batch) >= 2 and len(hit) == len(batch):
        return True, []
    return False, hit


@dataclass
class Bisected:
    accepted: list[str] = field(default_factory=list)
    unresolved: list[list[str]] = field(default_factory=list)


def bisect(names: list[str], probe: Callable[[list[str]], bool | None], depth: int = 0) -> Bisected:
    """`names` differed as a group. Test the two halves down to single names (at most
    `MAX_DEPTH` splits). `probe(names)` is True when that subset differs, False when it looks like
    the baseline and None when the request budget is spent (then the subset is unresolved)."""
    out = Bisected()
    if len(names) == 1:
        out.accepted.append(names[0])
        return out
    if depth >= MAX_DEPTH:
        out.unresolved.append(list(names))
        return out
    mid = len(names) // 2
    halves = [names[:mid], names[mid:]]
    verdicts = [probe(h) for h in halves]
    if not any(verdicts):
        out.unresolved.append(list(names))
        return out
    for half, verdict in zip(halves, verdicts, strict=True):
        if verdict is None:
            out.unresolved.append(list(half))
        elif verdict:
            sub = bisect(half, probe, depth + 1)
            out.accepted.extend(sub.accepted)
            out.unresolved.extend(sub.unresolved)
    return out


# -- requests ----------------------------------------------------------------------------------


def check_request(url: str, base_url: str) -> str:
    """The URL, unchanged, only when scheme, host and port are those of `base_url`."""
    if _origin(url) != _origin(base_url) or _origin(url) is None:
        raise RefusedURL(f"not the run's origin: {url}")
    if "@" in urlsplit(url).netloc:
        raise RefusedURL("user info in URL")
    return url


@dataclass
class Response:
    status: int
    length: int
    ms: int
    body: str = ""
    location: str = ""
    content_type: str = ""


Send = Callable[[str], Response]


# -- one path ----------------------------------------------------------------------------------


def run_path(plan: dict, send: Send) -> dict:
    """Apply the rules to one path. `send(url)` returns a `Response`. The result holds no body."""
    base_url, path = plan["base_url"], plan["path"]
    budget = int(plan["max_requests"])
    requests: list[dict] = []
    state = {"batch": 0, "used": 0}

    def fire(query: str) -> Response | None:
        if state["used"] >= budget:
            return None
        url = check_request(base_url.rstrip("/") + path + (f"?{query}" if query else ""), base_url)
        state["used"] += 1
        resp = send(url)
        requests.append(
            {
                "batch": state["batch"],
                "path": path,
                "status": resp.status,
                "length": resp.length,
                "ms": resp.ms,
            }
        )
        return resp

    result: dict = {
        "path": path, "skipped": None, "names": [], "echoes_query": False,
        "unresolved": [], "not_tested": [], "requests": requests, "locations": [],
    }  # fmt: skip
    base_rows = []
    for _ in range(BASELINE_REQUESTS):
        resp = fire("")
        if resp is None:
            result["skipped"] = "request budget spent before the baseline"
            result["not_tested"] = list(plan["names"])
            return result
        base_rows.append((resp.status, resp.length))
    base = baseline_stats(base_rows)
    if not base.stable:
        result["skipped"] = base.reason
        result["not_tested"] = list(plan["names"])
        return result
    accepted: dict[str, dict] = {}
    batches = make_batches(
        plan["names"], path, int(plan["batch_size"]), MAX_URL_CHARS - len(base_url)
    )
    for index, batch in enumerate(batches, start=1):
        state["batch"] = index
        names = [n for n, _ in batch]
        resp = fire(query_of(names))
        if resp is None:
            result["not_tested"].extend(n for b in batches[index - 1 :] for n, _ in b)
            break
        if resp.location:
            result["locations"].append(resp.location)
        echoes, hit = analyze_reflection(batch, resp.body)
        if echoes:
            result["echoes_query"] = True
        if result["echoes_query"]:
            hit = []
        for name in hit:
            accepted[name] = {"name": name, "how": "reflected", "status": resp.status,
                              "length": resp.length}  # fmt: skip
        measured = echo_free_length(resp, names) if result["echoes_query"] else resp.length
        if hit or not differs(base, resp.status, measured):
            continue

        def probe(subset: list[str], _batch: int = index) -> bool | None:
            state["batch"] = _batch
            r = fire(query_of(subset))
            if r is None:
                return None
            seen = echo_free_length(r, subset) if result["echoes_query"] else r.length
            return differs(base, r.status, seen)

        found = bisect(names, probe)
        for name in found.accepted:
            accepted[name] = {"name": name, "how": "differs", "status": resp.status,
                              "length": resp.length}  # fmt: skip
        result["unresolved"].extend(found.unresolved)
    result["names"] = [accepted[k] for k in sorted(accepted)]
    return result


# -- the whole discovery (host side rules) -----------------------------------------------------


def build_discovered(results: list[dict], cut: dict) -> dict:
    """`params/discovered.json` (door 2): sorted by path then name; only paths with names."""
    paths = [
        {"path": r["path"], "names": sorted(r["names"], key=lambda n: n["name"])}
        for r in sorted(results, key=lambda r: r["path"])
        if r["names"]
    ]
    return {"version": 1, "paths": paths, "cut": cut}


def coverage_note(
    names: int, accepted_paths: int, paths: int, requests: int, cut_paths: int,
    cut_names: int, unresolved: int,
) -> str:  # fmt: skip
    return (
        f"params: {names} names accepted on {accepted_paths} of {paths} paths; {requests} "
        f"requests; {cut_paths} paths, {cut_names} names and {unresolved} unresolved batches "
        "not tested"
    )


def requests_jsonl(results: list[dict]) -> str:
    lines = []
    for r in sorted(results, key=lambda r: r["path"]):
        lines += [json.dumps(row, sort_keys=True) for row in r["requests"]]
    return "\n".join(lines) + ("\n" if lines else "")


# -- the replay verdict (param-xss S3, AD-345) -------------------------------------------------

RAW_TEXT_ELEMENTS = ("textarea", "title", "noscript", "style")


def _inside(prefix: str, tag: str) -> bool:
    opens = [m.start() for m in re.finditer(rf"<{tag}\b[^>]*>", prefix, re.I)]
    closes = [m.start() for m in re.finditer(rf"</{tag}\s*>", prefix, re.I)]
    return bool(opens) and (not closes or opens[-1] > closes[-1])


def _open_quote(code: str) -> str | None:
    """The quote character a JavaScript string is still open with at the end of `code`."""
    quote_char: str | None = None
    escaped = False
    for ch in code:
        if quote_char is None:
            if ch in "'\"`":
                quote_char = ch
        elif escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == quote_char:
            quote_char = None
    return quote_char


def executable_place(body: str, payload: str) -> bool:
    """True when the FIRST occurrence of `payload` in `body` is a place a browser could run it: not
    in a textarea, title, noscript or style element, not in a comment, not in a quoted JavaScript
    string of a script element that the payload does not close, and not in an attribute value that
    the payload does not close."""
    at = body.find(payload)
    if at < 0:
        return False
    prefix = body[:at]
    if prefix.rfind("<!--") > prefix.rfind("-->"):
        return False
    if any(_inside(prefix, tag) for tag in RAW_TEXT_ELEMENTS):
        return False
    if _inside(prefix, "script"):
        script = (
            prefix[re.search(r"<script\b[^>]*>(?!.*<script\b)", prefix, re.I | re.S).end() :]
            if re.search(r"<script\b[^>]*>(?!.*<script\b)", prefix, re.I | re.S)
            else ""
        )
        quote_char = _open_quote(script)
        if quote_char is not None:
            return quote_char in payload or "</script" in payload.lower()
        return True
    last_lt = prefix.rfind("<")
    if last_lt > prefix.rfind(">"):  # inside an open tag: the payload is an attribute value
        quote_char = _open_quote(prefix[last_lt:])
        if quote_char is not None:
            return quote_char in payload or ">" in payload
        return ">" in payload or bool(re.search(r"\son\w+\s*=", payload, re.I))
    return True


def replay_verdict(payload: str, response: dict) -> str:
    """`confirmed` only when the replayed GET answered 2xx, the Content-Type is text/html, and the
    payload appears byte for byte (not HTML-encoded) in an executable place; else
    `needs_validation`. No model is involved."""
    status = int(response.get("status") or 0)
    ctype = str(response.get("content_type") or "").split(";")[0].strip().lower()
    body = str(response.get("body") or "")
    if not 200 <= status < 300 or ctype != "text/html" or not payload:
        return "needs_validation"
    return "confirmed" if executable_place(body, payload) else "needs_validation"


# -- the program inside the container ----------------------------------------------------------


def _http_sender(base_url: str, header: str | None) -> Send:
    u = urlsplit(base_url)

    def send(url: str) -> Response:
        check_request(url, base_url)
        parts = urlsplit(url)
        target = quote(parts.path, safe="/%:@") + (f"?{parts.query}" if parts.query else "")
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = cls(u.hostname, u.port, timeout=10)
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        if header and ":" in header:
            name, _, value = header.partition(":")
            headers[name.strip()] = value.strip()
        started = time.monotonic()
        try:
            conn.request("GET", target, headers=headers)
            r = conn.getresponse()  # redirects are not followed: the Location is only recorded
            raw = r.read(MAX_BODY)
            ms = int((time.monotonic() - started) * 1000)
            return Response(r.status, len(raw), ms, raw.decode("utf-8", "replace"),
                            r.getheader("Location") or "",
                            r.getheader("Content-Type") or "")  # fmt: skip
        finally:
            conn.close()

    return send


def main(argv: list[str]) -> int:
    with open(argv[1], encoding="utf-8") as fh:
        plan = json.load(fh)
    header = None
    try:
        with open(plan.get("header_file") or HEADER_FILE, encoding="utf-8") as fh:
            header = fh.read().strip() or None
    except OSError:
        header = None
    sender = _http_sender(plan["base_url"], header)
    if plan.get("mode") == "fetch":  # the replay: one GET, the answer is judged on the host
        resp = sender(check_request(plan["url"], plan["base_url"]))
        print(json.dumps({"status": resp.status, "body": resp.body[:MAX_BODY],
                          "content_type": resp.content_type, "location": resp.location,
                          "ms": resp.ms}))  # fmt: skip
        return 0
    print(json.dumps(run_path(plan, sender)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
