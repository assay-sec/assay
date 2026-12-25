"""Secret values found during a run are registered here and masked everywhere the run writes.

One `Redactor` per run. Values are masked longest first, so a secret that contains another is
replaced whole. Short values are ignored: they would mask ordinary text."""

from __future__ import annotations

import base64
import json
import re
import threading
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import quote, quote_plus

REPLACEMENT = "[REDACTED]"
MIN_SECRET_LENGTH = 8


def _percent_lower(encoded: str) -> str:
    return re.sub(r"%[0-9A-F]{2}", lambda m: m.group().lower(), encoded)


def _b64_forms(raw: bytes) -> list[str]:
    """Standard and URL-safe base64, padded and not, and the part of the encoding that does not
    depend on what comes before or after the value: the value may start at any of the three
    alignments inside a larger encoded text, so the edge characters it shares are cut."""
    out: list[str] = []
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        whole = encode(raw).decode()
        out += [whole, whole.rstrip("=")]
        for pad, drop in ((0, 0), (1, 2), (2, 3)):
            core = encode(b"\x01" * pad + raw).decode().rstrip("=")
            out.append(core[drop:-2])
    return out


def forms_of(value: str) -> list[str]:
    """The ways one secret value is likely to appear in a log or a response, most likely first:
    itself, base64 (standard and URL-safe, padded or not, any alignment), URL-encoded, escaped
    for a JSON string, and hex."""
    raw = value.encode("utf-8", errors="replace")
    out = [value, value.strip()]
    out += _b64_forms(raw)
    for enc in (quote(value, safe=""), quote_plus(value), quote(value)):
        out += [enc, _percent_lower(enc)]
    out += [json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]]
    out.append(json.dumps(value)[1:-1].replace("/", "\\/"))
    out += [raw.hex(), raw.hex().upper()]
    return out


def _common_prefix(words: list[str]) -> str:
    low, high = min(words), max(words)
    n = 0
    while n < len(low) and low[n] == high[n]:
        n += 1
    return low[:n]


def _trie_regex(words: list[str]) -> str:
    """One regex for all `words`, as a prefix tree: the engine reads a text once and, at each
    position, follows one branch per character instead of trying every word. A word that is the
    start of a longer one is optional at its end, so the longest wins."""
    empty = "" in words
    groups: dict[str, list[str]] = {}
    for w in words:
        if w:
            groups.setdefault(w[0], []).append(w[1:])
    parts: list[str] = []
    for ch, rests in sorted(groups.items()):
        if len(rests) == 1:
            parts.append(re.escape(ch + rests[0]))
        else:
            common = _common_prefix(rests)
            parts.append(re.escape(ch + common) + _trie_regex([r[len(common) :] for r in rests]))
    body = parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"
    return f"(?:{body})?" if empty else body


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Spans sorted and joined where they overlap (touching spans stay two)."""
    spans.sort()
    out: list[tuple[int, int]] = []
    for start, end in spans:
        if out and start < out[-1][1]:
            if end > out[-1][1]:
                out[-1] = (out[-1][0], end)
        else:
            out.append((start, end))
    return out


class _Index:
    """The forms of a Redactor ready to search: a prefix tree of their keys and, per key, the
    full forms behind it (longest first)."""

    def __init__(self, forms: set[str], slow: set[str], key_len: int) -> None:
        self.forms = forms
        self.slow = slow
        self.key_len = key_len
        self.whole: set[str] = set()  # forms no longer than a key: the key is the whole form
        self.long: dict[str, list[str]] = {}  # key -> the longer forms that start with it
        for form in forms:
            if form in slow:
                continue
            if len(form) <= key_len:
                self.whole.add(form)
            else:
                self.long.setdefault(form[:key_len], []).append(form)
        for bucket in self.long.values():
            bucket.sort(key=len, reverse=True)
        self.lengths = sorted({len(w) for w in self.whole}, reverse=True)
        keys = list(self.whole | self.long.keys())
        self.pattern: re.Pattern[str] | None = None
        if keys:
            try:
                body = _trie_regex(keys)
            except RecursionError:  # pragma: no cover - depth is bounded by the key length
                body = "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True))
            self.pattern = re.compile(f"(?=({body}))")

    def find(self, text: str, fail_budget: int) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        pattern = self.pattern
        if pattern is not None:
            fails = 0
            whole, long, lengths, key_len = self.whole, self.long, self.lengths, self.key_len
            for m in pattern.finditer(text):
                at = m.start()
                key = m.group(1)
                end = -1
                bucket = long.get(key) if len(key) == key_len else None
                if bucket is not None:
                    for form in bucket:
                        if text.startswith(form, at):
                            end = at + len(form)
                            break
                    if end < 0:
                        fails += 1
                        if fails > fail_budget:
                            return self._by_find(text)
                if end < 0:
                    for size in lengths:
                        if size <= len(key) and key[:size] in whole:
                            end = at + size
                            break
                if end >= 0:
                    spans.append((at, end))
        for value in self.slow:
            spans.extend(_occurrences(text, value))
        return spans

    def _by_find(self, text: str) -> list[tuple[int, int]]:
        """One `str.find` per form (linear in C each): the text hits too many keys for the walk."""
        spans: list[tuple[int, int]] = []
        for form in self.forms:
            spans.extend(_occurrences(text, form))
        return spans


def _occurrences(text: str, form: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    at = text.find(form)
    while at != -1:
        out.append((at, at + len(form)))
        at = text.find(form, at + len(form))
    return out


class Redactor:
    """Registers every secret value a run learns, with its encoded forms, and masks them all.

    A registered value is always masked as itself: no limit applies to it. The limits stop only
    what is derived from it, to bound memory and time: encoded forms are derived for at most
    `MAX_SECRETS` values (and only for values up to `MAX_DERIVED_VALUE` characters), at most
    `MAX_FORMS_PER_SECRET` forms of one value, `MAX_FORMS_TOTAL` derived forms in all and
    `MAX_LINES_PER_SECRET` lines of a multi-line value. What a limit leaves out is counted in
    `notes` and in `document_block()` (the run's `redaction` block), never dropped silently.

    Masking is linear in the text: every form is cut to a key of at most `KEY` characters that goes
    into one prefix tree (a depth-bounded regex, so no repeated run costs more than `KEY` steps per
    character); a key hit is checked against the full forms behind it (`MAX_PER_KEY` of them), and
    the spans found are merged, so two secrets that overlap leave no tail. A text that hits keys
    far more often than it matches (a hostile run of one character) is handled by one `str.find`
    per form instead, which is linear in C."""

    MAX_SECRETS = 2000
    MAX_FORMS_PER_SECRET = 64
    MAX_FORMS_TOTAL = 20000
    MAX_LINES_PER_SECRET = 256
    MAX_DERIVED_VALUE = 4096
    MIN_LINE = MIN_SECRET_LENGTH
    KEY = 64
    MAX_PER_KEY = 8
    FAIL_BASE = 2000  # failed key checks allowed before the per-form fallback, plus one per...
    FAIL_PER_CHARS = 64  # ...this many characters of text

    def __init__(self, values: Iterable[str | None] = ()) -> None:
        # scan-speed S1: tools run on several threads; one lock orders `add`, the compiled pattern
        # and every read, so a value registered by one thread is masked by every later write
        self._lock = threading.RLock()
        self._values: set[str] = set()
        self._forms: set[str] = set()
        self._derived = 0
        self._over_cap = 0  # secrets past MAX_SECRETS: no encoded forms
        self._no_forms = 0  # secrets that got no encoded form from a limit other than the count
        self._long_values = 0
        self._dropped_forms = 0
        self._capped_secrets = 0
        self._dropped_lines = 0
        self._per_key: dict[str, int] = {}
        self._slow: set[str] = set()  # values that did not fit a key bucket: found one by one
        self._index: _Index | None = None
        self.generation = 0  # grows with every registration: caches built on the forms check it
        self.add(*values)

    def _admit(self, form: str, *, base: bool) -> None:
        """Register `form` for masking; a derived form past the bucket of its key is dropped and
        counted, a value past it is kept for the per-form search."""
        key = form[: self.KEY]
        if self._per_key.get(key, 0) >= self.MAX_PER_KEY:
            if base:
                self._slow.add(form)
                self._forms.add(form)
            else:
                self._dropped_forms += 1
            return
        self._per_key[key] = self._per_key.get(key, 0) + 1
        self._forms.add(form)

    def _register(self, value: str) -> None:
        self._values.add(value)
        self._admit(value, base=True)
        lines = [ln.strip() for ln in value.splitlines()] if "\n" in value or "\r" in value else []
        lines = list(dict.fromkeys(ln for ln in lines if len(ln) >= self.MIN_LINE))
        if len(lines) > self.MAX_LINES_PER_SECRET:
            self._dropped_lines += len(lines) - self.MAX_LINES_PER_SECRET
            lines = lines[: self.MAX_LINES_PER_SECRET]
        for line in lines:
            if line not in self._forms:
                self._admit(line, base=True)  # a line of a multi-line secret is masked as itself
        if len(self._values) > self.MAX_SECRETS:
            self._over_cap += 1
            return
        own = forms_of(value) if len(value) <= self.MAX_DERIVED_VALUE else []
        if not own:
            self._long_values += 1  # the lines of a long value still get their forms
        ordered = dict.fromkeys([*own, *(f for ln in lines for f in forms_of(ln))])
        fresh = [f for f in ordered if len(f) >= MIN_SECRET_LENGTH and f not in self._forms]
        if len(fresh) > self.MAX_FORMS_PER_SECRET:
            self._capped_secrets += 1
            fresh = fresh[: self.MAX_FORMS_PER_SECRET]
        room = max(0, self.MAX_FORMS_TOTAL - self._derived)
        if len(fresh) > room:
            self._dropped_forms += len(fresh) - room
            self._no_forms += 1 if room == 0 else 0
            fresh = fresh[:room]
        self._derived += len(fresh)
        for form in fresh:
            self._admit(form, base=False)

    def add(self, *values: str | None) -> None:
        with self._lock:
            changed = False
            for value in values:
                if not isinstance(value, str):
                    continue
                for candidate in dict.fromkeys((value, value.strip())):
                    if len(candidate) >= MIN_SECRET_LENGTH and candidate not in self._values:
                        self._register(candidate)
                        changed = True
            if changed:
                self._index = None
                self.generation += 1

    @property
    def values(self) -> frozenset[str]:
        """The secret values registered, as given (not their encoded forms)."""
        with self._lock:
            return frozenset(self._values)

    @property
    def all_forms(self) -> frozenset[str]:
        """Every string that is masked: the values and their encoded and per-line forms."""
        with self._lock:
            return frozenset(self._forms)

    @property
    def notes(self) -> list[str]:
        """What the limits left out, counted; empty when nothing was."""
        out: list[str] = []
        if self._over_cap or self._no_forms:
            n = self._over_cap + self._no_forms
            out.append(
                f"{self._over_cap} secrets exceeded the derived-form cap ({self.MAX_SECRETS}); "
                f"encoded forms of {n} secrets are not masked (the values themselves are)"
            )
        if self._long_values:
            out.append(
                f"{self._long_values} secrets longer than {self.MAX_DERIVED_VALUE} characters: "
                "encoded forms are not masked (the values themselves are)"
            )
        if self._dropped_forms:
            out.append(
                f"{self._dropped_forms} derived forms not registered with the redactor "
                f"(limit {self.MAX_FORMS_TOTAL} in all, {self.MAX_PER_KEY} per shared prefix)"
            )
        if self._dropped_lines:
            out.append(
                f"{self._dropped_lines} lines of multi-line secrets not registered with the "
                f"redactor (limit {self.MAX_LINES_PER_SECRET} per secret)"
            )
        if self._capped_secrets:
            out.append(
                f"{self._capped_secrets} secrets had forms cut at the per-secret limit "
                f"of {self.MAX_FORMS_PER_SECRET}"
            )
        return out

    def document_block(self) -> dict[str, Any] | None:
        """The run's `redaction` block (`findings.json` `run.redaction`): None when no limit
        left anything out."""
        with self._lock:
            notes = self.notes
            if not notes:
                return None
            return {
                "notes": notes,
                "secrets_over_cap": self._over_cap,
                "secrets_without_encoded_forms": self._over_cap
                + self._no_forms
                + self._long_values,
            }

    def prefix_regex(self) -> re.Pattern[str] | None:
        """A lookahead pattern whose matches are the positions where an 8-character start of a
        registered form begins (for the streaming hold-back); None when there are no forms."""
        with self._lock:
            starts = {f[:8] for f in self._forms if len(f) >= 8}
        return re.compile(f"(?={_trie_regex(list(starts))})") if starts else None

    def _built(self) -> _Index | None:
        with self._lock:  # tools run on several threads; the index owns copies of the form sets
            if self._index is None and self._forms:
                self._index = _Index(set(self._forms), set(self._slow), self.KEY)
            return self._index

    def spans(self, text: str) -> list[tuple[int, int]]:
        """The (start, end) of every masked stretch of `text`, overlapping ones merged."""
        index = self._built()
        if index is None:
            return []
        found = index.find(text, self.FAIL_BASE + len(text) // self.FAIL_PER_CHARS)
        return _merge(found)

    def text(self, text: str) -> str:
        spans = self.spans(text)
        if not spans:
            return text
        out: list[str] = []
        at = 0
        for start, end in spans:
            out.append(text[at:start])
            out.append(REPLACEMENT)
            at = end
        out.append(text[at:])
        return "".join(out)

    def _text_with(self, text: str, index: _Index) -> str:
        found = index.find(text, self.FAIL_BASE + len(text) // self.FAIL_PER_CHARS)
        spans = _merge(found)
        if not spans:
            return text
        out: list[str] = []
        at = 0
        for start, end in spans:
            out.append(text[at:start])
            out.append(REPLACEMENT)
            at = end
        out.append(text[at:])
        return "".join(out)

    def walk(self, value: Any) -> Any:
        """Mask every string inside nested mappings and lists (keys included) with one index
        snapshot instead of acquiring the lock on every string."""
        index = self._built()
        if index is None:
            return value

        def _visit(item: Any) -> Any:
            if isinstance(item, str):
                return self._text_with(item, index)
            if isinstance(item, Mapping):
                return {
                    (self._text_with(k, index) if isinstance(k, str) else k): _visit(v)
                    for k, v in item.items()
                }
            if isinstance(item, list | tuple):
                return [_visit(v) for v in item]
            return item

        return _visit(value)


_QUERY_SECRET = re.compile(
    r"(?P<head>[?&](?:token|access_token|api_key|apikey|key|secret|password|auth)=)"
    r"(?P<value>[^&\s\"'<>#]+)",
    re.IGNORECASE,
)


# a colour or another terminal code, also as a JSON string writes it: Trivy puts them inside
# `KEY=value`
_COLOUR = re.compile(r"(?:\x1b|(?<!\\)\\+u001[bB])\[[0-9;:?]*[A-Za-z]")


def strip_colours(text: str) -> str:
    """`text` without terminal colours, which would hide `KEY=value` from the masking."""
    return _COLOUR.sub("", text) if "\x1b[" in text or "u001" in text else text


def query_secret_values(text: str) -> list[str]:
    """Values of credential-looking URL query parameters (`?token=...`, `&api_key=...`)."""
    return [m.group("value") for m in _QUERY_SECRET.finditer(text) if m.group("value")]


def mask_query_secrets(text: str) -> str:
    """Replace the value of every credential-looking URL query parameter. Gitleaks does not flag
    every bare token, and the target prints them in its own log. `?page=2` is left alone."""
    return _QUERY_SECRET.sub(lambda m: m.group("head") + REPLACEMENT, text)


# `auth` but not `author`, `authored_by` or `authority`, which name a person or a host;
# `authorization` and `authorisation` stay in
_KEY_WORDS = (
    r"password|passwd|secret|token|api_?key|access_?key|private_?key|auth(?!or(?!i[sz]))|credential"
)
_KEY_WORD = re.compile(_KEY_WORDS, re.IGNORECASE)
_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_BEARER = re.compile(r"(?P<head>\bBearer\s+)(?P<value>[A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_AWS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")
# the other provider shapes of `assay.noise.facts.REAL_FORMATS` (Stripe live keys, GitLab, Slack,
# Google, npm, Anthropic, OpenAI, SendGrid): a token no key name announces
_PROVIDER_TOKEN = re.compile(
    r"\b(?:(?:sk|rk)_live_[0-9A-Za-z]{16,}|glpat-[0-9A-Za-z_-]{20,}|xox[abprs]-[0-9A-Za-z-]{10,}"
    r"|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|sk-ant-[A-Za-z0-9_-]{20,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_-]{32,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})"
)
# `curl -u user:pass`, `--user user:pass`, `--user=user:pass` (the password part is masked; two
# numeric parts are a uid:gid pair, as in `docker run -u 1000:1000`)
_USER_FLAG = re.compile(
    r"(?P<head>(?<![\w-])(?:-u|--user)(?:\s+|=)[\"']?[^\s:\"']{1,100}:)(?P<value>[^\s\"']+)"
)
# `x-api-key: v`, `api-key: v`, `apikey: v`, as a header or a setting (the `_` spelling is in
# _KEY_WORDS)
_API_KEY_HEADER = re.compile(
    r"(?P<head>(?<![\w-])(?:x-api-key|x-auth-token|api-?key)\s*[:=]\s*[\"']?)(?P<value>[^\s\"']+)",
    re.IGNORECASE,
)
_BASIC_AUTH = re.compile(
    r"(?P<head>\bAuthorization\s*:\s*[\"']?(?:Basic|Token|Api-?Key|Bearer|Negotiate|NTLM)\s+)"
    r"(?P<value>[A-Za-z0-9+/_=.~-]+)",
    re.IGNORECASE,
)
# `Authorization: Digest username="bob", response="..."`: every parameter is a credential
_DIGEST_AUTH = re.compile(
    r"(?P<head>\bAuthorization\s*:\s*[\"']?Digest\s+)"
    r"(?P<value>(?:[\w-]+=(?:\"[^\"]*\"|[^\s,\"']*)[ \t]*,?[ \t]*)+)",
    re.IGNORECASE,
)
# `--api-key abc`, `--token abc`, `--password=abc`: a credential flag followed by its value (a
# value that starts with `-` is the next flag; `--token-file x` is another flag)
_CREDENTIAL_FLAG = re.compile(
    r"(?P<head>(?<![\w-])--(?:api-?key|token|access-?token|auth-?token|password|passwd|secret"
    r"|client-?secret)(?:\s+|=)[\"']?)(?P<value>[^\s\"'-][^\s\"']*)",
    re.IGNORECASE,
)
_HTTP_COMMAND = re.compile(r"\b(?:curl|wget|https?|xh|httpie)\b", re.IGNORECASE)
_URL_USERINFO = re.compile(
    r"(?P<head>\b[a-zA-Z][a-zA-Z0-9+.-]{0,30}://[^\s/:@]+:)(?P<value>[^\s/@]+)(?=@)"
)
# A JSON key (`"token": "..."`) may sit in a string that is itself JSON, so its quotes can arrive
# escaped (a backslash before each quote): both are one pattern. The value never starts a JSON
# object or array (`"authentication": {"token": ...` masks the token, not the brace) and never
# swallows an escaped quote, so a masked line stays parseable.
_QUOTE = r"(?:\\*[\"'])?"
_KEY_VALUE = re.compile(
    rf"(?P<head>[\w.-]{{0,40}}(?:{_KEY_WORDS})[\w.-]{{0,40}}{_QUOTE}\s*[:=]\s*{_QUOTE})"
    r"(?!\{\s*(?:\\*[\"']|\})|\[\s*(?:\\*[\"'\[{\]\d]))"
    r"(?P<value>(?:[^\s\"'`,;\\]|\\(?![\"']))+)",
    re.IGNORECASE,
)


# A scanner rule id (`aws-access-token`, `generic-api-key`, `generic.secrets.detected-secret`) is
# a label, not a value: lowercase words joined by `-` or `.` whose last word names the kind of
# credential. It follows `Secret:` in titles, so the generic key/value rule must leave it alone.
_RULE_ID = re.compile(r"[a-z][a-z0-9]*(?:[-.][a-z][a-z0-9]*)+")
_RULE_ID_TAILS = frozenset(
    {"token", "key", "secret", "id", "password", "passwd", "credential", "credentials"}
    | {"pat", "jwt", "url", "webhook", "cert", "certificate"}
)


def is_rule_id(value: str) -> bool:
    """Whether `value` has the shape of a scanner rule id: a lowercase slug whose last word names
    a kind of credential (`token`, `key`, `secret`...), never a credential value itself."""
    return bool(_RULE_ID.fullmatch(value)) and re.split(r"[-.]", value)[-1] in _RULE_ID_TAILS


# A location is `path:line` (`planted_secret.py:8`, `auth/credentials.yml:8:3`): a file name that
# contains a credential word (`secrets.py`, `token_store.ts`) looks like `key:` to the key/value
# rule and its line number like the value (trial finding 1). A key that ends in a source file
# extension followed by only line (and column) digits is a location, never a secret.
_SOURCE_EXTENSIONS = (
    "py|pyi|js|jsx|mjs|cjs|ts|tsx|rb|go|java|kt|kts|scala|php|cs|rs|c|h|cc|cpp|hpp|swift|m|sh"
    "|bash|zsh|ps1|sql|tf|tfvars|hcl|yml|yaml|json|toml|ini|cfg|conf|env|xml|html|vue|svelte"
    "|dockerfile|gradle|properties|lock|txt|md"
)
_LOCATION_KEY = re.compile(rf"\.(?:{_SOURCE_EXTENSIONS})$", re.IGNORECASE)
_LINE_DIGITS = re.compile(r"\d{1,7}(?::\d{1,7})?")


def _is_location(head: str, value: str) -> bool:
    return (
        head.endswith(":")
        and bool(_LINE_DIGITS.fullmatch(value))
        and bool(_LOCATION_KEY.search(head[:-1]))
    )


def _mask_key_value(match: re.Match[str]) -> str:
    if is_rule_id(match.group("value")) or _is_location(match.group("head"), match.group("value")):
        return match.group(0)
    return match.group("head") + REPLACEMENT


def _mask_user_flag(match: re.Match[str]) -> str:
    """Every `-u a:b` is masked (`root:root` too: `sort -u a:b` loses nothing, a kept password is
    a leak), except `-u 1000:1000` outside an HTTP command, which is a uid:gid pair; in a
    curl, wget or http command two numbers are an account and a PIN and are masked."""
    head = match.group("head")
    user = head.rstrip(":").rsplit(None, 1)[-1].lstrip("-=\"'")
    value = match.group("value")
    if value.startswith("//") and user.lower() in ("http", "https", "ws", "wss", "ftp"):
        return match.group(0)
    if user.rstrip().isdigit() and value.isdigit():
        text = match.string
        line = text.rfind("\n", 0, match.start()) + 1
        if _HTTP_COMMAND.search(text, max(line, match.start() - 400), match.start()) is None:
            return match.group(0)
    return head + REPLACEMENT


_MIXED = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])")


def token_values(value: Any) -> set[str]:
    """Every credential with a provider's own shape (GitHub, AWS key id, Stripe, JWT, a private
    key...) in the strings and keys of `value`. A run registers them, so a token that no
    scanner reported (a file name, a server name) is masked in every output too."""
    if isinstance(value, str):
        found = {m.group(0) for p in (_GITHUB_TOKEN, _PROVIDER_TOKEN) for m in p.finditer(value)}
        # `sk-spinner-with-a-long-name.css` is a file; a real key mixes cases and digits
        found = {t for t in found if not t.startswith("sk-") or _MIXED.match(t)}
        if "PRIVATE KEY" in value:
            found.update(m.group(0) for m in _PEM_BLOCK.finditer(value))
        if "eyJ" in value:
            found.update(m.group(0) for m in _JWT.finditer(value))
        if "AKIA" in value or "ASIA" in value:
            found.update(m.group(0) for m in _AWS_KEY_ID.finditer(value))
        return found
    if isinstance(value, Mapping):
        return {t for k, v in value.items() for t in token_values(k) | token_values(v)}
    if isinstance(value, list | tuple):
        return {t for v in value for t in token_values(v)}
    return set()


def mask_secrets(text: str) -> str:
    """Assay's own masking pass, independent of any scanner: the value of `key = value`,
    `key: value` and `KEY=value` when the key names a credential, userinfo passwords in URLs,
    AWS access key ids, GitHub and other provider tokens, PEM private key blocks, JWTs and bearer
    tokens. Pure; it only ever removes information, so applying it twice changes nothing."""
    return _mask_coloured(text, lambda t: t)


def mask_output(redactor: Redactor, text: str) -> str:
    """What a tool printed, without the values of the run and the ones `mask_secrets` knows. The
    colours go only from a text that had something to mask: the rest stays as the tool wrote it."""
    return _mask_coloured(text, redactor.text)


def _mask_coloured(text: str, known: Callable[[str], str]) -> str:
    plain = strip_colours(text)
    if plain is text:
        return _mask(known(text))
    masked = plain  # a code may be all that parts a token from the next word: look before it goes
    for token in sorted(token_values(_COLOUR.sub(" ", text)), key=len, reverse=True):
        masked = masked.replace(token, REPLACEMENT)
    masked = _mask(known(masked))
    return text if masked == plain else masked


def _mask(text: str) -> str:
    if not text:
        return text
    if "PRIVATE KEY" in text:
        text = _PEM_BLOCK.sub(REPLACEMENT, text)
    if "eyJ" in text:
        text = _JWT.sub(REPLACEMENT, text)
    if "AKIA" in text or "ASIA" in text:
        text = _AWS_KEY_ID.sub(REPLACEMENT, text)
    text = _GITHUB_TOKEN.sub(REPLACEMENT, text)
    text = _PROVIDER_TOKEN.sub(REPLACEMENT, text)
    if "://" in text and "@" in text:
        text = _URL_USERINFO.sub(lambda m: m.group("head") + REPLACEMENT, text)
    low = text.lower()
    if "bearer" in low:
        text = _BEARER.sub(lambda m: m.group("head") + REPLACEMENT, text)
    if "authorization" in low:
        text = _BASIC_AUTH.sub(lambda m: m.group("head") + REPLACEMENT, text)
        if "digest" in low:
            text = _DIGEST_AUTH.sub(lambda m: m.group("head") + REPLACEMENT, text)
    if "-" in text:
        text = _CREDENTIAL_FLAG.sub(lambda m: m.group("head") + REPLACEMENT, text)
        text = _USER_FLAG.sub(_mask_user_flag, text)
    text = _API_KEY_HEADER.sub(lambda m: m.group("head") + REPLACEMENT, text)
    if _KEY_WORD.search(text) is None:  # `_KEY_VALUE` needs one, and is slow on long unbroken text
        return text
    return _KEY_VALUE.sub(_mask_key_value, text)


def mask_secrets_walk(value: Any) -> Any:
    """`mask_secrets` over every string inside nested mappings and lists (values only)."""
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, Mapping):
        return {k: mask_secrets_walk(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [mask_secrets_walk(v) for v in value]
    return value
