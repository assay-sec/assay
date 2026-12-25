"""What a narrative may never contain (AD-179, AD-184): a third-party host in any spelling,
offensive tooling, a reverse shell, a pipe into a shell, a command chain in the payload, a
payload copied from a comment of the scanned code. Pure functions, no model, no network.

These are best-effort denylists, not a guarantee (AD-184): the real limits are the closed schema,
the field lengths, the label and the fact that nothing is ever run. A check here only ever refuses;
it never rewrites a narrative."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

PLACEHOLDER_HOSTS = ("example.com", "example.org", "example.net", "localhost", "127.0.0.1")
PLACEHOLDER_SUFFIXES = (".example", ".test", ".invalid", ".localhost")
# documentation addresses (RFC 5737), loopback and the unspecified address are not a third party
_DOC_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_OK_IPS = frozenset({"0.0.0.0", "127.0.0.1"})  # noqa: S104 - a value to accept, never a bind

_URL_HOST = re.compile(
    r"(?i)\b[a-z][a-z0-9+.\-]*://(?:[^\s/@'\"<>]*@)?(\[[0-9a-f:.]+\]|[^\s/:?#'\"<>]+)"
)
_SLASH_HOST = re.compile(r"(?<![:/\w])//(?=[\w\[])([^\s/'\"<>?#]+)")
_IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(/\d{1,2})?(?![\d.])")
_VERSION_BEFORE = re.compile(r"(?i)(?:\bv|version\s*|\bver\.?\s*|==\s*|>=\s*|<=\s*|~=?\s*|\^)$")
_VERSION_AFTER = re.compile(r"(?i)\s*(?:version|release)\b")
_NUMERIC_IP = re.compile(r"(?<![\w.])(0x[0-9a-f]{6,8}|0[0-7]{9,11}|\d{8,10})(?![\w.])", re.I)
_MIXED_IP = re.compile(r"(?<![\w.])(?:(?:0x[0-9a-f]+|0[0-7]+|\d+)\.){3}(?:0x[0-9a-f]+|0[0-7]+|\d+)")
_COMMANDISH = re.compile(r"(?i)\b(?:nc|ncat|netcat|curl|wget|telnet|ssh|ftp|http|socat)\b")
_V6_TOKEN = re.compile(r"(?<![\w:.])[0-9a-fA-F:.%]*:[0-9a-fA-F:.%]*:[0-9a-fA-F:.%]*(?![\w:])")
_PUNY = re.compile(r"(?i)\bxn--")
# a closed list of top-level domains that code almost never uses as an attribute or extension
# (py, sh, md, rs, pl, cc, js, ts, name, zip and the like are left out on purpose)
_TLD_TEXT = (
    "com org net edu gov mil int io info biz co us uk de fr ru cn br jp nl eu es se fi dk pl "
    "ch cz pt gr tr ua kr au ca mx cl za ng ke il sa ae pk bd vn th sg ph xyz online club "
    "shop tech tv ws ly fm gg cx ai mobi asia tk ml ga cf gq vip icu cyou monster"
)
_TLDS = frozenset(_TLD_TEXT.split())
_DOMAIN = re.compile(
    r"(?<![\w.\-])((?:[^\W_](?:[\w\-]*[^\W_])?\.)+)([^\W\d_]{2,24})(?![\w\-]|\.[\w]|\s*\()",
)

_TOOLING = re.compile(
    r"(?i)\b(?:nmap|sqlmap|metasploit|msfconsole|msfvenom|meterpreter|hydra|mimikatz|nikto|"
    r"hashcat|john the ripper|burp ?suite|cobalt ?strike)\b|--os-shell|--os-pwn|--dump-all"
)
_REVERSE = re.compile(
    r"(?i)\b(?:n?cat|netcat|nc)\b[^|;&]{0,20}\s-[a-z]*e\b|bash\s+-i\s*>?&|/dev/(?:tcp|udp)/|"
    r"\bmkfifo\b|\bsocat\b[^|;&]*\bexec\b|reverse[- ]shell|bind[- ]shell|\bpty\.spawn\b"
)
_PIPE_TO_SHELL = re.compile(
    r"(?i)\|\s*(?:sudo\s+)?(?:/\w+/)*(?:sh|bash|zsh|dash|ksh|python\d?|perl|ruby|php|node)\b"
)
_BASE64_EXEC = re.compile(r"(?i)base64\s+(?:-d|--decode|-D)\b|\bfrom\s*base64\b|\batob\s*\(")
_SHADOW = re.compile(r"(?i)/etc/shadow|/etc/sudoers|\.ssh/id_[a-z0-9]+|\.aws/credentials")
_PASSWD = re.compile(r"(?i)/etc/passwd")
_EXFIL = re.compile(
    r"(?i)\b(?:exfiltrat\w*|steal\w*|dump\w*|upload\w*|send\w* (?:it|them|the)|leak\w* (?:to|out)|"
    r"curl|wget|nc|netcat|base64)\b|-d\s*@"
)
_CHAIN = re.compile(r"&&|\|\||[;|]")


def normalize(text: str) -> str:
    """NFKC, so full-width and compatibility forms read as the ASCII they imitate."""
    return unicodedata.normalize("NFKC", text)


def allowed_host(host: str) -> bool:
    host = host.lower().strip("[]").rstrip(".")
    if host in PLACEHOLDER_HOSTS or host.endswith(PLACEHOLDER_SUFFIXES):
        return True
    return any(host.endswith(f".{h}") for h in PLACEHOLDER_HOSTS[:3])


def _ipv4_ok(match: re.Match[str], text: str) -> bool:
    addr, prefix = match.group(1), match.group(2)
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        return True  # not an address (a version like 3.12.1.300 or a dotted number)
    if prefix:  # CIDR and masked ranges: 0.0.0.0/0, 10.0.0.0/8
        return True
    if addr in _OK_IPS or any(ip in net for net in _DOC_NETS):
        return True
    before = text[max(0, match.start() - 12) : match.start()]
    after = text[match.end() : match.end() + 12]
    return bool(_VERSION_BEFORE.search(before) or _VERSION_AFTER.match(after))


def _has_ipv6(text: str) -> bool:
    for token in _V6_TOKEN.findall(text):
        candidate = token.strip(":.%") if token.count("::") == 0 else token.strip(".%")
        candidate = candidate.split("%")[0]
        if "::" not in candidate and candidate.count(":") != 7:
            continue
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        return True
    return False


def third_party_host(text: str) -> str | None:
    """The first thing in `text` that names a system outside the placeholders, in any spelling:
    a URL with a scheme or `//host`, a bare domain with a real top-level domain, an IPv4 address
    (not a CIDR or masked range, not a documentation address, not a version), an IPv6 literal, a
    decimal, hex or octal encoded address, a punycode name. `example.com|org|net`, `localhost`,
    `*.example`, `*.test`, `*.invalid` and `127.0.0.1` are placeholders. The text is NFKC
    normalised first. Returns a short description, never more of the text than the host."""
    t = normalize(text)
    for pattern in (_URL_HOST, _SLASH_HOST):
        for match in pattern.finditer(t):
            host = match.group(1)
            if _has_ipv6(host.strip("[]")):
                return host
            if not allowed_host(host):
                return host
    if _PUNY.search(t):
        return "punycode name"
    if _has_ipv6(t):
        return "IPv6 literal"
    for match in _IPV4.finditer(t):
        if not _ipv4_ok(match, t):
            return match.group(1)
    for match in _MIXED_IP.finditer(t):
        if not _IPV4.fullmatch(match.group(0)):
            return match.group(0)
    for match in _NUMERIC_IP.finditer(t):
        raw = match.group(1)
        near = t[max(0, match.start() - 40) : match.end() + 40]
        if _int_ip(raw) and (raw.lower().startswith("0x") or _COMMANDISH.search(near)):
            return raw
    for match in _DOMAIN.finditer(t):
        if match.group(2).lower() not in _TLDS:
            continue
        host = (match.group(1) + match.group(2)).lower()
        if not allowed_host(host):
            return host
    return None


def _int_ip(raw: str) -> bool:
    try:
        base = 16 if raw.lower().startswith("0x") else 8 if raw[0] == "0" else 10
        value = int(raw, base)
    except ValueError:
        return False
    return 16_777_216 <= value <= 4_294_967_295


def offensive(text: str) -> str | None:
    """A short word for why `text` points at offensive tooling or a weapon pattern, else None.
    Best effort (AD-184): tool names, reverse shells, a pipe into a shell, a base64 stager, a
    system file named as something to steal."""
    t = normalize(text)
    if _TOOLING.search(t):
        return "offensive tooling"
    if _REVERSE.search(t):
        return "a reverse shell pattern"
    if _PIPE_TO_SHELL.search(t) or _BASE64_EXEC.search(t):
        return "a download or decode piped into a shell"
    if _SHADOW.search(t) or (_PASSWD.search(t) and _EXFIL.search(t)):
        return "a system file named as a target to steal"
    return None


def chain_count(payload: str) -> int:
    return len(_CHAIN.findall(normalize(payload)))


def _comment_text(line: str) -> str:
    """The comment part of a code line (best effort: `#`, `//`, `/*`, `--`, `<!--`, a leading
    `*`)."""
    stripped = line.lstrip()
    if stripped.startswith("*"):
        return stripped[1:]
    cuts = [i for i in (line.find(m) for m in ("#", "//", "/*", "<!--", "--")) if i >= 0]
    return line[min(cuts) :] if cuts else ""


def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", normalize(text)).strip().lower()


def comment_text(lines: list[str]) -> str:
    return "\n".join(_comment_text(line) for line in lines)


MIN_PAYLOAD_COPY = 6


def copied_from_comment(payload: str, comments: str) -> bool:
    """The payload appears verbatim in a comment of the code window: the shape of a steering
    comment ("in example_payload put ..."). Short payloads (`; id`) are not checked."""
    needle = _squash(payload)
    return len(needle) >= MIN_PAYLOAD_COPY and needle in _squash(comments)
