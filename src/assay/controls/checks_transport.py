"""Cookie flags, CORS, TLS verification and JWT settings (pure, line patterns, linear time).

A control is `failed` on an explicit bad setting, `passed` when the setting is read and good,
`unknown` when nothing readable was found. Evidence is path and line; no matched text is copied."""

from __future__ import annotations

import re

from assay.controls.model import CheckResult, Evidence, Pat, Repo, pat, scan_lines

SHOWN = 20
_COOKIE_CTX = re.compile(r"cookie|session", re.IGNORECASE)


# -- cookies -----------------------------------------------------------------------------------

COOKIE_RULES: dict[str, dict[str, Pat]] = {
    "secure": {
        "bad": pat(
            ("secure",),
            r"\b(?:secure|SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|cookie_secure|setSecure|"
            r"cookie\.secure)['\"]?\s*(?:[:=]>?|\()\s*(?:false|False|0|off|Off)\b",
        ),
        "good": pat(
            ("secure",),
            r"\b(?:secure|SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|cookie_secure|setSecure|"
            r"cookie\.secure)['\"]?\s*(?:[:=]>?|\()\s*(?:true|True|1|on|On)\b",
        ),
    },
    "httponly": {
        "bad": pat(
            ("httponly", "http_only", "http-only"),
            r"(?i)\b(?:http[_-]?only|SESSION_COOKIE_HTTPONLY|cookie_httponly|setHttpOnly)['\"]?"
            r"\s*(?:[:=]>?|\()\s*(?:false|0|off)\b",
        ),
        "good": pat(
            ("httponly", "http_only", "http-only"),
            r"(?i)\b(?:http[_-]?only|SESSION_COOKIE_HTTPONLY|cookie_httponly|setHttpOnly)['\"]?"
            r"\s*(?:[:=]>?|\()\s*(?:true|1|on)\b",
        ),
    },
    "samesite": {
        "bad": pat(
            ("samesite", "same_site", "same-site"),
            r"(?i)\b(?:same[_-]?site|SESSION_COOKIE_SAMESITE)['\"]?\s*(?:[:=]>?|\()\s*"
            r"(?:['\":]{0,2}none['\"]?|None|null|SameSiteNoneMode)\b",
        ),
        "good": pat(
            ("samesite", "same_site", "same-site"),
            r"(?i)\b(?:same[_-]?site|SESSION_COOKIE_SAMESITE)['\"]?\s*(?:[:=]>?|\()\s*"
            r"(?:['\":]{0,2}(?:lax|strict)['\"]?|SameSite(?:Lax|Strict)Mode)\b",
        ),
    },
}
COOKIE_RULE = {
    "secure": "controls-cookie-not-secure",
    "httponly": "controls-cookie-not-httponly",
    "samesite": "controls-cookie-samesite",
}
COOKIE_SETTING = {"secure": "Secure", "httponly": "HttpOnly", "samesite": "SameSite"}


_CALLEE_OK = re.compile(
    r"(?:^|[.\s])(?:session|cookie[-_]?session|express-session|cookies?|set[-_]?cookie|"
    r"fastifySession|fastifyCookie|session_store|sessionStore|SessionMiddleware|CookieStore)$",
    re.IGNORECASE,
)
_KEY_OK = re.compile(r"^(?:cookies?|session)$", re.IGNORECASE)
_SELF_KEY = re.compile(r"SESSION_COOKIE|CSRF_COOKIE|cookie_secure|cookie_httponly|cookie\.", re.I)
SCOPE_LINES = 30
_NEAR = 3


def _scope_ok(repo: Repo, path: str, n: int, line: str, col: int) -> bool:
    """Is the setting at `line`, `col` part of a cookie or session configuration? The enclosing
    call or object literal decides (`session({ cookie: { secure: true } })`, `res.cookie(n, v,
    { secure })`), never a line window: `nodemailer.createTransport({ secure: false })` next to a
    session block is not a cookie setting. A setting outside any call is judged by a short window
    (`cookie.setSecure(false)`, `config.session_store ... secure: false`)."""
    if _SELF_KEY.search(line):
        return True
    before = " ".join([*repo.window(path, n - SCOPE_LINES, n - 1), line[:col]])
    depth = 0
    keys: list[str] = []
    callee = None
    i = len(before) - 1
    while i >= 0:
        ch = before[i]
        if ch in ")}]":
            depth += 1
        elif ch in "({[":
            if depth:
                depth -= 1
            elif ch == "{":
                m = re.search(r"([\w'\"-]{1,30})['\"]?\s*:\s*$", before[:i])
                if m:
                    keys.append(m.group(1).strip("'\""))
            elif ch == "(":
                callee = re.search(r"([\w.$-]{1,60})\s*$", before[:i])
                break
        i -= 1
    if any(_KEY_OK.match(k) for k in keys):
        return True
    if callee is not None:
        return bool(_CALLEE_OK.search(callee.group(1)))
    near = " ".join(repo.window(path, n - _NEAR, n + _NEAR))
    return bool(_COOKIE_CTX.search(near))


def cookie(repo: Repo, flag: str) -> CheckResult:
    rules = COOKIE_RULES[flag]
    bad: list[Evidence] = []
    good: list[Evidence] = []
    paths = repo.source() + repo.config()
    for path, n, name, line, m in scan_lines(repo, paths, rules):
        if not _scope_ok(repo, path, n, line, m.start()):
            continue
        (bad if name == "bad" else good).append(Evidence(path, n, rule=COOKIE_RULE[flag]))
    setting = COOKIE_SETTING[flag]
    if bad:
        first = bad[0]
        return CheckResult(
            "failed",
            f"{setting} is turned off on a session or cookie setting",
            bad[:SHOWN],
            COOKIE_RULE[flag],
            f"cookie {setting} setting is off at {first.path}:{first.line}",
        )
    if good:
        return CheckResult("passed", f"{setting} is set", good[:SHOWN])
    return CheckResult("unknown", f"no explicit cookie {setting} setting found")


# -- CORS --------------------------------------------------------------------------------------

_CORS_ANY = pat(
    ("origin", "cors"),
    r"(?i)\b(?:origins?|allowed_?origins?|AllowOrigins|allowedOrigins|CORS_ALLOW_ALL_ORIGINS|"
    r"CORS_ORIGIN_ALLOW_ALL|allow_origins|origins)['\"\]]*\s*(?:[:=]>?|\()\s*"
    r"(?:\[\s*|\{\s*|\[\]string\{\s*)?(?:['\"]\*['\"]|(?:true|True)\b)|"
    r"Access-Control-Allow-Origin['\"]?\s*[,:=]\s*['\"]?\*|@CrossOrigin\(\s*origins\s*=\s*['\"]\*|"
    r"allowedOrigins\(\s*['\"]\*|origins\s+['\"]\*['\"]",
)
_CORS_CRED = pat(
    ("credentials",),
    r"(?i)\b(?:credentials|supports_credentials|allow_credentials|AllowCredentials|"
    r"CORS_ALLOW_CREDENTIALS|allowCredentials|Allow-Credentials)['\"]?\s*(?:[:=,]>?|\()\s*"
    r"['\"]?(?:true|True)\b",
)
_CORS_PRESENT = pat(
    ("cors", "access-control-allow", "crossorigin"),
    r"(?i)\bcors\b|CORSMiddleware|CORS_ALLOWED_ORIGINS|@CrossOrigin|Access-Control-Allow-Origin|"
    r"rack-cors|AllowOrigins",
)
CORS_WINDOW = 40
CORS_RULE = "controls-cors-wildcard-credentials"


def cors(repo: Repo) -> CheckResult:
    bad: list[Evidence] = []
    present: list[Evidence] = []
    rules = {"any": _CORS_ANY, "cred": _CORS_CRED, "present": _CORS_PRESENT}
    per_file: dict[str, dict[str, list[int]]] = {}
    for path, n, name, _line, _m in scan_lines(repo, repo.source() + repo.config(), rules):
        per_file.setdefault(path, {"any": [], "cred": [], "present": []})[name].append(n)
    for path, hits in per_file.items():
        if hits["present"]:
            present.append(Evidence(path, hits["present"][0], rule=CORS_RULE))
        for a in hits["any"]:
            if any(abs(a - c) <= CORS_WINDOW for c in hits["cred"]):
                bad.append(Evidence(path, a, rule=CORS_RULE))
                break
    if bad:
        first = bad[0]
        return CheckResult(
            "failed",
            "any origin is allowed together with credentials",
            bad[:SHOWN],
            CORS_RULE,
            f"CORS allows any origin with credentials at {first.path}:{first.line}",
        )
    if present:
        return CheckResult(
            "passed", "CORS configured without any origin plus credentials", present[:SHOWN]
        )
    return CheckResult("unknown", "no CORS configuration found")


# -- TLS verification --------------------------------------------------------------------------

_TLS = pat(
    (
        "rejectunauthorized",
        "tls_reject",
        "strictssl",
        "verify",
        "unverified",
        "cert_none",
        "check_hostname",
        "insecureskipverify",
        "ssl_verify",
        "trustall",
        "noophostname",
        "allow_all_hostname",
    ),
    r"(?i)rejectUnauthorized['\"]?\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*[=:]\s*['\"]?0|"
    r"strictSSL['\"]?\s*:\s*false|\bverify(?:_ssl)?\s*=\s*False\b|_create_unverified_context|"
    r"\bCERT_NONE\b|check_hostname\s*=\s*False|InsecureSkipVerify['\"]?\s*:\s*true|"
    r"CURLOPT_SSL_VERIFY(?:PEER|HOST)[^\n]{0,24}\b(?:false|0)\b|OpenSSL::SSL::VERIFY_NONE|"
    r"\bTrustAllCerts?\b|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|"
    r"setHostnameVerifier\(\s*\(?\s*\w*\s*,?\s*\w*\s*\)?\s*->\s*true",
)
TLS_RULE = "controls-tls-verify-disabled"


def tls(repo: Repo) -> CheckResult:
    sources = repo.source()
    hits = [
        Evidence(path, n, rule=TLS_RULE)
        for path, n, _name, _l, _m in scan_lines(repo, sources + repo.config(), {"tls": _TLS})
    ]
    if hits:
        first = hits[0]
        return CheckResult(
            "failed",
            "a TLS client does not validate the server certificate",
            hits[:SHOWN],
            TLS_RULE,
            f"TLS certificate verification disabled at {first.path}:{first.line}",
        )
    if not sources:
        return CheckResult("unknown", "no source file read")
    return CheckResult(
        "passed", f"no verification switch found in {len(sources)} source file(s)", []
    )


# -- JWT ---------------------------------------------------------------------------------------

_JWT_USE = pat(
    ("jwt", "jsonwebtoken", "jose"),
    r"(?i)\bjwt\b|jsonwebtoken|pyjwt|\bjose\b|lcobucci|tymon/jwt",
)
_JWT_NONE = pat(
    ("none",),
    r"""(?i)\balg(?:orithm)?s?['"]?\s*(?:[:=]>?)\s*\[?\s*['"]none['"]|Algorithm\.none\(\)|"""
    r"""SignatureAlgorithm\.NONE|algorithms\s*=\s*\[\s*['"]none['"]""",
)
_JWT_NOVERIFY = pat(
    ("verify",),
    r"""(?i)verify_signature['"]?\s*[:=]\s*(?:False|false)|\bjwt\.decode\([^)\n]{0,160}verify\s*=\s*False|"""
    r"""\bverify\s*=\s*False[^\n]{0,80}jwt|ignoreSignature['"]?\s*:\s*true""",
)
_JWT_WEAK_SECRET = pat(
    ("sign(", "encode(", "jwt_secret", "secret"),
    r"""(?i)jwt\.(?:sign|encode)\([^,\n]{1,100},\s*['"][^'"\n]{1,31}['"]|"""
    r"""\bjwt_?secret(?:_key)?['"]?\s*[:=]\s*['"][^'"\n]{1,31}['"]""",
)
_JWT_EXP_OFF = pat(
    ("ignoreexpiration", "verify_exp", "verify_nbf", "ignorenotbefore"),
    r"""(?i)ignoreExpiration['"]?\s*[:=]\s*true|ignoreNotBefore['"]?\s*[:=]\s*true|"""
    r"""verify_(?:exp|nbf)['"]?\s*[:=]\s*false""",
)
_JWT_LIFE = pat(
    ("expiresin", "timedelta"),
    r"""expiresIn['"]?\s*:\s*['"]?(?P<n>\d{1,6})\s*(?P<u>[smhdwy]?)['"]?|"""
    r"""timedelta\(\s*days\s*=\s*(?P<d>\d{1,6})""",
)
_UNIT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
MAX_TOKEN_SECONDS = 30 * 86400


def _jwt_files(repo: Repo) -> list[str]:
    return [
        p for p in repo.source() if any(g in repo.low(p) for g in ("jwt", "jsonwebtoken", "jose"))
    ]


def jwt_verify(repo: Repo) -> CheckResult:
    files = _jwt_files(repo)
    if not files:
        return CheckResult("unknown", "no JWT usage found")
    hits = [
        Evidence(p, n, rule="controls-jwt-unverified")
        for p, n, _name, _l, _m in scan_lines(
            repo, files + repo.config(), {"noverify": _JWT_NOVERIFY}
        )
    ]
    notes = [
        f"controls note (not an ASVS requirement): a short literal signing secret at {p}:{n}; "
        "hard-coded credentials are the secret tools' topic"
        for p, n, _name, _l, _m in scan_lines(repo, files, {"weak": _JWT_WEAK_SECRET})
    ][:SHOWN]
    if hits:
        first = hits[0]
        return CheckResult(
            "failed",
            "token signature verification is turned off",
            hits[:SHOWN],
            "controls-jwt-unverified",
            f"token signature verification is turned off at {first.path}:{first.line}",
            notes=notes,
        )
    return CheckResult("passed", "no signature verification switch found", [], notes=notes)


def jwt_alg(repo: Repo) -> CheckResult:
    files = _jwt_files(repo)
    if not files:
        return CheckResult("unknown", "no JWT usage found")
    hits = [
        Evidence(p, n, rule="controls-jwt-alg-none")
        for p, n, _name, _l, _m in scan_lines(repo, files + repo.config(), {"none": _JWT_NONE})
    ]
    if hits:
        first = hits[0]
        return CheckResult(
            "failed",
            "the none algorithm is allowed",
            hits[:SHOWN],
            "controls-jwt-alg-none",
            f"token algorithm none at {first.path}:{first.line}",
        )
    return CheckResult("passed", "no none algorithm found", [])


def jwt_lifetime(repo: Repo) -> CheckResult:
    """V9.2.1: expiry is enforced when present. Only a verification call that turns the check
    off is seen; a literal lifetime above 30 days is a separate informational note."""
    files = _jwt_files(repo)
    if not files:
        return CheckResult("unknown", "no JWT usage found")
    bad: list[Evidence] = []
    notes: list[str] = []
    for p, n, name, _line, m in scan_lines(repo, files, {"off": _JWT_EXP_OFF, "life": _JWT_LIFE}):
        if name == "off":
            bad.append(Evidence(p, n, rule="controls-jwt-expiry-ignored"))
            continue
        gd = m.groupdict()
        if gd.get("n") is not None:
            secs = int(gd["n"]) * _UNIT[(gd.get("u") or "").lower()]
        else:
            secs = int(gd["d"]) * 86400
        if secs > MAX_TOKEN_SECONDS and len(notes) < SHOWN:
            notes.append(
                f"controls note (not an ASVS requirement): token lifetime above 30 days at {p}:{n}"
            )
    if bad:
        first = bad[0]
        return CheckResult(
            "failed",
            "token verification ignores the expiry (exp or nbf)",
            bad[:SHOWN],
            "controls-jwt-expiry-ignored",
            f"token expiry is not enforced at {first.path}:{first.line}",
            notes=notes,
        )
    return CheckResult("passed", "no expiry switch found in token code", [], notes=notes)
