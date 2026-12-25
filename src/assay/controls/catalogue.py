"""The closed catalogue of controls (door 2: `CTRL-<ASVS id>-<n>`, never reused or renumbered).

Titles are our own short wording; the ASVS requirement id is the only thing taken from the
standard (OWASP ASVS 5.0.0, CC BY-SA 4.0, see docs/NOTICE). Adding an entry is allowed; changing
what an existing id means is not."""

from __future__ import annotations

from dataclasses import dataclass

from assay.controls.mapped_rules import MAPPED

STATIC = "static"
PROBE = "probe"
IAC = "iac"
KINDS = (STATIC, PROBE, IAC)


@dataclass(frozen=True)
class Entry:
    id: str
    asvs: str
    level: int
    title: str
    kind: str
    detectors: tuple[str, ...]  # names of the pure checks in `assay.controls.checks`
    rule: str  # rule id of the finding (door 3)
    severity: str = "medium"  # medium or low
    gate: bool = False  # default of `controls.gate` for this control
    default_on: bool = True  # False: runs only when `controls.enabled` names it
    # CodeQL query ids and Semgrep rule ids (exact or dotted prefix, see `mapped_rules`) that
    # detect the same control: the control reads those findings from the run (S3a, 26)
    mapped: tuple[str, ...] = ()
    mapped_tools: tuple[str, ...] = ("codeql", "semgrep")
    checks: str = ""  # what the static check reads (docs)
    not_checked: str = ""  # what it cannot see (docs)


CATALOGUE: tuple[Entry, ...] = (
    Entry(
        "CTRL-V6.3.1-1",
        "V6.3.1",
        1,
        "Login and credential endpoints limit repeated attempts",
        STATIC,
        ("rate_limit",),
        "controls-no-rate-limit",
        mapped=MAPPED.get("CTRL-V6.3.1-1", ()),
        checks="auth routes (login, register, reset, otp) against a limiter library or a "
        "gateway or ingress limiter in the repository",
        not_checked="a limiter that lives outside the repository (gateway, WAF, CDN)",
    ),
    Entry(
        "CTRL-V6.2.1-1",
        "V6.2.1",
        1,
        "Passwords need a minimum length of 8",
        STATIC,
        ("password_length",),
        "controls-weak-password-policy",
        checks="a minimum-length constant or validator for passwords",
        not_checked="a policy enforced by an identity provider; no rule found is `unknown`",
    ),
    Entry(
        "CTRL-V11.4.2-1",
        "V11.4.2",
        2,
        "Passwords are stored with a slow salted hash",
        STATIC,
        ("password_storage",),
        "controls-password-hash-weak",
        mapped=MAPPED.get("CTRL-V11.4.2-1", ()),
        checks="bcrypt, argon2, scrypt or PBKDF2 against md5, sha1, sha256 without a KDF, or no "
        "hash before the insert",
        not_checked="hashing done in a service the repository does not contain",
    ),
    Entry(
        "CTRL-V3.3.1-1",
        "V3.3.1",
        1,
        "Session cookies are marked Secure",
        STATIC,
        ("cookie_secure",),
        "controls-cookie-not-secure",
        mapped=MAPPED.get("CTRL-V3.3.1-1", ()),
        checks="Secure flag in readable session and cookie configuration",
        not_checked="cookies set by a library default or by a proxy",
    ),
    Entry(
        "CTRL-V3.3.2-1",
        "V3.3.2",
        2,
        "Session cookies set SameSite",
        STATIC,
        ("cookie_samesite",),
        "controls-cookie-samesite",
        severity="low",
        mapped=MAPPED.get("CTRL-V3.3.2-1", ()),
        checks="SameSite value in readable session and cookie configuration",
        not_checked="cookies set by a library default or by a proxy",
    ),
    Entry(
        "CTRL-V3.3.4-1",
        "V3.3.4",
        2,
        "Session cookies are marked HttpOnly",
        STATIC,
        ("cookie_httponly",),
        "controls-cookie-not-httponly",
        mapped=MAPPED.get("CTRL-V3.3.4-1", ()),
        checks="HttpOnly flag in readable session and cookie configuration",
        not_checked="cookies set by a library default or by a proxy",
    ),
    Entry(
        "CTRL-V3.4.2-1",
        "V3.4.2",
        1,
        "CORS never combines any origin with credentials",
        STATIC,
        ("cors",),
        "controls-cors-wildcard-credentials",
        mapped=MAPPED.get("CTRL-V3.4.2-1", ()),
        checks="wildcard or reflected origin next to credentials in CORS settings",
        not_checked="CORS headers added by a proxy",
    ),
    Entry(
        "CTRL-V12.3.2-1",
        "V12.3.2",
        2,
        "TLS clients validate the server certificate",
        STATIC,
        ("tls_verify",),
        "controls-tls-verify-disabled",
        mapped=MAPPED.get("CTRL-V12.3.2-1", ()),
        checks="rejectUnauthorized false, verify=False, InsecureSkipVerify and the like",
        not_checked="verification turned off by environment at run time",
    ),
    Entry(
        "CTRL-V9.1.1-1",
        "V9.1.1",
        1,
        "Self-contained tokens are checked by signature or MAC before use",
        STATIC,
        ("jwt_verify",),
        "controls-jwt-unverified",
        mapped=MAPPED.get("CTRL-V9.1.1-1", ()),
        checks="signature verification turned off in token decode and verify calls; a short "
        "literal signing secret is only a note (hard-coded credentials belong to the secret tools)",
        not_checked="the strength or storage of the signing key",
    ),
    Entry(
        "CTRL-V9.1.2-1",
        "V9.1.2",
        1,
        "Token algorithms never include none",
        STATIC,
        ("jwt_alg",),
        "controls-jwt-alg-none",
        mapped=MAPPED.get("CTRL-V9.1.2-1", ()),
        checks="alg none in token code and configuration",
        not_checked="algorithm lists built at run time",
    ),
    Entry(
        "CTRL-V9.2.1-1",
        "V9.2.1",
        1,
        "Token expiry (exp, nbf) is enforced when present",
        STATIC,
        ("jwt_lifetime",),
        "controls-jwt-expiry-ignored",
        mapped=MAPPED.get("CTRL-V9.2.1-1", ()),
        checks="token verification calls that turn the expiry check off (ignoreExpiration, "
        "verify_exp false); a literal lifetime above 30 days is only a note (not an ASVS rule)",
        not_checked="lifetimes set from configuration; expiry checks done by a library default",
    ),
    Entry(
        "CTRL-V3.4.1-1",
        "V3.4.1",
        1,
        "HSTS is sent on every response",
        PROBE,
        (),
        "controls-hsts-missing",
        severity="low",
        checks="nothing static: a probe slice reads the response header",
        not_checked="everything until the dynamic probe runs",
    ),
    Entry(
        "CTRL-V7.4.1-1",
        "V7.4.1",
        1,
        "Logout ends the session",
        PROBE,
        (),
        "controls-logout-session-valid",
        checks="nothing static: a probe slice replays the cookie after logout",
        not_checked="everything until the dynamic probe runs",
    ),
    Entry(
        "CTRL-V13.4.1-1",
        "V13.4.1",
        1,
        "No .git folder is reachable over HTTP",
        PROBE,
        (),
        "controls-git-folder-exposed",
        checks="nothing static: a probe slice requests the path on the started container",
        not_checked="everything until the dynamic probe runs",
    ),
    Entry(
        "CTRL-V8.2.2-1",
        "V8.2.2",
        1,
        "Data access is limited to consumers allowed to read that object",
        PROBE,
        (),
        "controls-bola",
        severity="medium",
        checks="nothing static: with two accounts in the recipe, a probe requests the objects of "
        "the first account with the second account and with no credentials",
        not_checked="objects the crawl did not reach, long opaque identifiers, write methods, "
        "and data shared by design between logged-in users",
    ),
)

BY_ID = {e.id: e for e in CATALOGUE}
IDS = tuple(e.id for e in CATALOGUE)
PROBE_REASON = "needs the dynamic probe, which did not run in this stage"


TABLE_BEGIN = "<!-- controls-catalogue:begin (generated by assay.controls.catalogue.docs_table) -->"
TABLE_END = "<!-- controls-catalogue:end -->"


def docs_table() -> str:
    """The catalogue as the markdown table in docs/reference.md (a test keeps both equal)."""
    rows = [
        "| Id | ASVS | Level | Kind | Severity | Title | What is checked | What is not |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for e in CATALOGUE:
        rows.append(
            f"| `{e.id}` | {e.asvs} | {e.level} | {e.kind} | {e.severity} | {e.title} "
            f"| {e.checks} | {e.not_checked} |"
        )
    return "\n".join([TABLE_BEGIN, "", *rows, "", TABLE_END])
