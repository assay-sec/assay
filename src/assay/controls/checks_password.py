"""CTRL-V11.4.2-1 (password storage) and CTRL-V6.2.1-1 (password length), pure.

Evidence is a path and a line only; the matched text is never copied (a line may hold a secret)."""

from __future__ import annotations

import re

from assay.controls.model import CheckResult, Evidence, Repo, pat, scan_lines

RULE_HASH = "controls-password-hash-weak"
RULE_PLAIN = "controls-password-plaintext"
RULE_LEN = "controls-weak-password-policy"
MIN_LENGTH = 8
SHOWN = 20

# `password`, `passwd`, `pwd`, `passphrase` and a bare `pass` as a whole identifier segment
# (`user_password`, `userPassword`, `PASSWORD`); never inside `passport`, `bypass` or `passThrough`
_PASS = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:password|passwd|pwd|passphrase|PASSWORD|PASSWD|PWD|PASSPHRASE|Password"
    r"|Passwd|Pwd|Passphrase)"
    r"(?![a-z0-9])|(?:pass|PASS|Pass)(?![A-Za-z0-9]))"
    r"|(?<=[a-z0-9])(?:Password|Passwd|Pwd|Passphrase)(?![a-z0-9])"
)
_KDF = re.compile(
    r"(?:pbkdf2|bcrypt|scrypt|argon2|hkdf|hmac)\w*(?:\.\w+)*\s*\(|password_hash|passwordencoder",
    re.I,
)
_WEAK_HASH = pat(
    ("md5", "sha1", "sha-1", "sha256", "sha-256", "sha224", "sha512"),
    r"\b(?:md5|sha1|sha224|sha256|sha512)\b|createHash|MessageDigest\.getInstance|"
    r"Digest::(?:MD5|SHA1|SHA256)|hashlib\.new|SHA-?(?:1|256)\b",
    re.IGNORECASE,
)
# a key derivation function the hashed value of which may be a password (AD-370): scrypt, pbkdf2,
# bcrypt or argon2, by name; its arguments are read like a plain hash's
_KDF_CALL = pat(
    ("scrypt", "pbkdf2", "bcrypt", "argon2"),
    r"\b(?:scrypt|pbkdf2|bcrypt|argon2)\w*(?:\.\w+)*\s*\(",
    re.IGNORECASE,
)
_COMMENT_LINE = re.compile(r"\s*(?:#|//|/\*|\*)")
_ASSIGNED_TO = re.compile(r"([A-Za-z_]\w*)\s*(?::=|=)(?!=)\s*[\w.$:]*$")
LOOK_FOLLOW = 6  # lines after `h = hashlib.sha256()` where `h.update(password)` feeds it
_CTOR = re.compile(r"createHash|getInstance|Digest::|hashlib\.new", re.I)
_NAME = re.compile(r"[\w.$:]*")
_DOT_NAME = re.compile(r"\.[\w$]+")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_ASSIGN = re.compile(r"\s*(?:[\w\[\]<>]+\s+)?([A-Za-z_]\w*)\s*(?::=|=)(?![=>])\s*(.+)")
LOOK_BACK = 6  # lines above a hash call where the variable it names is assigned (AD-369)
LOOK_AHEAD = 2  # `MessageDigest.getInstance("MD5")` takes its input on a later line
_STRONG = pat(
    (
        "bcrypt",
        "argon2",
        "scrypt",
        "pbkdf2",
        "password_hash(",
        "passwordencoder",
        "has_secure_password",
        "make_password",
        "set_password",
        "generate_password_hash",
        "hash::make",
        "database_authenticatable",
        "cryptcontext",
        "pbekeyspec",
        "passwordhasher",
        "crypto.",
        "hashlib.",
        "pbkdf2",
    ),
    # an actual call or declaration: a bare `import bcrypt` or `require('bcrypt')` is not evidence
    r"\b(?:bcrypt|bcryptjs|argon2|scrypt|BCrypt|Bcrypt)\w{0,8}(?:\.|::)\w{1,30}\s*\(|"
    r"\bBCrypt::Password\.(?:create|new)|\bargon2\w{0,12}\.PasswordHasher\(|"
    r"\bPasswordHasher\(|\bcrypto\.(?:scrypt|pbkdf2)(?:Sync)?\(|\bhashlib\.(?:scrypt|pbkdf2_hmac)\(|"
    r"\bPBKDF2\w{0,30}|\bPBEKeySpec\(|\bpassword_hash\(|make_password\(|\.set_password\(|"
    r"generate_password_hash\(|Hash::make\(|\bhas_secure_password\b|"
    r"\b(?:BCrypt|Argon2|SCrypt|Pbkdf2|Delegating)PasswordEncoder\b|"
    r"createDelegatingPasswordEncoder|database_authenticatable|\bCryptContext\(",
    re.IGNORECASE,
)
_DJANGO_WEAK = pat(
    ("passwordhasher",),
    r"\b(?:UnsaltedMD5|UnsaltedSHA1|MD5|SHA1|Crypt)PasswordHasher\b",
)
_PLAIN_ASSIGN = pat(
    ("password", "passwd", "pwd"),
    r"\b(?:password|passwd|pwd)['\"]?\s*[:=]>?\s*"
    r"(?:req(?:uest)?\.[\w.\[\]'\"]{1,60}|params\[[^\]\n]{1,30}\]|\$_(?:POST|REQUEST)\[[^\]\n]{1,30}\]|"
    r"\$request->\w{1,30}|body\.\w{1,30}|form\.\w{1,30})",
    re.IGNORECASE,
)
_PERSIST = re.compile(r"create|insert|save|new\s|\bUser\(|update|persist|find_by|where|build", re.I)
_HASHED = re.compile(r"hash|crypt|digest|encode|make|bcrypt|argon|scrypt", re.I)
# a persistence call on a LATER line of the same block (`user.password = req.body.password` then
# `user.save()`); and a hashing call anywhere between the assignment and that call
_PERSIST_CALL = re.compile(
    r"\.(?:save|create|insert\w*|update\w*|persist|add|commit|upsert)!?\s*\(|\bsave!?\b|"
    r"\bINSERT\b|\.flush\(|\bpersist\(",
    re.I,
)
_HASH_CALL = re.compile(
    r"hash|crypt|digest|argon|scrypt|pbkdf2|make_password|set_password|passwordencoder|"
    r"password_hash|secure_password",
    re.I,
)
BLOCK_LINES = 12
_PLAIN_COMPARE = pat(
    (".password", ".passwd"),
    r"\w\.(?:password|passwd|pwd)\s*(?:===?|!==?)\s*[\w$]",
    re.IGNORECASE,
)


def storage(repo: Repo) -> CheckResult:
    paths = repo.source() + [p for p in repo.config() if p.endswith(".py")]
    weak: list[Evidence] = []
    plain: list[Evidence] = []
    strong: list[Evidence] = []
    kdf_files: set[str] = set()
    rules = {
        "weak": _WEAK_HASH,
        "kdf": _KDF_CALL,
        "strong": _STRONG,
        "django": _DJANGO_WEAK,
        "assign": _PLAIN_ASSIGN,
        "compare": _PLAIN_COMPARE,
    }
    for path, n, name, line, m in scan_lines(repo, paths, rules):
        if name == "weak":
            if not _KDF.search(_window(repo, path, n)) and hashed_input_is_password_like(
                repo, path, n, line, m
            ):
                weak.append(Evidence(path, n, rule=RULE_HASH))
        elif name == "kdf":
            if not _COMMENT_LINE.match(line) and kdf_input_is_password_like(repo, path, n, line, m):
                kdf_files.add(path)
        elif name == "django":
            weak.append(Evidence(path, n, rule=RULE_HASH))
        elif name == "strong":
            strong.append(Evidence(path, n, rule=RULE_HASH))
        elif name == "compare" or (name == "assign" and _plain_persisted(repo, path, n, line)):
            plain.append(Evidence(path, n, rule=RULE_PLAIN))
    # a KDF on a password in the same file clears that file's plain hashes, never another file's
    weak = [e for e in weak if e.path not in kdf_files]
    if weak or plain:
        rule = RULE_HASH if weak else RULE_PLAIN
        first = (weak or plain)[0]
        what = (
            "a fast hash (md5, sha1 or sha256 without a key derivation function) on a password"
            if weak
            else "a password written or compared without a hash"
        )
        return CheckResult(
            "failed",
            what,
            (weak + plain)[:SHOWN],
            rule,
            f"{what}, first at {first.path}:{first.line}; use bcrypt, argon2, scrypt or PBKDF2",
        )
    if strong:
        return CheckResult("passed", "slow password hash in use", strong[:SHOWN])
    return CheckResult("unknown", "no password storage code found")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _plain_persisted(repo: Repo, path: str, n: int, line: str) -> bool:
    """`password = req.body.password` that is saved without a hash: on the same line, or in a
    persistence call on one of the next lines of the same block (a shallower line ends it)."""
    if _HASHED.search(line):
        return False
    if _PERSIST.search(line):
        return True
    base = _indent(line)
    for nxt in repo.window(path, n + 1, n + BLOCK_LINES):
        if not nxt.strip():
            continue
        if _indent(nxt) < base:
            return False
        if _HASH_CALL.search(nxt):
            return False
        if _PERSIST_CALL.search(nxt):
            return True
    return False


def _call_args(rest: str) -> tuple[str, bool]:
    """The parenthesised arguments of the call at the start of `rest` and of the calls chained on
    it (`.update(x).digest()`), and whether one of them runs past the end of the line."""
    i = _NAME.match(rest).end()  # type: ignore[union-attr]
    groups: list[str] = []
    while i < len(rest) and rest[i] == "(":
        depth, j = 0, i
        while j < len(rest):
            if rest[j] == "(":
                depth += 1
            elif rest[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        groups.append(rest[i : j + 1])
        if depth > 0:
            return " ".join(groups), True
        i = j + 1
        nxt = _DOT_NAME.match(rest, i)
        if nxt is None:
            break
        i = nxt.end()
    return " ".join(groups), False


def hashed_input_is_password_like(
    repo: Repo, path: str, n: int, line: str, match: re.Match[str]
) -> bool:
    """True when what a hash call at line `n` takes in looks like a password: an identifier
    segment `password`, `passwd`, `pwd`, `pass` or `passphrase` in its arguments, or in the right
    side of the assignment, in the 6 lines above, to a variable its arguments name (AD-369). A
    constructor-style call (`createHash`, `getInstance`) also reads the 2 lines after it, and a
    call with no arguments assigned to a variable (`h = hashlib.sha256()`) follows that variable's
    `.update(...)` and `.digest(...)` in the next lines (AD-374)."""
    args, open_call = _call_args(line[match.end() :])
    ctor = _CTOR.search(match.group(0))
    if not args.strip() and not open_call and not ctor:
        return False  # a hash name that is not called (`"scram-sha-256"` in a string)
    empty = args.strip() == "()"
    if open_call or empty or ctor:
        args += " " + " ".join(repo.window(path, n + 1, n + LOOK_AHEAD))
    if _args_password_like(repo, path, n, line, args):
        return True
    held = _ASSIGNED_TO.search(line[: match.start()])
    if held is None:
        return False
    feed = re.compile(rf"(?<![\w.]){re.escape(held.group(1))}\.(?:update|digest)\s*\(")
    for k, nxt in enumerate(repo.window(path, n + 1, n + LOOK_FOLLOW)):
        fm = feed.search(nxt)
        if fm and _args_password_like(
            repo, path, n + 1 + k, nxt, _call_args(nxt[fm.end() - 1 :])[0]
        ):
            return True
    return False


def kdf_input_is_password_like(
    repo: Repo, path: str, n: int, line: str, match: re.Match[str]
) -> bool:
    """A KDF clears a file only as a real call (the name, then `(`) whose arguments are
    password-like (AD-370, AD-374): never an import, a comment or a bare word. Only a call that
    runs past the end of the line reads the next lines."""
    args, open_call = _call_args(line[match.end() - 1 :])
    if open_call:
        args += " " + " ".join(repo.window(path, n + 1, n + LOOK_AHEAD))
    return _args_password_like(repo, path, n, line, args)


def _args_password_like(repo: Repo, path: str, n: int, line: str, args: str) -> bool:
    if _PASS.search(args):
        return True
    names = set(_IDENT.findall(args))
    if not names:
        return False
    base = _indent(line)
    lines = repo.line_list(path)
    for k in range(n - 2, max(-1, n - 2 - LOOK_BACK), -1):
        above = lines[k]
        if not above.strip() or _indent(above) > base:
            continue
        assigned = _ASSIGN.match(above)
        if assigned and assigned.group(1) in names and _PASS.search(assigned.group(2)):
            return True
    return False


def _window(repo: Repo, path: str, n: int) -> str:
    return " ".join(repo.window(path, n - 1, n + 2))


# -- password length ---------------------------------------------------------------------------

_LEN_RULES = {
    "min": pat(
        ("min",),
        r"\bmin(?:imum)?[_-]?len(?:gth)?['\"]?\s*[:=]\s*(?P<n>\d{1,3})\b|"
        r"\bmin(?:imum)?_?length\W{1,4}(?P<n2>\d{1,3})\b",
        re.IGNORECASE,
    ),
    "cmp": pat(
        ("length", ".len"),
        r"\b(?:pass(?:word|wd)?|pwd)\w{0,12}\.(?:length|len)\s*(?P<op><=|>=|<|>)\s*(?P<n>\d{1,3})\b",
        re.IGNORECASE,
    ),
    "chain": pat(
        ("min(", "minlength("),
        r"\b(?:pass(?:word|wd)?|pwd)\w{0,12}['\"]?\s*[:=][^\n]{0,60}?\.min(?:Length)?\(\s*(?P<n>\d{1,3})\b",
        re.IGNORECASE,
    ),
    "devise": pat(("password_length",), r"password_length\s*=\s*(?P<n>\d{1,3})\s*\.\."),
    "size": pat(("@size(",), r"@Size\(\s*min\s*=\s*(?P<n>\d{1,3})\b"),
    "laravel": pat(
        ("min:", "password::min"),
        r"\b(?:pass(?:word|wd)?|pwd)\w{0,12}['\"]\s*=>[^\n]{0,80}min:(?P<n>\d{1,3})|Password::min\(\s*(?P<n2>\d{1,3})",
        re.IGNORECASE,
    ),
    "django": pat(("minimumlengthvalidator",), r"MinimumLengthValidator"),
}
_LOGIN_ONLY = re.compile(r"login|signin|sign_in|sign-in", re.I)
_NOT_LOGIN = re.compile(r"register|signup|sign_up|sign-up|reset|change|create|new", re.I)


def length(repo: Repo) -> CheckResult:
    paths = repo.source() + [p for p in repo.config() if not p.endswith(".json")]
    found: list[tuple[int, Evidence]] = []
    for path, n, name, _line, m in scan_lines(repo, paths, _LEN_RULES):
        window = _window(repo, path, n)
        if name == "django":
            value = _django_min(repo, path, n)
        else:
            gd = m.groupdict()
            digits = gd.get("n") or gd.get("n2")
            if digits is None:
                continue
            value = int(digits)
            op = gd.get("op")
            if op in ("<=", ">"):
                value += 1
            if name in ("min", "laravel") and not _PASS.search(window):
                continue
        context = f"{path} {window}"
        if _LOGIN_ONLY.search(context) and not _NOT_LOGIN.search(context):
            continue  # a login form only checks that something was typed
        found.append((value, Evidence(path, n, rule=RULE_LEN)))
    low = [e for v, e in found if v < MIN_LENGTH]
    if low:
        first = low[0]
        return CheckResult(
            "failed",
            f"a password minimum length below {MIN_LENGTH} is accepted",
            low[:SHOWN],
            RULE_LEN,
            f"password minimum length below {MIN_LENGTH} at {first.path}:{first.line}",
        )
    if found:
        return CheckResult(
            "passed", f"minimum length {MIN_LENGTH} or more", [e for _v, e in found][:SHOWN]
        )
    return CheckResult("unknown", "no password length rule found")


def _django_min(repo: Repo, path: str, n: int) -> int:
    """`MinimumLengthValidator` takes `min_length` from its OPTIONS; the default is 8."""
    text = " ".join(repo.window(path, n, n + 5))
    m = re.search(r"min_length['\"]?\s*[:=]\s*(\d{1,3})", text)
    return int(m.group(1)) if m else 8
