"""The closed lists and budgets of the probes (docs/reference.md prints them; a test pins both).

Nothing here is read from the repository or from a model: a probe sends only these shapes."""

from __future__ import annotations

# budgets (criteria 31, 33, 35, 38)
MAX_LOGIN_ATTEMPTS = 30
LOGIN_WINDOW_S = 10.0
PROBE_TIMEOUT_S = 60
TOTAL_BUDGET_S = 180
REQUEST_TIMEOUT_S = 8.0
TIMING_SAMPLES = 5
TIMING_DIFF_MS = 200
SNIPPET_CHARS = 200
MAX_OPENAPI_BYTES = 262144

WEAK_PASSWORDS = ("123456", "password", "qwerty123", "11111111", "abc12345")

# response statuses that mean "this shape reached nothing": try the next one
NOT_THERE = (404, 405, 415)
LIMIT_STATUSES = (429, 423)

# a body that says the attempt was limited or the account locked, lower case, closed list
LOCKOUT_TEXTS = (
    "too many",
    "rate limit",
    "rate-limit",
    "try again later",
    "temporarily blocked",
    "temporarily locked",
    "account locked",
    "account is locked",
    "locked out",
    "throttled",
    "muitas tentativas",
    "tente novamente mais tarde",
    "conta bloqueada",
    "conta travada",
    "demasiados intentos",
    "demasiadas solicitudes",
    "intente de nuevo más tarde",
    "inténtalo de nuevo más tarde",
    "cuenta bloqueada",
)

# text a rejected password carries (validation failure), lower case
VALIDATION_MARKERS = (
    "too short",
    "too weak",
    "too common",
    "weak password",
    "at least",
    "minimum",
    "min length",
    "must contain",
    "must be",
    "invalid password",
    "password is invalid",
    "does not meet",
    "not strong",
    "muito curta",
    "senha fraca",
    "senha inválida",
    "mínimo",
    "pelo menos",
    "demasiado corta",
    "contraseña débil",
    "contraseña inválida",
    "al menos",
)
# text that says the account was created, lower case
SUCCESS_MARKERS = (
    "created",
    "registered",
    "welcome",
    "success",
    "signed up",
    "criado",
    "registrado",
    "bem-vindo",
    "sucesso",
    "creado",
    "éxito",
)
# words of a failed attempt, lower case, closed list (en, pt, es): a 2xx page with one of them is
# never read as "account created"
FAILURE_MARKERS = (
    "invalid",
    "error",
    "failed",
    "failure",
    "too short",
    "must",
    "weak",
    "inválid",
    "erro",
    "falhou",
    "falha",
    "muito curta",
    "deve ",
    "fraca",
    "no válid",
    "fallo",
    "falló",
    "debe ",
    "débil",
    "demasiado corta",
)
# only these statuses answer "this password is not acceptable": validation failures. A 401, 403,
# 409 (name taken), 429 (rate limited) or 5xx says nothing about the password.
REJECT_STATUSES = (400, 422)
# a JSON body that has one of these keys with a truthy value is an error body
JSON_FAILURE_KEYS = ("error", "errors", "detail")

# closed request shapes: (name, content form, fields). `<user>` and `<password>` are filled in by
# the probe program from the throwaway values; the recorded template keeps the placeholders.
LOGIN_SHAPES: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...] = (
    ("json-username", "json", (("username", "<user>"), ("password", "<password>"))),
    ("json-email", "json", (("email", "<user>@assay.invalid"), ("password", "<password>"))),
    ("form-username", "form", (("username", "<user>"), ("password", "<password>"))),
    ("form-email", "form", (("email", "<user>@assay.invalid"), ("password", "<password>"))),
)

# register and reset endpoints often want the e-mail as well as the name
REGISTER_SHAPES = (
    *LOGIN_SHAPES,
    (
        "json-username-email",
        "json",
        (("username", "<user>"), ("email", "<user>@assay.invalid"), ("password", "<password>")),
    ),
    (
        "form-username-email",
        "form",
        (("username", "<user>"), ("email", "<user>@assay.invalid"), ("password", "<password>")),
    ),
)
# a reset endpoint takes the e-mail only; the account the register probe made is the existing one
RESET_SHAPES = (
    ("json-email", "json", (("email", "<user>@assay.invalid"),)),
    ("form-email", "form", (("email", "<user>@assay.invalid"),)),
)
MAX_REGISTER_ENDPOINTS = 3
MAX_RESET_ENDPOINTS = 3
PREFER_NOT = (400, 422)  # a shape answered with these only when no better one is found

OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs")
LOGOUT_PATHS = ("/logout", "/signout", "/sign-out", "/api/logout", "/api/auth/logout")
WHOAMI_PATHS = ("/me", "/profile", "/account", "/api/me", "/api/user", "/whoami")
GIT_PATH = "/.git/HEAD"

# words of a path that name a role; the role of an endpoint is decided from the path only
ROLE_WORDS = {
    "login": ("login", "signin", "sign-in", "authenticate"),
    "register": ("register", "signup", "sign-up"),
    "reset": ("reset", "forgot", "recover"),
}

HSTS_MIN_AGE = 31536000
