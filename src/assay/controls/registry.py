"""Detector name (as written in the catalogue) -> pure check `(repo, detected) -> CheckResult`."""

from __future__ import annotations

from collections.abc import Callable

from assay.controls import checks_password, checks_ratelimit, checks_transport
from assay.controls.detect import Detected
from assay.controls.model import CheckResult, Repo

Check = Callable[[Repo, Detected], CheckResult]

DETECTORS: dict[str, Check] = {
    "rate_limit": checks_ratelimit.check,
    "password_length": lambda repo, _fw: checks_password.length(repo),
    "password_storage": lambda repo, _fw: checks_password.storage(repo),
    "cookie_secure": lambda repo, _fw: checks_transport.cookie(repo, "secure"),
    "cookie_httponly": lambda repo, _fw: checks_transport.cookie(repo, "httponly"),
    "cookie_samesite": lambda repo, _fw: checks_transport.cookie(repo, "samesite"),
    "cors": lambda repo, _fw: checks_transport.cors(repo),
    "tls_verify": lambda repo, _fw: checks_transport.tls(repo),
    "jwt_verify": lambda repo, _fw: checks_transport.jwt_verify(repo),
    "jwt_alg": lambda repo, _fw: checks_transport.jwt_alg(repo),
    "jwt_lifetime": lambda repo, _fw: checks_transport.jwt_lifetime(repo),
}
