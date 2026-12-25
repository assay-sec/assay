"""Real CodeQL query ids and Semgrep rule ids that detect the same control as a catalogue entry
(app-controls F4). A control reads those findings from the run instead of re-implementing them.

A listed id matches a finding rule id exactly or as a dotted prefix (`a.b.c` matches `a.b.c.d`),
case-insensitively; there are no substring matches. The ids come from the `@id` of the CodeQL
queries of the installed packs and from the pinned `p/default` and `p/owasp-top-ten` rulesets
(checked on 2026-11-23: CodeQL 2.27.4 packs, Semgrep registry rulesets). A `-m real` test fails
when an id here no longer exists in the installed packs or rulesets (drift)."""

from __future__ import annotations

_PYRAMID = "python.pyramid.audit."

MAPPED: dict[str, tuple[str, ...]] = {
    "CTRL-V6.3.1-1": (
        "js/missing-rate-limiting",
        "python.django.security.audit.django-rest-framework.missing-throttle-config",
    ),
    "CTRL-V11.4.2-1": (
        "js/insufficient-password-hash",
        "py/weak-sensitive-data-hashing",
        "go/weak-sensitive-data-hashing",
        "rb/weak-sensitive-data-hashing",
        "go.lang.security.audit.md5-used-as-password",
        "java.lang.security.audit.md5-used-as-password",
        "javascript.lang.security.audit.md5-used-as-password",
        "php.lang.security.md5-used-as-password",
        "python.lang.security.audit.md5-used-as-password",
        "ruby.lang.security.md5-used-as-password",
    ),
    "CTRL-V3.3.1-1": (
        "js/clear-text-cookie",
        "py/insecure-cookie",
        "java/insecure-cookie",
        "go/cookie-secure-not-set",
        "cs/web/cookie-secure-not-set",
        "rb/weak-cookie-configuration",
        "go.gorilla.security.audit.session-cookie-missing-secure",
        "go.lang.security.audit.net.cookie-missing-secure",
        "java.lang.security.audit.cookie-missing-secure-flag",
        "java.servlets.security.cookie-issecure-false",
        "javascript.express.security.audit.express-cookie-settings.express-cookie-session-no-secure",
        "python.django.security.audit.secure-cookies.django-secure-set-cookie",
        "python.flask.security.audit.secure-set-cookie",
        "kotlin.lang.security.cookie-missing-secure-flag",
        "csharp.dotnet.security.web-config-insecure-cookie-settings",
        "scala.play.security.conf-insecure-cookie-settings",
        _PYRAMID + "authtkt-cookie-secure-unsafe-default",
        _PYRAMID + "authtkt-cookie-secure-unsafe-value",
        _PYRAMID + "set-cookie-secure-unsafe-default",
        _PYRAMID + "set-cookie-secure-unsafe-value",
    ),
    "CTRL-V3.3.2-1": (
        "js/samesite-none-cookie",
        "py/samesite-none-cookie",
        "go.gorilla.security.audit.session-cookie-samesitenone",
        _PYRAMID + "authtkt-cookie-samesite",
        _PYRAMID + "set-cookie-samesite-unsafe-default",
        _PYRAMID + "set-cookie-samesite-unsafe-value",
    ),
    "CTRL-V3.3.4-1": (
        "cs/web/cookie-httponly-not-set",
        "go/cookie-httponly-not-set",
        "java/sensitive-cookie-not-httponly",
        "js/client-exposed-cookie",
        "py/client-exposed-cookie",
        "rb/weak-cookie-configuration",
        "go.gorilla.security.audit.session-cookie-missing-httponly",
        "go.lang.security.audit.net.cookie-missing-httponly",
        "java.lang.security.audit.cookie-missing-httponly",
        "javascript.express.security.audit.express-cookie-settings.express-cookie-session-no-httponly",
        "python.django.security.audit.secure-cookies.django-secure-set-cookie",
        "python.flask.security.audit.secure-set-cookie",
        "kotlin.lang.security.cookie-missing-httponly",
        _PYRAMID + "authtkt-cookie-httponly-unsafe-default",
        _PYRAMID + "authtkt-cookie-httponly-unsafe-value",
        _PYRAMID + "set-cookie-httponly-unsafe-default",
        _PYRAMID + "set-cookie-httponly-unsafe-value",
    ),
    "CTRL-V3.4.2-1": (
        "js/cors-misconfiguration-for-credentials",
        "js/cors-permissive-configuration",
        "javascript.express.security.cors-misconfiguration",
        "java.lang.security.audit.permissive-cors",
        "python.fastapi.security.wildcard-cors",
        "php.lang.security.php-permissive-cors",
        "php.symfony.security.audit.symfony-permissive-cors",
        "typescript.nestjs.security.audit.nestjs-header-cors-any",
        "typescript.lang.security.audit.cors-regex-wildcard",
    ),
    "CTRL-V12.3.2-1": (
        "js/disabling-certificate-validation",
        "py/request-without-cert-validation",
        "rb/request-without-cert-validation",
        "go/disabled-certificate-check",
        "java/unsafe-cert-trust",
        "java/unsafe-hostname-verification",
        "java/insecure-trustmanager",
        "python.requests.security.disabled-cert-validation",
        "python.lang.security.audit.network.disabled-cert-validation",
        "python.lang.security.unverified-ssl-context",
        "java.lang.security.audit.crypto.ssl.insecure-hostname-verifier",
        "java.lang.security.audit.crypto.ssl.insecure-trust-manager",
        "javascript.sequelize.security.audit.sequelize-tls-disabled-cert-validation",
        "php.lang.security.curl-ssl-verifypeer-off",
        "ruby.lang.security.ssl-mode-no-verify",
        "yaml.kubernetes.security.skip-tls-verify-cluster",
        "yaml.kubernetes.security.skip-tls-verify-service",
        "problem-based-packs.insecure-transport.js-node.bypass-tls-verification",
        "problem-based-packs.insecure-transport.java-stdlib.bypass-tls-verification",
        "problem-based-packs.insecure-transport.java-spring.bypass-tls-verification",
        "problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification",
    ),
    "CTRL-V9.1.1-1": (
        "js/jwt-missing-verification",
        "js/decode-jwt-without-verification",
        "py/jwt-missing-verification",
        "py/jwt-empty-secret-or-algorithm",
        "rb/jwt-missing-verification",
        "go/missing-jwt-signature-check",
        "java/missing-jwt-signature-check",
        "java/missing-jwt-signature-check-auth0",
        "javascript.jsonwebtoken.security.audit.jwt-decode-without-verify",
        "javascript.jwt-simple.security.jwt-simple-noverify",
        "python.jwt.security.unverified-jwt-decode",
        "java.java-jwt.security.audit.jwt-decode-without-verify",
        "ruby.jwt.security.audit.jwt-decode-without-verify",
        "go.jwt-go.security.audit.jwt-parse-unverified",
        "csharp.lang.security.cryptography.unsigned-security-token",
    ),
    "CTRL-V9.1.2-1": (
        "py/jwt-empty-secret-or-algorithm",
        "go.jwt-go.security.jwt-none-alg",
        "java.java-jwt.security.jwt-none-alg",
        "java.jjwt.security.jwt-none-alg",
        "javascript.jose.security.jwt-none-alg",
        "javascript.jsonwebtoken.security.jwt-none-alg",
        "python.jwt.security.jwt-none-alg",
        "ruby.jwt.security.jwt-none-alg",
    ),
    "CTRL-V9.2.1-1": (
        "csharp.lang.security.ad.jwt-tokenvalidationparameters-no-expiry-validation",
    ),
}


def rule_matches(mapped: tuple[str, ...], rule_id: str) -> bool:
    """Exact id or dotted prefix, case-insensitive; never a substring."""
    low = rule_id.lower()
    return any(low == m.lower() or low.startswith(m.lower() + ".") for m in mapped)
