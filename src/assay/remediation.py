"""Deterministic, copy-pasteable remediation helpers (no LLM, no I/O).

Generates:
- Exact package manager upgrade commands per ecosystem / lockfile
- Transitive dependency override snippets (npm overrides, pnpm overrides, yarn resolutions,
  uv override-dependencies, go.mod replace, Maven dependencyManagement)
- Provider-specific secret revocation playbooks + git history purge guidance
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

# Safe package/version tokens for copy-pasteable commands: reject shell metacharacters so a
# hostile package name in a lockfile can never inject shell syntax into terminal or PR output.
_SAFE_PKG = re.compile(r"^[A-Za-z0-9@._/:+-]{1,214}$")
_SAFE_VER = re.compile(r"^[A-Za-z0-9._+~!-]{1,128}$")


def _safe(pkg: str | None, ver: str | None) -> tuple[str, str] | None:
    if not isinstance(pkg, str) or not isinstance(ver, str):
        return None
    pkg_s, ver_s = pkg.strip(), ver.strip()
    if not pkg_s or not ver_s or ".." in pkg_s:
        return None
    if not _SAFE_PKG.fullmatch(pkg_s) or not _SAFE_VER.fullmatch(ver_s):
        return None
    return pkg_s, ver_s


def _safe_name(pkg: str | None) -> str | None:
    if not isinstance(pkg, str):
        return None
    pkg_s = pkg.strip()
    if not pkg_s or ".." in pkg_s or not _SAFE_PKG.fullmatch(pkg_s):
        return None
    return pkg_s


def upgrade_command(
    ecosystem: str | None,
    path: str | None,
    package: str | None,
    fix_version: str | None,
    *,
    direct: bool | None = None,
    carried_by: str | None = None,
) -> str | None:
    """Return a copy-pasteable package manager upgrade command, or None when not applicable."""
    pair = _safe(package, fix_version)
    if pair is None:
        return None
    pkg, ver = pair
    base = PurePosixPath(str(path or "")).name.lower()
    eco = (ecosystem or "").strip()
    parent = _safe_name(carried_by) if direct is False else None

    if base in ("package-lock.json", "npm-shrinkwrap.json") or (eco == "npm" and not base):
        if parent:
            return f"npm update {parent}"
        return f"npm install {pkg}@{ver}"
    if base == "pnpm-lock.yaml":
        return f"pnpm up {parent}" if parent else f"pnpm up {pkg}@{ver}"
    if base == "yarn.lock":
        return f"yarn up {parent}" if parent else f"yarn up {pkg}@{ver}"
    if base in ("bun.lock", "bun.lockb"):
        return f"bun update {parent or pkg}"

    if base == "uv.lock":
        return f"uv lock --upgrade-package {pkg}"
    if base == "poetry.lock":
        return f"poetry update {pkg}"
    if base == "pipfile.lock":
        return f"pipenv update {pkg}"
    if (
        (base.endswith(".txt") and "requirement" in base)
        or base == "pyproject.toml"
        or eco == "PyPI"
    ):
        return f'pip install "{pkg}>={ver}"'

    if base in ("go.sum", "go.mod") or eco == "Go":
        v = ver if ver.startswith("v") else f"v{ver}"
        return f"go get {pkg}@{v} && go mod tidy"
    if base == "gemfile.lock" or eco == "RubyGems":
        return f"bundle update {pkg}"
    if base == "cargo.lock" or eco == "crates.io":
        return f"cargo update -p {pkg} --precise {ver}"
    if base == "composer.lock" or eco == "Packagist":
        return f"composer require {pkg}:^{ver}"
    if base == "pubspec.lock" or eco == "Pub":
        return f"dart pub upgrade {pkg}"
    if base == "package.resolved" or eco == "SwiftURL":
        return f"swift package update {pkg}"
    if base == "packages.lock.json" or base.endswith(".csproj") or eco == "NuGet":
        return f"dotnet add package {pkg} --version {ver}"
    return None


def transitive_override(
    ecosystem: str | None,
    path: str | None,
    package: str | None,
    fix_version: str | None,
) -> str | None:
    """Return a copy-pasteable lockfile/manifest override snippet for a transitive dependency."""
    pair = _safe(package, fix_version)
    if pair is None:
        return None
    pkg, ver = pair
    base = PurePosixPath(str(path or "")).name.lower()
    eco = (ecosystem or "").strip()

    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return f'package.json -> "overrides": {{ "{pkg}": "{ver}" }}'
    if base == "pnpm-lock.yaml":
        return f'package.json -> "pnpm": {{ "overrides": {{ "{pkg}": "{ver}" }} }}'
    if base == "yarn.lock":
        return f'package.json -> "resolutions": {{ "{pkg}": "{ver}" }}'
    if base == "uv.lock":
        return f'pyproject.toml -> [tool.uv] override-dependencies = ["{pkg}>={ver}"]'
    if base in ("go.sum", "go.mod") or eco == "Go":
        v = ver if ver.startswith("v") else f"v{ver}"
        return f"go.mod -> replace {pkg} => {pkg} {v}"
    if base == "pom.xml" or eco == "Maven":
        return f"pom.xml -> pin {pkg} to {ver} in <dependencyManagement>"
    return None


def enrich_item(item: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of a remediation item with deterministic `command` and `override` fields."""
    eco = item.get("ecosystem")
    path = item.get("path")
    pkg = item.get("package")
    fix = item.get("fix_version")
    direct = item.get("direct")
    carried_by = item.get("carried_by")
    cmd = upgrade_command(eco, path, pkg, fix, direct=direct, carried_by=carried_by)
    override = transitive_override(eco, path, pkg, fix) if direct is False else None
    return {**item, "command": cmd, "override": override}


# (keywords matched against lowercase rule_id/title, provider label, steps, official revoke URL)
_SECRET_PLAYBOOKS: tuple[tuple[tuple[str, ...], str, str, str], ...] = (
    (
        ("aws", "akia", "asia", "amazon"),
        "AWS IAM",
        (
            "Deactivate and delete the exposed AWS key in IAM Console, audit CloudTrail for "
            "unauthorized calls, and switch to IAM roles / OIDC."
        ),
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    ),
    (
        ("github", "ghp", "gho", "ghs", "ghu", "github-pat", "github_pat"),
        "GitHub",
        (
            "Revoke the exposed GitHub token immediately, review the account/org audit log, "
            "and issue a fine-grained token or GitHub App credential."
        ),
        "https://github.com/settings/tokens",
    ),
    (
        ("gitlab", "glpat"),
        "GitLab",
        (
            "Revoke the GitLab personal/project access token, audit recent API/git activity, "
            "and rotate to a scoped token."
        ),
        "https://gitlab.com/-/user_settings/personal_access_tokens",
    ),
    (
        ("stripe", "sk_live", "rk_live"),
        "Stripe",
        (
            "Roll or expire the Stripe API key in the Dashboard, check recent charges/webhooks, "
            "and use restricted keys."
        ),
        "https://dashboard.stripe.com/apikeys",
    ),
    (
        ("slack", "xoxb", "xoxp", "xoxa", "xoxr", "xapp"),
        "Slack",
        (
            "Revoke the Slack app/bot token in Slack App settings, rotate signing secrets, "
            "and check workspace access logs."
        ),
        "https://api.slack.com/apps",
    ),
    (
        ("gcp", "google", "firebase", "service-account"),
        "Google Cloud",
        (
            "Delete the exposed service account key or restrict/rotate the API key in Google "
            "Cloud Console, and inspect Cloud Audit Logs."
        ),
        "https://console.cloud.google.com/iam-admin/serviceaccounts",
    ),
    (
        ("openai",),
        "OpenAI",
        (
            "Revoke the OpenAI API key immediately, check usage logs for unexpected spend, "
            "and create a project-scoped key."
        ),
        "https://platform.openai.com/api-keys",
    ),
    (
        ("anthropic", "sk-ant"),
        "Anthropic",
        (
            "Disable and delete the Anthropic API key in the Console, review API usage, "
            "and issue a replacement key."
        ),
        "https://console.anthropic.com/settings/keys",
    ),
    (
        ("npm",),
        "npm",
        (
            "Revoke the npm access token, check recently published package versions, "
            "and enable 2FA / granular access tokens."
        ),
        "https://www.npmjs.com/settings/tokens",
    ),
    (
        ("pypi",),
        "PyPI",
        (
            "Remove the PyPI API token, verify uploaded releases, and prefer Trusted Publishing "
            "(OIDC) in CI."
        ),
        "https://pypi.org/manage/account/token/",
    ),
    (
        ("private-key", "private_key", "openssh", "rsa", "ecdsa", "ed25519", "pgp"),
        "Private Key",
        (
            "Generate a new key pair, remove the compromised public key from "
            "authorized_keys/servers/certificates, and purge the key from git history."
        ),
        (
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
            "removing-sensitive-data-from-a-repository"
        ),
    ),
    (
        ("postgres", "mysql", "mariadb", "mongodb", "redis", "amqp", "database"),
        "Database Credential",
        (
            "Rotate the database password immediately, inspect connection logs, and load the "
            "connection string from a secret manager or environment variable."
        ),
        "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
    ),
)

PURGE_HINT = "After rotating, purge the leaked value from git history with `git filter-repo`."


def secret_playbook(rule_id: str | None, title: str = "") -> dict[str, str] | None:
    """Return a deterministic revocation playbook for a known secret provider, or None."""
    haystack = f"{rule_id or ''} {title or ''}".lower()
    if not haystack.strip():
        return None
    for keywords, provider, steps, url in _SECRET_PLAYBOOKS:
        if any(k in haystack for k in keywords):
            return {
                "provider": provider,
                "text": f"{provider}: {steps} {PURGE_HINT}",
                "url": url,
            }
    return None
