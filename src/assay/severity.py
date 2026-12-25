"""Each tool's severity vocabulary normalized to critical/high/medium/low/info (criterion 4).

A level the tool does not rate, or this module does not list, reads `medium` (AD-286)."""

from __future__ import annotations

_TRIVY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "medium",
}
_SEMGREP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}
_ZAP = {"3": "high", "2": "medium", "1": "low", "0": "info"}
_ZAP_NAMES = {"high": "high", "medium": "medium", "low": "low", "informational": "info"}
_NUCLEI = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}


_ZIZMOR = {"informational": "info", "low": "low", "medium": "medium", "high": "high"}
_ZIZMOR_CONFIDENCE = {"high": "high", "medium": "medium", "low": "low"}


def zizmor(value: str | None) -> str:
    """zizmor's `determinations.severity` (Informational, Low, Medium, High). Never critical;
    an unknown or missing value is `medium`, so a finding is never lost to a new level (AD-250)."""
    return _ZIZMOR.get((value or "").strip().lower(), "medium")


def zizmor_confidence(value: str | None) -> str:
    """zizmor's `determinations.confidence` as high, medium or low. It describes the finding and
    never changes its severity or drops it; an unknown value reads as `low` (AD-250)."""
    return _ZIZMOR_CONFIDENCE.get((value or "").strip().lower(), "low")


# Checkov gives no severity offline (`--skip-download` drops the Prisma metadata): a check it does
# not name here is `medium` (AD-286, AD-299). The closed `high` set is the checks whose failure is
# a direct exposure or a plaintext store, not a hygiene gap:
#   CKV_K8S_16 privileged container; CKV_K8S_17, _18, _19 host PID, IPC and network namespaces;
#   CKV_K8S_27 docker socket mounted; CKV_AWS_16 RDS not encrypted at rest; CKV_AWS_17 RDS publicly
#   accessible; CKV_AWS_3 EBS volume not encrypted; CKV_AWS_20 S3 bucket public READ ACL;
#   CKV_AWS_24, _25 security group open to 0.0.0.0/0 on SSH and RDP; CKV_AWS_41 hard-coded AWS
#   keys in the provider; CKV_AWS_53, _54 S3 public ACL and policy not blocked; CKV_GCP_2, _3
#   firewall open to the world on SSH and RDP.
_CHECKOV_HIGH = frozenset(
    {
        "CKV_K8S_16",
        "CKV_K8S_17",
        "CKV_K8S_18",
        "CKV_K8S_19",
        "CKV_K8S_27",
        "CKV_AWS_3",
        "CKV_AWS_16",
        "CKV_AWS_17",
        "CKV_AWS_20",
        "CKV_AWS_24",
        "CKV_AWS_25",
        "CKV_AWS_41",
        "CKV_AWS_53",
        "CKV_AWS_54",
        "CKV_GCP_2",
        "CKV_GCP_3",
    }
)
# Hygiene checks are rated `low` and stay visible (never skipped: `--skip-check` would hide a
# finding). Security checks keep their rating; CKV_K8S_22, _23, _28 and _37 (read-only root
# filesystem, root containers, NET_RAW, privilege escalation) stay `medium`.
#   operability, not exposure: CKV_K8S_8, _9 liveness and readiness probes; CKV_K8S_10, _11, _12,
#   _13 CPU and memory requests and limits;
#   image pinning: CKV_K8S_14 image tag, _15 pull policy, _43 digest;
#   pod hardening that is defence in depth: CKV_K8S_31 seccomp profile, _38 service account token
#   mount, _40 high UID;
#   AWS availability and audit: CKV_AWS_118 RDS enhanced monitoring, _129 RDS log exports, _157 RDS
#   multi-AZ, _226 RDS auto minor upgrade, _293 RDS deletion protection, _353 RDS Performance
#   Insights; CKV2_AWS_30 RDS query logging, CKV2_AWS_60 RDS copy tags to snapshots.
_CHECKOV_HYGIENE = frozenset(
    {
        *(f"CKV_K8S_{n}" for n in (8, 9, 10, 11, 12, 13, 14, 15, 43, 31, 38, 40)),
        *(f"CKV_AWS_{n}" for n in (118, 129, 157, 226, 293, 353)),
        "CKV2_AWS_30",
        "CKV2_AWS_60",
    }
)
# kube-linter rates nothing (its JSON has no severity): a fixed map per check (AD-299); a check
# absent from it is `medium`.
_KUBE_LINTER = {
    "privileged-container": "high",
    "host-network": "high",
    "host-pid": "high",
    "host-ipc": "high",
    "docker-sock": "high",
    "sensitive-host-mounts": "high",
    "writable-host-mount": "high",
    "cluster-admin-role-binding": "high",
    "wildcard-in-rules": "high",
    "privilege-escalation-container": "medium",
    "run-as-non-root": "medium",
    "exposed-services": "medium",
    "latest-tag": "medium",
    "access-to-secrets": "medium",
    "access-to-create-pods": "medium",
    "non-isolated-pod": "medium",
    "drop-net-raw-capability": "medium",
    "env-var-secret": "medium",
    "read-secret-from-env-var": "medium",
    "unsafe-proc-mount": "medium",
    "unsafe-sysctls": "medium",
    "scc-deny-privileged-container": "medium",
    "ssh-port": "medium",
    "no-read-only-root-fs": "low",
    "unset-cpu-requirements": "low",
    "unset-memory-requirements": "low",
    "default-service-account": "low",
    "privileged-ports": "low",
    "deprecated-service-account-field": "low",
}


def checkov(check_id: str | None, reported: str | None = None) -> str:
    """Checkov: the rating it reports when it reports one (a platform run), else `high` for a
    check of the closed set above, `low` for a hygiene check, else `medium`."""
    rated = {"critical", "high", "medium", "low", "info"}
    if reported and reported.strip().lower() in rated:
        return reported.strip().lower()
    if (check_id or "") in _CHECKOV_HIGH:
        return "high"
    return "low" if (check_id or "") in _CHECKOV_HYGIENE else "medium"


def checkov_is_hygiene(check_id: str | None) -> bool:
    return (check_id or "") in _CHECKOV_HYGIENE


def kube_linter(check: str | None) -> str:
    return _KUBE_LINTER.get(check or "", "medium")


_LICENSE = {
    "forbidden": "high",
    "restricted": "medium",
    "reciprocal": "low",
    "notice": "low",
    "permissive": "info",
    "unencumbered": "info",
    "unknown": "info",
}


def license_category(category: str | None) -> str:
    """Trivy's licence category (`forbidden` ... `unknown`) as a severity. A closed table: a
    category this module does not list is `info`, never a failure (AD-312)."""
    return _LICENSE.get((category or "").strip().lower(), "info")


def trivy(value: str | None) -> str:
    return _TRIVY.get((value or "").upper(), "medium")


def semgrep(value: str | None) -> str:
    return _SEMGREP.get((value or "").upper(), "medium")


_LOW_RANK = ("info", "low")


def semgrep_result(value: str | None, category: object) -> tuple[str, str | None]:
    """A Semgrep or Opengrep result's severity and, when the rule's `metadata.category` capped
    it, the note that says why (AD-367, AD-368). A present category other than `security` caps
    the mapped severity at `low`, never raising it; an absent, empty, non-string or `security`
    category keeps `semgrep(value)` and gives no note."""
    mapped = semgrep(value)
    if not isinstance(category, str):
        return mapped, None
    name = category.strip().lower()
    if not name or name == "security":
        return mapped, None
    head, tail = "rule category: ", " (not a security rule); severity capped at low"
    note = head + name[: 120 - len(head) - len(tail)] + tail
    return (mapped if mapped in _LOW_RANK else "low"), note


def codeql(security_severity: str | float | None) -> str:
    """CVSS-like `security-severity`: >=9.0 critical, >=7.0 high, >=4.0 medium, >0 low, 0 info;
    absent or unreadable -> medium."""
    if security_severity is None or security_severity == "":
        return "medium"
    try:
        score = float(security_severity)
    except (TypeError, ValueError):
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def zap(riskcode: str | int | None = None, riskdesc: str | None = None) -> str:
    """ZAP `riskcode` 3..0, or the first word of `riskdesc` (`High (Medium)`)."""
    if riskcode is not None and str(riskcode) in _ZAP:
        return _ZAP[str(riskcode)]
    word = (riskdesc or "").split(" ")[0].lower()
    return _ZAP_NAMES.get(word, "medium")


def nuclei(value: str | None) -> str:
    return _NUCLEI.get((value or "").lower(), "medium")


def sqlmap() -> str:
    """A SQL injection that sqlmap reports is `high`, as ZAP rates its own SQL injection alerts
    (`riskcode 3`); the confidence is the finding's `state`, not its severity."""
    return "high"


def dalfox() -> str:
    """A reflected XSS that dalfox reports is `medium`, as ZAP's riskcode 2 (param-xss, AD-345);
    the proof is the finding's `state`, not its severity."""
    return "medium"


def secret(verified: bool, real_format: bool = False) -> str:
    """`critical` when the tool proved the credential works. One that nobody checked is `high`
    when its value has the format of a real provider credential, so the default gate stops it, and
    `medium` otherwise. `real_format` is `noise.common.is_real_key`: no placeholder and
    no test location."""
    if verified:
        return "critical"
    return "high" if real_format else "medium"
