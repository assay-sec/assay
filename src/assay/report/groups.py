"""Grouping, ordering, counting and the deterministic fix (S1, doors 2 and 3). Pure functions:
nothing here reads a file or the network."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from assay import remediation
from assay.attack import view as attack_view
from assay.grounding.applies import applicable
from assay.hunt.oracles import note as oracle_note
from assay.hunt.quotes import PROVES as QUOTES_PROVES
from assay.hunt.quotes import label as quotes_label
from assay.intel import view as intel_view
from assay.model import SEVERITIES, SEVERITY_RANK
from assay.noise.text import localize
from assay.report.i18n import FIX
from assay.tools import canary

HUNTER = "hunter"
MAX_OCCURRENCES = 50
OUT = ("active", "expiring")  # suppression states that leave the counts
KINDS = ("sca", "secret", "sast", "iac", "image", "dast", "supply-chain", "agent-config", "license")


def is_hunter(f: Mapping[str, Any]) -> bool:
    return any(s.get("tool") == HUNTER for s in f.get("sources", []))


def _line_free(location: Mapping[str, Any]) -> str:
    return str(location.get("path") or location.get("url") or location.get("file") or "")


def group_key(f: Mapping[str, Any]) -> str:
    """Door 2. The key is a string of `|`-separated parts, stable across runs."""
    kind, loc, refs = f["kind"], f.get("location", {}), f.get("references", {})
    if is_hunter(f):
        cwe = (refs.get("cwe") or [""])[0]
        parts = [kind, cwe, _line_free(loc)]
    elif kind in ("sca", "image"):
        parts = [
            kind,
            loc.get("package"),
            loc.get("installed_version"),
            loc.get("fixed_version"),
        ]
    elif kind == "supply-chain":
        parts = [kind, refs.get("signal") or refs.get("advisory") or f.get("rule_id")]
    else:  # secret, sast, iac, dast
        parts = [kind, f.get("rule_id")]
    return "|".join("" if p is None else str(p) for p in parts)


def _cwe_url(cwe: str) -> str:
    number = cwe.upper().removeprefix("CWE-")
    return f"https://cwe.mitre.org/data/definitions/{number}.html"


def _rule_url(f: Mapping[str, Any]) -> str | None:
    rule, tool = f.get("rule_id"), (f.get("sources") or [{}])[0].get("tool")
    if not rule:
        return None
    if tool == "semgrep":
        return f"https://semgrep.dev/r/{rule}"
    if tool == "zizmor":
        return f"https://docs.zizmor.sh/audits/#{rule}"
    if tool == "zap":
        return f"https://www.zaproxy.org/docs/alerts/{rule}/"
    if tool == "nuclei":
        return f"https://cloud.projectdiscovery.io/template/{rule}"
    if tool == "trivy":
        return f"https://avd.aquasec.com/misconfig/{str(rule).lower()}"
    if tool == "agent-config":  # the official doc page of the file or key (AD-201)
        doc = (f.get("references") or {}).get("doc")
        return doc if isinstance(doc, str) and doc.startswith("https://") else None
    return None


def fix_for(f: Mapping[str, Any], lang: str = "en") -> dict[str, str | None]:
    """Door 3: `{"text": ..., "url": ...}` in `lang`. The url is shown as plain text, never as a
    link the page loads."""
    texts = FIX[lang]
    kind, loc, refs = f["kind"], f.get("location", {}), f.get("references", {})
    if is_hunter(f):
        cwe = (refs.get("cwe") or [""])[0]
        url = _cwe_url(cwe) if cwe else None
        return {"text": texts["cwe"].format(url=url or "-"), "url": url}
    if kind in ("sca", "image"):
        package, installed = loc.get("package"), loc.get("installed_version")
        fixed = loc.get("fixed_version")
        if fixed:
            text = texts["upgrade"].format(package=package, installed=installed, fixed=fixed)
            cmd = (
                remediation.upgrade_command(
                    loc.get("ecosystem"),
                    loc.get("path"),
                    package,
                    str(fixed).split(",")[0].lstrip(">=~! ").strip(),
                    direct=loc.get("direct"),
                )
                if kind == "sca"
                else None
            )
            out: dict[str, str | None] = {"text": text, "url": None}
            if cmd:
                out["command"] = cmd
            return out
        advisory = refs.get("advisory") or refs.get("cve") or f.get("rule_id") or "-"
        return {"text": texts["no_fix"].format(advisory=advisory), "url": None}
    if kind == "secret":
        playbook = remediation.secret_playbook(f.get("rule_id"), str(f.get("title") or ""))
        if playbook is not None:
            return {"text": playbook["text"], "url": playbook["url"]}
        return {"text": texts["secret"], "url": None}
    if kind == "license":
        return {"text": texts["license"], "url": None}
    if kind == "supply-chain":
        key = "sc_advisory" if refs.get("advisory") else "sc_review"
        return {"text": texts[key], "url": None}
    resolution = loc.get("resolution") or refs.get("resolution")
    if kind == "iac" and resolution:
        return {"text": str(resolution), "url": None}
    url = _rule_url(f)
    cwe = (refs.get("cwe") or [None])[0]
    if kind == "iac" and url:
        return {"text": texts["iac"].format(url=url), "url": url}
    if url is None and cwe:
        url = _cwe_url(cwe)
        return {"text": texts["cwe"].format(url=url), "url": url}
    if url:
        return {"text": texts["rule"].format(url=url), "url": url}
    return {"text": texts["rule"].format(url="-"), "url": None}


def where(f: Mapping[str, Any]) -> str:
    """Where one occurrence is: file and line, URL, or package."""
    loc, kind = f.get("location", {}), f["kind"]
    if kind == "dast":
        param = f" ({loc['param']})" if loc.get("param") else ""
        return f"{loc.get('method', '')} {loc.get('url', '')}{param}".strip()
    if kind in ("sca", "image"):
        place = loc.get("path") or loc.get("image") or ""
        pkg = f"{loc.get('package', '')} {loc.get('installed_version', '')}".strip()
        return f"{pkg} ({place})" if place else pkg
    if kind == "license":
        pkg = f"{loc.get('package', '')} ({loc.get('license', '')})".strip()
        return f"{pkg}: {loc['path']}" if loc.get("path") else pkg
    if kind == "supply-chain":
        pkg = f"{loc.get('package', '')} {loc.get('version', '')}".strip()
        file = loc.get("file")
        line = loc["file_line"] if "file_line" in loc else loc.get("line")
        return f"{pkg}: {file}:{line}" if file and line else pkg
    path = loc.get("path") or ""
    return f"{path}:{loc['line']}" if path and loc.get("line") else path


PROOF = {
    "en": ("replayed: payload unencoded in HTML", "reflected, not replayed"),
    "pt-BR": ("repetido: payload sem codificacao no HTML", "refletido, nao repetido"),
}


def proof_words(f: Mapping[str, Any], lang: str = "en") -> str | None:
    """What a dalfox finding proves, in words (param-xss, AD-345): `confirmed` only by Assay's
    own replay; otherwise the tool saw a reflection. None for findings dalfox did not report."""
    if not any(s.get("tool") == "dalfox" for s in f.get("sources") or []):
        return None
    replayed = f.get("state") == "confirmed" and bool((f.get("poc") or {}).get("replayed"))
    return PROOF.get(lang, PROOF["en"])[0 if replayed else 1]


def occurrence(f: Mapping[str, Any], lang: str = "en") -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": f["id"],
        "severity": f["severity"],
        "state": f["state"],
        "title": f["title"],
        "where": where(f),
        "tools": sorted({s["tool"] for s in f["sources"]}),
    }
    shown = canary.display_evidence(f)
    if shown:
        out["evidence"] = shown
    proof = proof_words(f, lang)
    if proof:
        out["proof"] = proof
    block = f.get("grounding")
    if isinstance(block, Mapping) and isinstance(block.get("advisory"), Mapping):
        # only the closed-vocabulary advisory travels to the readers (grounding S4)
        out["grounding"] = {"advisory": dict(block["advisory"])}
        gaps = out["grounding"]["advisory"].get("gaps")
        if isinstance(gaps, list):  # only the gaps that apply to the kind (door 3)
            out["grounding"]["advisory"]["gaps"] = applicable(gaps, str(f.get("kind")))
    if isinstance(f.get("poc"), Mapping):
        out["poc"] = {"path": str(f["poc"].get("path", ""))}
        for key in ("runs", "passed"):  # hunt-proof S2: how many replay runs passed
            if isinstance(f["poc"].get(key), int):
                out["poc"][key] = f["poc"][key]
        if f["poc"].get("reliability") in ("full", "flaky"):
            out["poc"]["reliability"] = f["poc"]["reliability"]
        said = oracle_note(f["poc"].get("oracle"))  # hunt-proof S5: never hidden (46, 47)
        if said:
            out["poc"]["oracle"] = said
        heard = quotes_label(f["poc"].get("quotes"))  # hunt-hardening S5: a label, never a drop
        if heard:
            out["poc"]["quotes"] = heard
            out["poc"]["quotes_result"] = f["poc"]["quotes"].get("result")
            out["poc"]["quotes_proves"] = QUOTES_PROVES
    if isinstance(f.get("triage"), Mapping):
        out["triage"] = dict(f["triage"])
    closed = attack_view.safe(f.get("attack"))  # exploit-narrative S3: the closed view only
    if closed is not None:
        out["attack"] = closed
    block = f.get("noise")
    if isinstance(block, Mapping):  # false-positive-reduction S3: absent in an older run
        out["noise"] = localize(block, lang)
    mark = f.get("suppression")
    if isinstance(mark, Mapping):  # criterion 41: listed, but out of the severity counts
        out["suppression"] = {
            k: mark.get(k) for k in ("id", "status", "reason", "owner", "until", "state")
        }
        out["suppressed"] = mark.get("state") in ("active", "expiring")
    return out


def _advisory(f: Mapping[str, Any]) -> str | None:
    refs = f.get("references", {})
    return refs.get("cve") or refs.get("advisory") or None


def _package(f: Mapping[str, Any]) -> str | None:
    loc = f.get("location", {})
    name = loc.get("package")
    if not name:
        return None
    version = loc.get("installed_version") or loc.get("version") or "?"
    fixed = loc.get("fixed_version")
    return f"{name} {version}" + (f", fixed in {fixed}" if fixed else "")


def build_groups(findings: Iterable[Mapping[str, Any]], lang: str = "en") -> list[dict[str, Any]]:
    """Door 2 groups, ordered by highest severity, then by number of findings (more first), then
    by key so a tie is stable. Each group keeps the first MAX_OCCURRENCES occurrences in
    `occurrences` and the rest in `extra`."""
    buckets: dict[str, list[Mapping[str, Any]]] = {}
    for f in findings:
        buckets.setdefault(group_key(f), []).append(f)
    groups = []
    for key, members in buckets.items():
        members = sorted(members, key=lambda f: (-SEVERITY_RANK[f["severity"]], f["id"]))
        top = members[0]
        occ = [occurrence(m, lang) for m in members]
        cwes = sorted({c for m in members for c in m.get("references", {}).get("cwe", []) if c})
        names: dict[
            str, str
        ] = {}  # cve-enrichment S3 (criterion 35): official names from the cache
        for m in members:
            block = intel_view.safe(m.get("intel"))
            for cwe, name in (block["cwe_names"] if block else {}).items():
                names.setdefault(cwe, name)
        groups.append(
            {
                **({"cwe_names": {c: names[c] for c in cwes if c in names}} if names else {}),
                "key": key,
                "kind": top["kind"],
                "severity": top["severity"],
                "title": top["title"],
                "rule_id": top.get("rule_id"),
                "count": len(members),
                "tools": sorted({s["tool"] for m in members for s in m["sources"]}),
                "cwe": cwes,
                "advisory": _advisory(top),
                "package": _package(top),
                "fix": fix_for(top, lang),
                "occurrences": occ[:MAX_OCCURRENCES],
                "extra": occ[MAX_OCCURRENCES:],
            }
        )
    groups.sort(key=lambda g: (-SEVERITY_RANK[g["severity"]], -g["count"], g["key"]))
    return groups


def counts(findings: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    items = [f for f in findings if (f.get("suppression") or {}).get("state") not in OUT]
    by_sev = Counter(f["severity"] for f in items)
    by_kind = Counter(f["kind"] for f in items)
    return {
        "severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "kind": {k: by_kind.get(k, 0) for k in KINDS},
        "total": len(items),
    }


def filter_groups(
    groups: list[dict[str, Any]],
    severity: str | None = None,
    kind: str | None = None,
    tool: str | None = None,
    text: str = "",
) -> list[dict[str, Any]]:
    """Criterion 6, the rule the page's script mirrors: a group stays when its severity, kind and
    tools match; with a search text, a group whose title, rule or key matches stays whole, and
    otherwise only its matching occurrences stay (none: the group goes)."""
    needle = text.strip().lower()
    out = []
    for g in groups:
        if severity and g["severity"] != severity:
            continue
        if kind and g["kind"] != kind:
            continue
        if tool and tool not in g["tools"]:
            continue
        if needle:
            head = " ".join([g["title"], g["rule_id"] or "", g["key"]]).lower()
            if needle not in head:
                kept = [
                    o
                    for o in g["occurrences"] + g["extra"]
                    if needle in " ".join([o["title"], o["where"]]).lower()
                ]
                if not kept:
                    continue
                g = {
                    **g,
                    "occurrences": kept[:MAX_OCCURRENCES],
                    "extra": kept[MAX_OCCURRENCES:],
                    "count": len(kept),
                }
        out.append(g)
    return out


def filtered_counts(
    groups: list[dict[str, Any]],
    severity: str | None = None,
    kind: str | None = None,
    tool: str | None = None,
    text: str = "",
) -> dict[str, Any]:
    """Criterion 6, the header chips: the severity and kind counts of the findings that the
    active filters leave on the page (each occurrence counts by its own severity and its group's
    kind). With no filter it equals `counts` of the whole scan. The page script mirrors it."""
    shown = filter_groups(groups, severity, kind, tool, text)
    by_sev: Counter[str] = Counter()
    by_kind: Counter[str] = Counter()
    total = 0
    for g in shown:
        for o in g["occurrences"] + g["extra"]:
            by_sev[o["severity"]] += 1
            by_kind[g["kind"]] += 1
            total += 1
    return {
        "severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "kind": {k: by_kind.get(k, 0) for k in KINDS},
        "total": total,
    }
