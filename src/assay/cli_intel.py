"""`assay intel update | status | show` (AD-089, AD-118). `update` is the only command that
touches the network; `status` and `show` read the vulndb cache and never write."""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import typer

from assay.config import IntelConfig, UsageError
from assay.gate import EXIT_USAGE
from assay.globalconfig import load_global
from assay.intel import nvd, resolve, update
from assay.intel.annotate import load_data
from assay.intel.ids import kind_of, normalize
from assay.intel.links import links_for
from assay.intel.store import SOURCE_FILES, Store

intel_app = typer.Typer(
    help="Public vulnerability data (KEV, EPSS, OSV, CWE) cached under ~/.assay/vulndb/.",
    no_args_is_help=True,
    add_completion=False,
)

NOT_AN_ID = "not a CVE, GHSA, OSV, MAL or CWE id"


def _now() -> datetime:
    return datetime.now(UTC)


def _config() -> IntelConfig | None:
    try:
        return load_global().intel
    except UsageError:
        return None


def _max_age() -> int:
    cfg = _config()
    return cfg.max_age_days if cfg else 7


def _run_ids(arg: str, repo: Path) -> list[str]:
    from assay.runs import read_document, resolve_run_arg

    if arg == "latest":
        latest = repo / ".assay" / "latest"
        path = latest / "findings.json" if latest.is_dir() else latest
        if not path.is_file():
            raise UsageError(f"no latest run under {repo}")
    else:
        path = resolve_run_arg(arg, repo)
    return update.advisory_ids(read_document(path))


@intel_app.command("update")
def update_command(
    source: list[str] | None = typer.Option(
        None,
        "--source",
        help="kev, epss, cwe, osv, nvd, osv-db, capec or attack (repeatable; osv-db is the opt-in "
        "offline OSV database for the `osv` tool, `osv: {mode: offline}`; capec and attack are "
        "opt-in, about 4 MB and 49 MB, and with cwe build the ATT&CK map of `assay attack`). "
        "Default: kev, epss, cwe and osv (nvd only when intel.nvd is on or named here; "
        "ASSAY_NVD_API_KEY is optional).",
    ),
    ids_from: str | None = typer.Option(
        None,
        "--ids-from",
        help="A run id, run folder, findings.json or `latest`: fetch the OSV records of the "
        "advisory ids its sca, image and supply-chain findings hold (ids only are sent).",
    ),
    ecosystem: list[str] | None = typer.Option(
        None,
        "--ecosystem",
        help="With --source osv-db: an OSV ecosystem to download (repeatable). Default: the "
        "ecosystems in the inventories of ~/.assay/projects.",
    ),
    repo: Path = typer.Option(Path("."), "--repo", help="Repository for a run id or `latest`."),
    force: bool = typer.Option(False, "--force", help="Fetch OSV ids again even when cached."),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Fetch the public sources into the cache. Exit 0 when every source succeeded, 1 when one
    failed (its older copy stays), 2 for a bad flag, 3 when an osv-db download failed (the other
    ecosystems still finish)."""
    cfg = _config()
    chosen = list(source or update.DEFAULT_SOURCES)
    if not source and cfg and cfg.nvd:
        chosen.append("nvd")
    bad = [s for s in chosen if s not in update.SOURCES]
    if bad:
        print(
            f"assay: error: unknown --source {bad[0]!r}; "
            "use kev, epss, cwe, osv, nvd, osv-db, capec or attack",
            file=sys.stderr,
        )
        raise typer.Exit(EXIT_USAGE)
    from assay.osvscan.offline import DUMPABLE

    unknown = [e for e in ecosystem or [] if e not in DUMPABLE]
    if unknown:
        print(
            f"assay: error: unknown --ecosystem {unknown[0]!r}; use {', '.join(DUMPABLE)}",
            file=sys.stderr,
        )
        raise typer.Exit(EXIT_USAGE)
    default_ecosystems: list[str] = []
    if "osv-db" in chosen and not ecosystem:
        from assay.cli_projects import registered_ecosystems

        default_ecosystems = registered_ecosystems()
        if not default_ecosystems:
            print(
                "osv-db: no ecosystem to download; pass --ecosystem or scan a project first",
                file=sys.stderr,
            )
            raise typer.Exit(EXIT_USAGE)
    ids: list[str] = []
    try:
        if ids_from is not None:
            ids = _run_ids(ids_from, repo)
    except UsageError as exc:
        print(f"assay: error: {exc}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE) from exc
    result = update.update(
        Store(),
        update.default_http(),
        _now(),
        chosen,
        ids=ids,
        force=force,
        max_age_days=_max_age(),
        nvd_key=os.environ.get(nvd.KEY_ENV) or None,
        ecosystems=list(ecosystem or []) or default_ecosystems,
    )
    if as_json:
        typer.echo(json.dumps({"ok": result.ok, "lines": result.lines, "errors": result.failures}))
    else:
        for line in result.lines:
            typer.echo(line)
    for line in [*result.notes, *result.failures]:
        print(line, file=sys.stderr)
    if any(x.startswith("intel: osv-db:") for x in result.failures):
        raise typer.Exit(3)  # a download failed (the others finished)
    raise typer.Exit(0 if result.ok else 1)


@intel_app.command("status")
def status_command(as_json: bool = typer.Option(False, "--json", help="Print JSON.")) -> None:
    """One line per source: state, date, age, size and hash; the cached record counts."""
    store = Store()
    today, max_age = _now().date(), _max_age()
    names = [
        "kev",
        "epss",
        "cwe",
        *[n for n in store.manifest()["sources"] if n not in ("kev", "epss", "cwe")],
    ]
    rows = []
    for name in names:
        if name not in SOURCE_FILES:
            continue
        entry = store.entry(name) or {}
        fetched = store.fetched(name)
        rows.append(
            {
                "name": name,
                "state": store.state(name, today, max_age),
                "fetched": fetched.isoformat() if fetched else None,
                "age_days": (today - fetched).days if fetched else None,
                "bytes": entry.get("bytes"),
                "sha256": str(entry.get("sha256", ""))[:12] or None,
            }
        )
    records = {"osv": store.record_count("osv"), "nvd": store.record_count("nvd")}
    for line in store.warnings:
        print(line, file=sys.stderr)
    if as_json:
        typer.echo(
            json.dumps({"dir": str(store.root), "sources": rows, "records": records}, indent=2)
        )
    elif store.empty():
        typer.echo("no vulnerability data: run assay intel update")
    else:
        for row in rows:
            age = f"{row['age_days']}d" if row["age_days"] is not None else "-"
            typer.echo(
                f"{row['name']:<6}{row['state']:<9}{row['fetched'] or '-':<12}age {age:<5}"
                f"{row['bytes'] or 0} bytes  sha256 {row['sha256'] or '-'}"
            )
        typer.echo(f"osv records {records['osv']}, nvd records {records['nvd']}")
    raise typer.Exit(0)


@intel_app.command("show")
def show_command(
    advisory_id: str = typer.Argument(..., metavar="ID", help="A CVE, GHSA, MAL, OSV or CWE id."),
    as_json: bool = typer.Option(False, "--json", help="Print the block as JSON."),
) -> None:
    """Print what the cache holds for one id, with no network. Exit 0 found, 1 valid and not
    cached, 2 not a recognised id."""
    valid = normalize(advisory_id)
    if valid is None:
        print(f"assay: error: {NOT_AN_ID}", file=sys.stderr)
        raise typer.Exit(EXIT_USAGE)
    store = Store()
    today = _now().date()
    block = None
    try:
        data = load_data(store, [[valid]], today, _max_age())
        if kind_of(valid) == "cwe":
            block = resolve.build_cwe([valid], data)
            if block is not None and not block["cwe_names"]:
                block = None  # the list is not cached (or has no such weakness)
        else:
            block = resolve.build({"kind": "sca", "location": {}}, [valid], data)
    except (ValueError, TypeError, KeyError, AttributeError, RuntimeError, RecursionError) as exc:
        store.warn(f"intel: {valid}: cached data could not be read ({type(exc).__name__})")
    for line in store.warnings:
        print(line, file=sys.stderr)
    if block is None or block["status"] == "not_found":
        if as_json:
            typer.echo(json.dumps({"id": valid, "status": "not_found", "links": links_for(valid)}))
        else:
            typer.echo(f"{valid}  not cached: run assay intel update")
        raise typer.Exit(1)
    if as_json:
        typer.echo(json.dumps({"id": valid, **block}, indent=2))
    else:
        for line in _render(block):
            typer.echo(line)
    raise typer.Exit(0)


def _render(block: dict) -> list[str]:
    lines = [f"{block['canonical']}  status {block['status']}  as of {block['as_of']}"]
    if block.get("summary"):
        lines.append(f"summary: {block['summary']}")
    if block["aliases"]:
        lines.append("aliases: " + ", ".join(block["aliases"]))
    lines += [f"link: {link['url']}" for link in block["links"]]
    for entry in block["cvss"]:
        score = entry["score"] if entry["score"] is not None else "n/a"
        lines.append(
            f"cvss: {score} {entry['severity'] or ''} {entry['vector']}".replace("  ", " ")
        )
    kev = block["kev"]
    if kev:
        lines.append(
            f"kev: listed, added {kev['added']}, due {kev['due']}, ransomware {kev['ransomware']}"
        )
    else:
        lines.append("kev: not listed")
    if block["epss"]:
        e = block["epss"]
        lines.append(f"epss: {e['score']} (percentile {e['percentile']}) on {e['date']}")
    for fix in block["fixed_in"]:
        lines.append(f"fixed in: {fix['ecosystem']} {fix['package']} {', '.join(fix['versions'])}")
    lines.append(
        "sources: "
        + ", ".join(f"{s['name']} {s['fetched']} {s['sha256']}" for s in block["sources"])
    )
    return lines
