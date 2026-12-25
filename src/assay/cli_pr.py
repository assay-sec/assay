"""`assay pr-comment` (pr-feedback S2, AD-098): the markdown comment of a pull request from a run
and a baseline run. It never calls the network and never decides the gate. Exit 0, or 2 for an
unknown or unreadable run or baseline, a `--max-chars` out of range or an `--out` that cannot be
written."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import typer

from assay.comment_keys import (
    DEFAULT_MAX_CHARS,
    MAX_MAX_CHARS,
    MIN_MAX_CHARS,
    SECTIONS,
    check_commit,
)
from assay.comment_policy import effective, load_comment_config, load_repo_block
from assay.config import UsageError
from assay.gate import EXIT_USAGE
from assay.globalconfig import load_global
from assay.pr_comment import build, render
from assay.pr_diff import DiffError, DiffIndex, DiffTooLarge, from_git, read_file
from assay.pr_review import build_review, empty, skipped_line
from assay.runs import (
    default_run_id,
    load_baseline,
    read_document,
    resolve_run,
    resolve_run_arg,
)

REPO_HELP = "The repository whose .assay/ holds the runs (default: current directory)."


def _fail(message: str) -> typer.Exit:
    print(f"assay: error: {message}", file=sys.stderr)
    return typer.Exit(EXIT_USAGE)


def _write_all(files: list[tuple[Path, str]]) -> None:
    """Write every file through a sibling temp file and move them into place only when all of them
    were written: a failure leaves neither a partial file nor half of a pair."""
    temps: list[tuple[Path, Path]] = []
    try:
        for path, text in files:
            tmp = path.with_name(f".{path.name}.tmp")
            temps.append((tmp, path))
            tmp.write_text(text, encoding="utf-8")
        for tmp, path in temps:
            os.replace(tmp, path)
    except OSError as exc:
        for tmp, _ in temps:
            tmp.unlink(missing_ok=True)
        failed = temps[-1][1] if temps else files[0][0]
        raise UsageError(f"cannot write {failed}: {exc.strerror or exc}") from exc


def pr_comment_command(
    run: str | None = typer.Argument(
        None, help="A run id, run folder or findings.json (default: the latest run of --repo)."
    ),
    baseline: str | None = typer.Option(
        None, "--baseline", help="The run to compare with: id, run folder or findings.json."
    ),
    repo: Path = typer.Option(Path("."), "--repo", help=REPO_HELP),
    out: Path | None = typer.Option(None, "--out", help="Write the markdown (or JSON) here."),
    as_json: bool = typer.Option(False, "--json", help="Print the model, not markdown."),
    max_chars: int | None = typer.Option(
        None,
        "--max-chars",
        help=f"Longest comment, {MIN_MAX_CHARS} to {MAX_MAX_CHARS} (default {DEFAULT_MAX_CHARS}).",
    ),
    comment_config: Path | None = typer.Option(
        None,
        "--comment-config",
        help="A YAML file whose `comment:` block configures the comment (trusted: it beats "
        "~/.assay/config.yaml and the repository's assay.yaml).",
    ),
    mode: str | None = typer.Option(None, "--mode", help="always, on-failure or never."),
    title: str | None = typer.Option(None, "--title", help="Heading text, default Assay."),
    ident: str | None = typer.Option(
        None, "--id", help="Marker id, default assay (a second comment per PR needs its own)."
    ),
    min_severity: str | None = typer.Option(
        None, "--min-severity", help="Lowest severity in the lists (counts stay complete)."
    ),
    include: str | None = typer.Option(
        None, "--include", help=f"Comma list of sections: {', '.join(SECTIONS)}."
    ),
    only_new: bool | None = typer.Option(
        None, "--only-new/--all", help="Top risks over the new findings only, or over all."
    ),
    collapse_noise: bool | None = typer.Option(
        None, "--collapse-noise/--no-collapse-noise", help="Keep likely noise in its block."
    ),
    links: bool | None = typer.Option(
        None, "--links/--no-links", help="Write intel ids as links (default) or plain text."
    ),
    diff: Path | None = typer.Option(
        None, "--diff", help="A unified diff of the PR (git diff output) to place inline comments."
    ),
    base_ref: str | None = typer.Option(
        None,
        "--base",
        help="A git ref: read `git diff REF...HEAD` of --repo locally (never the GitHub API).",
    ),
    review_json: Path | None = typer.Option(
        None, "--review-json", help="Write the inline comments here (needs --diff or --base)."
    ),
    commit_id: str | None = typer.Option(
        None, "--commit-id", help="The PR head sha recorded in the review file."
    ),
    inline: bool | None = typer.Option(None, "--inline/--no-inline", help="Inline comments."),
    max_inline: int | None = typer.Option(None, "--max-inline", help="At most N (1 to 25)."),
    inline_min_severity: str | None = typer.Option(
        None, "--inline-min-severity", help="Lowest severity commented inline (default high)."
    ),
    inline_scope: str | None = typer.Option(
        None, "--inline-scope", help="added (default) or diff (added and context lines)."
    ),
    group_by_rule: bool | None = typer.Option(
        None, "--group-by-rule/--no-group-by-rule", help="One comment per rule and file."
    ),
) -> None:
    """The comment for a pull request: gate, new, fixed and unchanged findings against the
    baseline, top risks and coverage gaps, masked and cut to --max-chars. The first line is
    `<!-- assay-pr-comment -->`. Post it with your workflow; assay does not. Exit 0, or 2 for a
    usage error."""
    root = repo.resolve()
    try:
        repo_block = load_repo_block(root)
        policy = effective(
            {
                "mode": mode,
                "title": title,
                "id": ident,
                "max_chars": max_chars,
                "min_severity": min_severity,
                "include": None
                if include is None
                else [i.strip() for i in include.split(",") if i.strip()],
                "only_new": only_new,
                "collapse_noise": collapse_noise,
                "links": links,
                "inline": inline,
                "max_inline": max_inline,
                "inline_min_severity": inline_min_severity,
                "inline_scope": inline_scope,
                "group_by_rule": group_by_rule,
            },
            load_comment_config(comment_config) if comment_config is not None else None,
            load_global().comment,
            repo_block,
        )
        if commit_id is not None:
            try:
                check_commit(commit_id)
            except ValueError as exc:
                raise UsageError(f"--commit-id: {exc}") from exc
        if diff is not None and base_ref is not None:
            raise UsageError("--diff and --base cannot be used together")
        if review_json is not None and diff is None and base_ref is None:
            raise UsageError("--review-json needs --diff FILE or --base REF")
        if policy.mode == "never":
            print("comment mode is never: nothing written", file=sys.stderr)
            return
        index: DiffIndex | None = None
        skipped: str | None = None  # why no inline comment can be placed (the summary goes on)
        if diff is not None or base_ref is not None:
            try:
                index = read_file(diff) if diff is not None else from_git(root, str(base_ref))
            except DiffTooLarge as exc:
                skipped = str(exc)
                print(f"assay: warning: inline comments skipped: {skipped}", file=sys.stderr)
            except DiffError as exc:
                raise UsageError(str(exc)) from exc
        if run is None:
            newest = default_run_id(root)
            if newest is None:
                raise UsageError(f"no run in {root / '.assay' / 'runs'}")
            findings = resolve_run(root, newest)
            assert findings is not None
        else:
            findings = resolve_run_arg(run, root)
        base = load_baseline(baseline, root) if baseline is not None else None
        document = read_document(findings)
        passed = document.get("run", {}).get("exit_code") == 0
        quiet = policy.mode == "on-failure" and passed
        note = None if skipped is None else skipped_line(skipped)
        if index is not None and policy.inline and not quiet:
            review = build_review(document, base, index, policy, commit_id)
            inline_note = {"line": review["note"]}
        else:
            review = empty(policy, commit_id, note if policy.inline and not quiet else None)
            inline_note = {"line": note} if note and policy.inline and not quiet else None
        model = build(findings.parent.name, document, base, policy.max_chars, policy, inline_note)
        text = json.dumps(model, indent=2) if as_json else render(model)
        to_write: list[tuple[Path, str]] = []
        if out is not None:
            to_write.append((out, text + ("\n" if as_json else "")))
        if review_json is not None:
            to_write.append((review_json, json.dumps(review, indent=2) + "\n"))
        if to_write:
            _write_all(to_write)
    except UsageError as exc:
        raise _fail(str(exc)) from exc
    if out is None:
        typer.echo(text, nl=as_json)
