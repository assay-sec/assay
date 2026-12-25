"""The `evidence` object as text for `assay finding` (finding-evidence criterion 8): the Proof,
Exchanges, PoC and Replay log sections. Pure; the caller cleans control characters."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

NOT_RECORDED = "not recorded in this run"
NO_TASK = "no task recorded for this finding id"
CLI_STEPS = 10


def _indent(text: str, pad: str = "    ") -> list[str]:
    return [pad + line for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _size(body: Mapping[str, Any]) -> str:
    length = body.get("len")
    if not isinstance(length, int):
        return "size unknown"
    if body.get("truncated"):
        return f"{len(body.get('head') or '')} of {length} bytes recorded"
    return f"{length} bytes, complete"


def _exchange_lines(e: Mapping[str, Any], matches: list[Mapping[str, Any]]) -> list[str]:
    body = e["resp_body"]
    query = e.get("query") or ""
    decoded = e.get("query_decoded") or ""
    target = f"{e.get('method')} {e.get('path')}" + (f"?{query}" if query else "")
    lines = [f"  [{e['role']}] {target} -> {e.get('status')}"]
    if decoded and decoded != query:
        lines.append(f"    query as typed: {decoded}")
    if e.get("req_has_credentials"):
        lines.append("    request carried credentials (values are never recorded)")
    if e.get("req_body_head"):
        lines.append("    request body:")
        lines += _indent(e["req_body_head"], "      ")
    headers = e.get("resp_headers") or {}
    for key, value in headers.items():
        lines.append(f"    {key}: {value}")
    lines.append(f"    response body ({_size(body)}, state {body.get('state')}):")
    if body.get("head"):
        lines += _indent(body["head"], "      ")
    if body.get("cut"):
        lines.append("      ... cut here; --full shows up to what was recorded")
    for m in matches:
        lines.append(f"    signature at {m['start']}-{m['end']}: {m['excerpt']}")
    return lines


def proof_lines(proof: Mapping[str, Any]) -> list[str]:
    lines = ["proof:"]
    runs, passed = proof.get("runs"), proof.get("passed")
    head = f"  verdict: {proof.get('verdict') or NOT_RECORDED}"
    if runs is not None:
        head += f", {passed}/{runs} runs"
    lines.append(head)
    oracle = proof.get("oracle") or {}
    lines.append(f"  oracle: {oracle.get('check') or '-'} -> {oracle.get('result') or '-'}")
    control = proof.get("control")
    lines.append(f"  control: {(control or {}).get('summary') or NOT_RECORDED}")
    twin = proof.get("twin")
    if not twin:
        lines.append(f"  twin: {NOT_RECORDED}")
    elif twin.get("skipped"):
        lines.append(f"  twin: not run ({twin['skipped']})")
    else:
        sig = twin.get("signature")
        mark = {"absent": ", signature absent", "present": ", signature present"}.get(sig, "")
        lines.append(f"  twin: {twin.get('summary') or NOT_RECORDED}{mark}")
    quotes = proof.get("quotes") or {}
    bad = [q for q in quotes.get("items") or [] if q.get("state") == "not_found"]
    if bad:
        lines.append("  model's account (not verified); quotes not found in the recording:")
        lines += [f"    {q.get('method')} {q.get('path')}" for q in bad]
    exchanges = proof.get("exchanges") or []
    lines.append("exchanges:" if exchanges else f"exchanges: {NOT_RECORDED}")
    matches = oracle.get("matches") or []
    for e in exchanges:
        mine = [m for m in matches if m.get("exchange") == e["role"]]
        lines += _exchange_lines(e, mine)
    for key, title in (("poc", "poc"), ("replay_log", "replay log")):
        part = proof.get(key)
        if not part:
            lines.append(f"{title}: {NOT_RECORDED}")
            continue
        lines.append(f"{title} ({part['path']}):" + (" cut" if part.get("truncated") else ""))
        lines += _indent(part["content"].rstrip("\n"), "  ")
    return lines


def tool_lines(tool: Mapping[str, Any]) -> list[str]:
    """What the DAST tool kept for the finding (Nuclei, ZAP, sqlmap, dalfox)."""
    name = tool.get("name")
    lines = [f"{name} detail:"]
    if tool.get("matched_lines"):
        lines.append(f"  matched lines: {tool['matched_lines']}")
    if not tool.get("matched"):
        lines.append(f"  the raw file of {name} holds no record for this finding")
        if tool.get("stored_evidence"):
            lines.append(f"  stored text: {tool['stored_evidence']}")
        return lines
    skip = {"name", "matched", "poc", "request", "response", "techniques", "references"}
    skip |= {"matched_lines", "metavariables", "verified"}
    if "verified" in tool:  # a secret: the tool's own field, never inferred from the state
        word = {True: "verified", False: "not verified"}.get(tool["verified"], "not recorded")
        lines.append(f"  verification: {word}")
    for key, value in tool.items():
        if key not in skip and value not in (None, ""):
            lines.append(f"  {key}: {value}")
    for key, value in (tool.get("metavariables") or {}).items():
        lines.append(f"  {key} = {value}")
    for tech in tool.get("techniques") or []:
        lines.append(f"  technique {tech['type']}: {tech['payload']}")
    for url in tool.get("references") or []:
        lines.append(f"  reference: {url}")
    for key in ("request", "response"):
        part = tool.get(key)
        if part:
            lines.append(f"  {key} ({part.get('len')} characters):")
            lines += _indent(part["head"], "    ")
            if part.get("cut"):
                lines.append("    ... cut here; --full shows up to what was recorded")
    poc = tool.get("poc")
    if poc:
        lines.append(f"  poc ({poc['path']}):")
        lines += _indent(poc["content"].rstrip("\n"), "    ")
    return lines


def flow_lines(flow: list[Mapping[str, Any]]) -> list[str]:
    lines = ["data flow:"]
    for n, step in enumerate(flow, 1):
        lines.append(f"  {n}. {step.get('path')}:{step.get('line')}  {step.get('message') or ''}")
    return lines


def trajectory_lines(trajectory: Mapping[str, Any], full: bool) -> list[str]:
    """How it was found, apart from the proof: the last 10 steps, or every step with `full`."""
    lines = ["how it was found (model's steps; not proof):"]
    if not trajectory.get("task"):
        reason = trajectory.get("reason")
        lines.append(f"  {NOT_RECORDED}" if reason == "not_recorded" else f"  {NO_TASK}")
        return lines
    lines.append(f"  task {trajectory['task']}: {trajectory.get('hypothesis') or '-'}")
    steps = trajectory.get("steps") or []
    shown = steps if full else steps[-CLI_STEPS:]
    total = max(trajectory.get("total") or 0, len(steps))
    if len(shown) < total:
        lines.append(f"  ... {total - len(shown)} earlier steps; --full prints every step")
    for step in shown:
        head = f"  step {step['n']}"
        if step.get("exit_code") is not None:
            head += f", exit {step['exit_code']}"
        if step.get("duration_s") is not None:
            head += f", {step['duration_s']}s"
        lines.append(head + ("  (cut)" if step.get("truncated") else ""))
        if step.get("reasoning"):
            lines.append("    model: " + step["reasoning"].replace("\n", "\n      "))
        if step.get("command"):
            lines += [f"    $ {step['command']}".replace("\n", "\n      ")]
        for key in ("stdout", "stderr"):
            if step.get(key):
                lines.append(f"    {key}:")
                lines += _indent(step[key].rstrip("\n"), "      ")
    return lines


def evidence_lines(evidence: Mapping[str, Any] | None, full: bool = False) -> list[str]:
    if not evidence:
        return []
    lines: list[str] = []
    if evidence.get("proof"):
        lines += proof_lines(evidence["proof"])
    if evidence.get("tool"):
        lines += tool_lines(evidence["tool"])
    if evidence.get("flow"):
        lines += flow_lines(evidence["flow"])
    if evidence.get("trajectory"):
        lines += trajectory_lines(evidence["trajectory"], full)
    return lines
