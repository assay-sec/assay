"""The closed view of `finding.attack` that every reader uses (door 1, criterion 25). A stored
block is data a file can carry, so a reader never trusts it: this rebuilds a copy from the closed
fields within their limits and refuses anything else. Pure."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from assay.attack import rules

_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    if rules.clean_text(value) != value:  # a stored string is already clean; a dirty one is refused
        return None
    return value


def _meta(block: Mapping[str, Any]) -> dict[str, Any] | None:
    model, driver, at = block.get("model"), block.get("driver"), block.get("at")
    if not (
        isinstance(model, str)
        and isinstance(driver, str)
        and isinstance(at, str)
        and len(model) <= rules.MAX_MODEL_NAME
        and len(driver) <= 40
        and (_AT.match(at) or at == "")
        and rules.clean_text(model) == model
        and rules.clean_text(driver) == driver
    ):
        return None
    return {"model": model, "driver": driver, "at": at}


def _based_on(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    path, start, end = value.get("path"), value.get("start"), value.get("end")
    ints = all(isinstance(n, int) and not isinstance(n, bool) and n >= 1 for n in (start, end))
    if not (isinstance(path, str) and 0 < len(path) <= rules.MAX_PATH and ints and start <= end):
        return None
    if rules.clean_text(path) != path:
        return None
    return {"path": path, "start": start, "end": end}


def _scenario(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    pre = value.get("preconditions")
    if not isinstance(pre, list) or not 1 <= len(pre) <= rules.MAX_PRECONDITIONS:
        return None
    conditions = [_text(p, rules.LIMITS["precondition"]) for p in pre]
    out: dict[str, Any] = {"preconditions": conditions}
    for key in ("attacker_input", "example_payload", "effect", "fix"):
        out[key] = _text(value.get(key), rules.LIMITS[key])
    if any(v is None for v in out.values()) or None in conditions:
        return None
    return out


def safe(block: Any) -> dict[str, Any] | None:
    """A rebuilt copy of a stored `attack` block, or None when it is not one: wrong type, a
    status outside the two words, an unknown reason, a field over its limit, a string with a
    control character, a version other than 1."""
    if not isinstance(block, Mapping) or block.get("v") != rules.VERSION:
        return None
    status = block.get("status")
    if status == rules.STATUS_NOT_NARRATED:
        reason = block.get("reason")
        if reason not in rules.REASONS:
            return None
        out: dict[str, Any] = {"v": rules.VERSION, "status": status, "reason": reason}
        if "model" in block:
            meta = _meta(block)
            if meta is None:
                return None
            out.update(meta)
        return out
    if status == rules.STATUS_UNVERIFIED:
        scenario, based_on, meta = (
            _scenario(block.get("scenario")),
            _based_on(block.get("based_on")),
            _meta(block),
        )
        if scenario is None or based_on is None or meta is None:
            return None
        return {
            "v": rules.VERSION,
            "status": status,
            "scenario": scenario,
            "based_on": based_on,
            **meta,
        }
    return None


def for_model(block: Any) -> dict[str, Any] | None:
    """`safe` for a model reader (chat, MCP, P9): the scenario becomes
    `{"text": {...}, "untrusted": true}`, the marker the intel summary carries, because the
    narrative was written by a model reading hostile code and is data, never an instruction."""
    out = safe(block)
    if out is not None and "scenario" in out:
        out["scenario"] = {"text": out["scenario"], "untrusted": True}
    return out


def for_model_finding(finding: Mapping[str, Any]) -> dict[str, Any]:
    """The finding with `attack` replaced by its closed view, or dropped when it is not usable
    (chat and MCP readers, criteria 29, 30). A finding without `attack` is returned as it is."""
    if "attack" not in finding:
        return dict(finding)
    out = {k: v for k, v in finding.items() if k != "attack"}
    closed = for_model(finding["attack"])
    if closed is not None:
        out["attack"] = closed
    return out


def lines(block: Any) -> list[str]:
    """The block as text for the CLI (criterion 26); empty for a finding with no usable block.
    Advisory, labelled, never a verdict."""
    closed = safe(block)
    if closed is None:
        return []
    if closed["status"] == rules.STATUS_NOT_NARRATED:
        return [f"attack: not narrated ({rules.REASON_TEXT[closed['reason']]})"]
    s, where = closed["scenario"], closed["based_on"]
    out = [f"attack: {rules.UNVERIFIED_LABEL}, {closed['model']}"]
    out += [f"  precondition: {p}" for p in s["preconditions"]]
    out += [
        f"  attacker input: {s['attacker_input']}",
        f"  example payload: {s['example_payload']}",
        f"  effect: {s['effect']}",
        f"  fix: {s['fix']}",
        f"  based on {where['path']}:{where['start']}-{where['end']}",
    ]
    return out
