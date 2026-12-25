"""Read an OpenAPI document for the DAST stage (openapi-dast, AD-314 to AD-316).

The document is input from the scanned repository (`run.openapi_file`) or from the started
container (`run.openapi`): both are untrusted. Pure: `load` takes bytes, applies the size cap, the
depth and alias guards of `assay.jsonguard` and refuses any `$ref` that leaves the document;
`body_targets` reduces it to request bodies of throwaway placeholders (`1`), never a value the
document declares and never a credential field."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import yaml

from assay import jsonguard

MAX_BYTES = 5 * 1024 * 1024
MAX_TARGETS = 50
MAX_REF_DEPTH = 16
BODY_METHODS = ("post", "put", "patch")
JSON_TYPE = "application/json"
FORM_TYPE = "application/x-www-form-urlencoded"
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$")  # AD-192: never a leading `-`
CREDENTIAL_FIELDS = frozenset(
    {"password", "passwd", "token", "secret", "api_key", "apikey", "authorization"}
)


def check_openapi_ref(value: str, base_url: str) -> str:
    """`run.openapi`: a path under, or a URL on the origin of, `base_url` (AD-314). Refuses
    `//host`, a backslash, control characters, `?`, `#`, userinfo and any other scheme, so a later
    `urljoin` cannot leave the origin. Returns the value or raises `ValueError`."""
    if not value or any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("openapi must not hold spaces, control characters or a backslash")
    if "?" in value or "#" in value:
        raise ValueError("openapi must not hold a query or a fragment")
    if value.startswith("//"):
        raise ValueError("openapi must not start with //")
    if value.startswith("/"):
        return value
    try:
        u, b = urlsplit(value), urlsplit(base_url)
        same = (u.scheme, u.hostname, u.port) == (b.scheme, b.hostname, b.port)
    except ValueError:
        same = False
    if not same or "@" in u.netloc:
        raise ValueError("openapi must be a path or a URL on the origin of base_url")
    return value


def check_openapi_file(value: str, root: Path | None = None) -> str:
    """`run.openapi_file`: a relative path inside the repository, no `..`. With `root` (read time)
    it must also be a regular file, not a symlink, and no part of it may be a symlink."""
    parts = value.replace("\\", "/").split("/")
    if (
        not value
        or value.startswith(("/", "~"))
        or ".." in parts
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError("must be a relative path inside the repository, without ..")
    if root is not None:
        cur = root
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError("openapi_file must not be or pass through a symlink")
        if not cur.is_file():
            raise ValueError("openapi_file must be a regular file")
    return value


class OpenApiError(ValueError):
    """The document cannot be used; the message is the reason in the run's notes."""


@dataclass(frozen=True)
class BodyTarget:
    url: str
    params: tuple[str, ...]  # one body field per target (AD-192)
    body: str  # the whole body with placeholders
    content_type: str


@dataclass(frozen=True)
class BodyTargets:
    """The targets and what was left out: every loss is a count and a note (never silent)."""

    targets: list[BodyTarget]
    credential_fields: int = 0  # fields left out for their name (nested ones included)
    unsafe_names: int = 0  # field names outside `[A-Za-z0-9_.-]` or starting with `-` (AD-192)
    over_cap: int = 0  # targets past MAX_TARGETS
    composed: int = 0  # bodies whose schema uses oneOf/anyOf (not expanded)
    templated_paths: int = 0  # body operations on a path with `{param}`
    other_media: int = 0  # request bodies in a media type other than JSON or a form
    form_data: int = 0  # Swagger 2 `in: formData` operations (not read)

    @property
    def notes(self) -> list[str]:
        out: list[str] = []
        if self.over_cap:
            out.append(f"openapi: {self.over_cap} body targets over the cap of {MAX_TARGETS}")
        if self.composed:
            out.append(f"openapi: {self.composed} bodies use oneOf/anyOf and were not tested")
        if self.templated_paths:
            out.append(f"openapi: {self.templated_paths} operations on {{param}} paths not tested")
        if self.other_media:
            out.append(
                f"openapi: {self.other_media} bodies in a media type other than JSON or a form"
                " not tested"
            )
        if self.form_data:
            out.append(f"openapi: {self.form_data} Swagger 2 formData operations not tested")
        if self.credential_fields:
            out.append(f"openapi: {self.credential_fields} credential-named fields left out")
        if self.unsafe_names:
            out.append(f"openapi: {self.unsafe_names} field names skipped (not a plain name)")
        return out


class _Stats:
    def __init__(self) -> None:
        self.credentials = 0
        self.unsafe = 0
        self.composed = 0


def load(blob: bytes) -> dict[str, Any]:
    if len(blob) > MAX_BYTES:
        raise OpenApiError(f"document is over {MAX_BYTES} bytes")
    try:
        doc = jsonguard.loads(blob) if blob.lstrip()[:1] in (b"{",) else jsonguard.yaml_load(blob)
    except (ValueError, yaml.YAMLError, RecursionError) as exc:
        raise OpenApiError(f"document unreadable: {type(exc).__name__}") from exc
    if not isinstance(doc, dict):
        raise OpenApiError("not an OpenAPI 3 or Swagger 2 document")
    version = str(doc.get("openapi") or "")
    if not (version.startswith("3.") or str(doc.get("swagger")) == "2.0"):
        raise OpenApiError("not an OpenAPI 3 or Swagger 2 document")
    _check_refs(doc)
    return doc


def _check_refs(node: Any) -> None:
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            ref = cur.get("$ref")
            if isinstance(ref, str) and not ref.startswith("#/"):
                raise OpenApiError(f"external $ref: {ref[:200]}")
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _resolve(doc: dict[str, Any], schema: Any) -> dict[str, Any]:
    for _ in range(MAX_REF_DEPTH):
        if not isinstance(schema, dict):
            return {}
        ref = schema.get("$ref")
        if not isinstance(ref, str):
            return schema
        cur: Any = doc
        for part in ref[2:].split("/"):
            cur = (
                cur.get(part.replace("~1", "/").replace("~0", "~"))
                if isinstance(cur, dict)
                else None
            )
        schema = cur
    return {}


def _placeholder(doc: dict[str, Any], schema: Any, stats: _Stats, depth: int = 0) -> Any:
    schema = _resolve(doc, schema)
    kind = schema.get("type")
    if kind in ("integer", "number"):
        return 1
    if kind == "boolean":
        return True
    if kind == "array" and depth < 4:
        return [_placeholder(doc, schema.get("items"), stats, depth + 1)]
    if (kind == "object" or "properties" in schema or "allOf" in schema) and depth < 4:
        return _object(doc, schema, stats, depth + 1)
    return "1"


def _properties(doc: dict[str, Any], schema: Any, stats: _Stats, depth: int = 0) -> dict[str, Any]:
    """The properties of a schema, `allOf` members merged; oneOf/anyOf is counted, not expanded."""
    schema = _resolve(doc, schema)
    props: dict[str, Any] = {}
    if isinstance(schema.get("oneOf"), list) or isinstance(schema.get("anyOf"), list):
        stats.composed += 1
    members = schema.get("allOf")
    if isinstance(members, list) and depth < MAX_REF_DEPTH:
        for member in members:
            props.update(_properties(doc, member, stats, depth + 1))
    own = schema.get("properties")
    if isinstance(own, dict):
        props.update(own)
    return props


def _object(doc: dict[str, Any], schema: dict[str, Any], stats: _Stats, depth: int = 0) -> dict:
    out: dict[str, Any] = {}
    for name, sub in _properties(doc, schema, stats).items():
        if not isinstance(name, str):
            continue
        if name.lower() in CREDENTIAL_FIELDS:
            stats.credentials += 1
            continue
        if not SAFE_NAME.match(name):
            stats.unsafe += 1
            continue
        out[name] = _placeholder(doc, sub, stats, depth)
    return out


def _under(url: str, base_url: str) -> bool:
    return url == base_url or url.startswith(base_url + "/")


def _body_schema(doc: dict[str, Any], op: dict[str, Any]) -> tuple[Any, str] | str | None:
    """`(schema, content type)` of an operation, `"other"` or `"formdata"` for a body that is not
    read, or None when it has no body."""
    content = (op.get("requestBody") or {}).get("content") if isinstance(op, dict) else None
    if isinstance(content, dict):
        for ctype in (JSON_TYPE, FORM_TYPE):
            media = content.get(ctype)
            if isinstance(media, dict):
                return media.get("schema"), ctype
        return "other" if content else None
    params = op.get("parameters") if isinstance(op, dict) else None  # Swagger 2
    for param in params if isinstance(params, list) else []:
        if isinstance(param, dict) and param.get("in") == "body":
            consumes = op.get("consumes") or doc.get("consumes") or [JSON_TYPE]
            if JSON_TYPE in consumes:
                return param.get("schema"), JSON_TYPE
            if FORM_TYPE in consumes:
                return param.get("schema"), FORM_TYPE
            return "other"
    if any(isinstance(q, dict) and q.get("in") == "formData" for q in (params or [])):
        return "formdata"
    return None


def body_targets(doc: dict[str, Any], base_url: str) -> BodyTargets:
    base = base_url.rstrip("/")
    targets: list[BodyTarget] = []
    stats = _Stats()
    over_cap = templated = other = form_data = 0
    paths = doc.get("paths")
    for path in sorted(p for p in (paths if isinstance(paths, dict) else {}) if isinstance(p, str)):
        item = paths[path]
        if not isinstance(item, dict):
            continue
        url = base + (path if path.startswith("/") else "/" + path)
        for method in BODY_METHODS:
            op = item.get(method)
            found = _body_schema(doc, op) if isinstance(op, dict) else None
            if found is None:
                continue
            if "{" in path:
                templated += 1
                continue
            if not _under(url, base):
                continue
            if found == "other":
                other += 1
                continue
            if found == "formdata":
                form_data += 1
                continue
            schema, ctype = found
            fields = _object(doc, _resolve(doc, schema), stats)
            if not fields:
                continue
            if ctype == JSON_TYPE:
                body, names = json.dumps(fields), list(fields)
            else:  # a form carries scalars only
                flat = {k: v for k, v in fields.items() if not isinstance(v, (list, dict))}
                body, names = urlencode(flat), list(flat)
            for name in names:
                if len(targets) < MAX_TARGETS:
                    targets.append(BodyTarget(url, (name,), body, ctype))
                else:
                    over_cap += 1
    return BodyTargets(
        targets,
        credential_fields=stats.credentials,
        unsafe_names=stats.unsafe,
        over_cap=over_cap,
        composed=stats.composed,
        templated_paths=templated,
        other_media=other,
        form_data=form_data,
    )
