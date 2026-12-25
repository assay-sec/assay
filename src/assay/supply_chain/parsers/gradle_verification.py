"""Gradle's `gradle/verification-metadata.xml`: the sha256 the project recorded per artifact.

Format checked against Gradle's own file (https://github.com/gradle/gradle/blob/master/gradle/
verification-metadata.xml, schema `https://schema.gradle.org/dependency-verification`)::

    <components>
      <component group="antlr" name="antlr" version="2.7.7">
        <artifact name="antlr-2.7.7.jar"><sha256 value="..." origin="Verified"/></artifact>

Only the `-sources.jar` artifact is useful here: that is the file Assay downloads. Most projects
record the compiled jar only, so most sources jars stay `unverified`."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from assay.supply_chain.model import Unreadable

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_sources_hashes(text: str) -> dict[tuple[str, str, str], str]:
    """`{(group, name, version): sha256 of <name>-<version>-sources.jar}`; DOCTYPE and ENTITY are
    refused (`Unreadable`), so no entity can expand."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise Unreadable("DOCTYPE or ENTITY declarations are refused")
    try:
        root = ET.fromstring(text)  # noqa: S314 (DOCTYPE and ENTITY refused above)
    except ET.ParseError as exc:
        raise Unreadable(f"not valid XML: {exc}") from exc
    out: dict[tuple[str, str, str], str] = {}
    for comp in root.iter():
        if _local(comp.tag) != "component":
            continue
        group, name, version = (comp.get(k) for k in ("group", "name", "version"))
        if not (group and name and version):
            continue
        want = f"{name}-{version}-sources.jar"
        for art in comp:
            if _local(art.tag) != "artifact" or art.get("name") != want:
                continue
            for h in art:
                value = (h.get("value") or "").strip()
                if _local(h.tag) == "sha256" and _HEX64.match(value):
                    out[(group, name, version)] = value.lower()
    return out
