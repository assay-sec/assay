"""The MITRE CWE list (criteria 33-35): unzip with caps, parse `Weakness` names without a DTD.

The parser is expat with the doctype and entity handlers set to refuse, so no entity (internal or
external) and no document type is ever expanded or fetched. Pure: bytes in, names out."""

from __future__ import annotations

import io
import zipfile
from xml.parsers import expat

MIB = 1024 * 1024
ZIP_CAP = 16 * MIB
XML_CAP = 64 * MIB
MAX_NAME = 500


class CweError(ValueError):
    """The archive or the XML is not what the CWE download is; the message is one line."""


def unzip(data: bytes) -> bytes:
    """The single XML entry of the CWE zip. Refuses a bad zip, more or fewer than one entry, a
    path that is not a plain file name, and an entry over 64 MiB unzipped (read bounded, so a
    bomb never expands past the cap)."""
    if len(data) > ZIP_CAP:
        raise CweError("zip over the 16 MiB size cap")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != 1:
                raise CweError(f"zip holds {len(entries)} entries, expected 1")
            info = entries[0]
            name = info.filename
            if (
                info.is_dir()
                or not name
                or name != name.replace("\\", "/").split("/")[-1]
                or name in (".", "..")
                or name.startswith(".")
                or not name.endswith(".xml")
            ):
                raise CweError("zip entry is not a plain file name")
            if info.file_size > XML_CAP:
                raise CweError("zip entry over the 64 MiB unzipped cap")
            with archive.open(info) as handle:
                body = handle.read(XML_CAP + 1)
    except zipfile.BadZipFile as exc:
        raise CweError("answer is not a zip file") from exc
    except (OSError, RuntimeError, EOFError) as exc:
        raise CweError("zip cannot be read") from exc
    if len(body) > XML_CAP:
        raise CweError("zip entry over the 64 MiB unzipped cap")
    return body


def _refuse(*_args: object) -> None:
    raise CweError("document has a DTD or an entity declaration")


def parse(xml: bytes) -> tuple[dict[str, str], str]:
    """`({"CWE-79": name, ...}, list version)`; CweError for a DTD, an entity, a malformed
    document, no weakness at all or no list version."""
    names: dict[str, str] = {}
    version: list[str] = []

    def start(tag: str, attrs: dict[str, str]) -> None:
        if tag == "Weakness_Catalog" and attrs.get("Version"):
            version.append(attrs["Version"][:20])
        elif tag == "Weakness":
            number, name = attrs.get("ID", ""), attrs.get("Name", "")
            if number.isascii() and number.isdigit() and 0 < int(number) < 10**6 and name:
                names[f"CWE-{int(number)}"] = name[:MAX_NAME]

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _refuse
    parser.EntityDeclHandler = _refuse
    parser.StartElementHandler = start
    try:
        for offset in range(0, len(xml), MIB):
            parser.Parse(xml[offset : offset + MIB], False)
        parser.Parse(b"", True)
    except expat.ExpatError as exc:
        raise CweError(f"document is not valid XML: {expat.ErrorString(exc.code)}") from exc
    if not names:
        raise CweError("document has no weaknesses")
    if not version:
        raise CweError("document has no list version")
    return names, version[0]
