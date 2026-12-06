"""Android's compiled XML and resource table, read with androguard (Apache-2.0): only its two
parsers, on bytes already unpacked under the upload limits. androguard's APK class is not used:
it loads the whole file into memory and opens the archive itself.

parse() turns a compiled XML file (the manifest, a network security config) into an element
tree; as_text() into XML text for the readable tree. Resources answers what a reference like
@7F14000A points at (a string, or a file inside the build). Anything androguard can't read is
None here, never an error: the build check then says that part wasn't read.

Uses: androguard.core.axml, lxml (through it), loguru (silenced). Used by: worker.jobs.build
(manifest, apk).
"""

import re
from pathlib import Path
from typing import Any

ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_XML_BYTES = 8 * 1024 * 1024
MAX_TABLE_BYTES = 24 * 1024 * 1024
_REF = re.compile(r"^@([0-9A-Fa-f]{8})$")


def _parsers() -> tuple[Any, Any]:
    """androguard's two parsers. Imported on first use: the import alone takes about 30 MB,
    which only a build check should pay. Its own debug log is turned off (it prints file
    contents)."""
    from loguru import logger

    logger.disable("androguard")
    from androguard.core.axml import ARSCParser, AXMLPrinter

    return AXMLPrinter, ARSCParser


def parse(raw: bytes) -> Any | None:
    """The root element of a compiled XML file, or None when it can't be read."""
    if not raw or len(raw) > MAX_XML_BYTES:
        return None
    printer, _ = _parsers()
    try:
        doc = printer(raw)
        return doc.get_xml_obj() if doc.is_valid() else None
    except Exception:  # noqa: BLE001 (a hostile file may break the parser any way it likes)
        return None


def as_text(raw: bytes) -> str | None:
    """A compiled XML file as XML text, or None when it can't be read."""
    if not raw or len(raw) > MAX_XML_BYTES:
        return None
    printer, _ = _parsers()
    try:
        doc = printer(raw)
        return bytes(doc.get_xml()).decode("utf-8", "replace") if doc.is_valid() else None
    except Exception:  # noqa: BLE001
        return None


def attr(el: Any, name: str) -> str | None:
    """An android: attribute's value as androguard prints it ("true", "@7F14000A", text)."""
    value = el.get(ANDROID + name)
    if value is None:
        value = el.get(name)
    return None if value is None else str(value)


class Resources:
    """The build's resource table, for looking up what a reference points at."""

    def __init__(self, path: Path | None) -> None:
        self.table: Any | None = None
        if path is None or not path.is_file() or path.stat().st_size > MAX_TABLE_BYTES:
            return
        _, table = _parsers()
        try:
            self.table = table(path.read_bytes())
        except Exception:  # noqa: BLE001
            self.table = None

    def resolve(self, value: str | None) -> str | None:
        """The text (or the file path) a "@7F14000A" reference stands for; the value itself
        when it isn't a reference; None when the reference can't be followed."""
        if value is None:
            return None
        ref = _REF.match(value)
        if ref is None:
            return None if value.startswith("@") else value
        if self.table is None:
            return None
        try:
            found = self.table.get_resolved_res_configs(int(ref.group(1), 16))
        except Exception:  # noqa: BLE001
            return None
        for _, resolved in found:
            if isinstance(resolved, str) and resolved:
                return resolved
        return None
