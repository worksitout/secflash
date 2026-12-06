"""Finds a value we already know (the test account's email) in an outgoing request: as typed,
URL-encoded, Base64 (at any offset inside a longer encoded text) and hashed with MD5, SHA-1 or
SHA-256 after trimming and lower-casing, as ad pixels do. Returns only how it was found.
The value and its hashes live in memory for the visit and are never stored.
Uses: the standard library. Used by: worker.jobs.data_map.analyse.
"""

import base64
import hashlib
from dataclasses import dataclass
from urllib.parse import unquote_plus

MIN_LENGTH = 6  # shorter values match by accident
# Strongest first: the form a flow reports when a value is found in more than one way.
FORMS = ("plain", "url_encoded", "base64", "sha256", "sha1", "md5")


def _base64_needles(value: bytes) -> set[str]:
    """The Base64 text of value at each of the three byte offsets it can sit at inside a longer
    encoded text, without the characters that depend on its neighbours."""
    out = set()
    for offset, lead in enumerate((0, 2, 3)):
        text = base64.b64encode(b"\0" * offset + value).decode()
        tail = {0: 0, 1: 3, 2: 2}[(offset + len(value)) % 3]
        core = text[lead : len(text) - tail]
        out.add(core)
        out.add(core.replace("+", "-").replace("/", "_"))  # the URL-safe alphabet
    return out


@dataclass(frozen=True)
class Known:
    """One known value and everything it may look like on the wire."""

    kind: str  # "email", "user_id"
    plain: str
    base64: frozenset[str]
    hashes: tuple[tuple[str, str], ...]  # (form, hex digest)

    @classmethod
    def of(cls, kind: str, value: str) -> "Known | None":
        value = value.strip()
        if len(value) < MIN_LENGTH:
            return None
        normal = value.lower().encode()
        return cls(
            kind=kind,
            plain=value.lower(),
            base64=frozenset(_base64_needles(value.encode()) | _base64_needles(normal)),
            hashes=tuple(
                (form, hashlib.new(form, normal).hexdigest()) for form in ("sha256", "sha1", "md5")
            ),
        )

    def found_in(self, text: str) -> str | None:
        """How the value shows up in text (one of FORMS), or None."""
        low = text.lower()
        if self.plain in low:
            return "plain"
        decoded = unquote_plus(text)
        if self.plain in decoded.lower():
            return "url_encoded"
        for form, digest in self.hashes:
            if digest in low:
                return form
        if any(n in text or n in decoded for n in self.base64):
            return "base64"
        return None


def known_values(values: dict[str, str | None]) -> list[Known]:
    """kind -> value, as the app's settings hold them; empty and too-short ones are left out."""
    out = [Known.of(kind, value) for kind, value in values.items() if value]
    return [k for k in out if k is not None]
