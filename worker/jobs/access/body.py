"""Compares answers without keeping them: whether a body is data worth comparing (not a script,
a style sheet, an image, or an empty list), whether two bodies are the same answer (equal once
JSON key order and white space are set aside, or almost word for word equal for a long page whose
only difference is a token that changes per request), and a fingerprint that can't be turned
back into the body (a salted hash; the salt lives only for the run).
Uses: the standard library. Used by: worker.jobs.access (record, replay, verdict).
"""

import hashlib
import json
import re
from collections import Counter

ASSET_TYPES = ("javascript", "css", "image/", "font", "audio/", "video/", "wasm", "ecmascript")
ASSET_ENDINGS: tuple[str, ...] = (
    *(".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"),
    *(".ico", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3"),
)
MIN_BYTES = 20  # "[]", "{}", "null", "ok": nothing to compare
MIN_WORDS = 60  # below this only an exact match counts
NEARLY = 0.98
MAX_COMPARE = 400_000
_SPACE = re.compile(rb"\s+")
_WORD = re.compile(rb"[\w@.-]+")


def is_data(content_type: str, path: str, body: bytes) -> bool:
    """An answer that could hold someone's data: a page, JSON, text, XML, CSV, a PDF."""
    kind = content_type.lower()
    if any(a in kind for a in ASSET_TYPES) or path.lower().endswith(ASSET_ENDINGS):
        return False
    return len(canonical(body, content_type)) >= MIN_BYTES


def canonical(body: bytes, content_type: str = "") -> bytes:
    """The body with what doesn't matter taken out: JSON with sorted keys, text with single
    spaces."""
    head = body.lstrip()[:1]
    if "json" in content_type.lower() or head in (b"{", b"["):
        try:
            return json.dumps(json.loads(body), sort_keys=True, separators=(",", ":")).encode()
        except (ValueError, RecursionError):
            pass
    return _SPACE.sub(b" ", body).strip()


def same(a: bytes, b: bytes, content_type: str = "") -> bool:
    """Is b the same answer as a?"""
    ca, cb = canonical(a, content_type), canonical(b, content_type)
    if ca == cb:
        return True
    wa, wb = Counter(_WORD.findall(ca[:MAX_COMPARE])), Counter(_WORD.findall(cb[:MAX_COMPARE]))
    total = max(sum(wa.values()), sum(wb.values()))
    if total < MIN_WORDS:
        return False
    return sum((wa & wb).values()) / total >= NEARLY


def fingerprint(salt: bytes, body: bytes, content_type: str = "") -> str:
    """A salted hash of the canonical body: equal answers of one run share it, and nothing
    stored leads back to the body."""
    return hashlib.sha256(salt + canonical(body, content_type)).hexdigest()[:32]
