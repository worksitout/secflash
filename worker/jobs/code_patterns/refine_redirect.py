"""Drops an Opengrep redirect hit in Scala or Swift whose address is a path on the app's own site:
the text starts with "/" and its first segment is fixed text or a value the traced data never was
in, so the request part comes after it and cannot turn the address into another host
("//evil.example").
Uses: re, .tools (Hit). Used by: .refine.
"""

import re
from pathlib import Path

from worker.jobs.code_patterns.tools import Hit

_RULES = ("sf-scala-redirect", "sf-swift-redirect")
# Scala: redirect(s"/a/$x"), Redirect("/a"); Swift: .redirect(to: "/view/\(id)").
_CALL = re.compile(
    r"\b(?:Redirect|redirect|SeeOther|Found|TemporaryRedirect|PermanentRedirect|MovedPermanently)"
    r"\s*\(\s*(?:to\s*:\s*)?s?\"/(?P<seg>[^\"/?#]*)"
)
_SEGMENT_VALUE = re.compile(r"(?:\$\{?|\\\(\s*(?:try\s+)?)\s*([A-Za-z_]\w*)")
_INTERPOLATED = re.compile(r"\$|\\\(")
_BOUND = re.compile(
    r"\bva[lr]\s+([A-Za-z_]\w*)|\blet\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*=>"
    r"|\bcase\s*\(([^)]*)\)\s*=>|\(([\w\s,]+)\)\s*=>"
)
_REQUEST = {"request", "req", "params", "multiParams", "form", "body"}


def _bound(text: str) -> set[str]:
    """Names a line gives a value to (val x =, let x =, x =>, case (a, b) =>)."""
    out: set[str] = set()
    for m in _BOUND.finditer(text):
        for g in m.groups():
            if g:
                out.update(n for n in re.findall(r"[A-Za-z_]\w*", g) if n != "case")
    return out


def own_site(root: Path, hit: Hit, lines: dict[str, list[str]]) -> bool:
    """The hit is a redirect to a path on this site that the traced data cannot start."""
    if hit.rule not in _RULES or hit.flow is None or not hit.line:
        return False
    if hit.file not in lines:
        try:
            lines[hit.file] = (root / hit.file).read_text(encoding="utf-8").split("\n")
        except (OSError, UnicodeError):
            lines[hit.file] = []
    text = lines[hit.file]
    if not 0 < hit.line <= len(text):
        return False
    m = _CALL.search(text[hit.line - 1])
    before = text[hit.line - 2].rstrip() if hit.line > 1 else ""
    if m is None and before.endswith("("):  # redirect(\n  s"/..." on the next line
        m = _CALL.search(before[before.rfind(" ") + 1 :] + text[hit.line - 1].strip())
    if m is None:
        return False
    seg = m.group("seg")
    if not seg:
        return False  # "/" then the value straight away: "//host" is possible
    if not _INTERPOLATED.search(seg):
        return True  # a fixed first segment: "/issues/$id"
    first = _SEGMENT_VALUE.match(seg)
    if first is None:
        return False
    tainted = set(hit.flow.names) | _REQUEST
    for _kind, file, line in hit.flow.steps[:-1]:
        if file == hit.file and 0 < line <= len(text):
            tainted |= _bound(text[line - 1])
    return first.group(1) not in tainted
