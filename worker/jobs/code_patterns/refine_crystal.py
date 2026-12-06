"""Drops an Opengrep Crystal XSS hit (sf-cr-xss) on a statement that is not the answer a Kemal
route sends: the rule takes the last value of a route's block for the answer, but Opengrep's
"... $LAST" also lets an earlier statement stand in for it. A hit is kept when its line itself
shows HTML (a tag, a heredoc, response.print, raw), or when the next line of code closes the block
or a branch of it (end, else, elsif, when, rescue, ensure): then the value is what is sent.
Uses: re, .tools (Hit). Used by: .refine.
"""

import re
from pathlib import Path

from worker.jobs.code_patterns.tools import Hit

_HTML = re.compile(r"<[a-zA-Z!/]|<<[-~]?['\"]?[A-Z]|\bprint\b|\bputs\b|<<\s|\braw\b")
_CLOSES = re.compile(r"^\s*(?:end|else|elsif|when|in|rescue|ensure)\b")
_BLANK = re.compile(r"^\s*(?:#.*)?$")


def not_answer(root: Path, hit: Hit, texts: dict[str, list[str]]) -> bool:
    """The hit is a Crystal XSS hit on a statement that a later one in its block follows."""
    if hit.rule != "sf-cr-xss" or not hit.line:
        return False
    if hit.file not in texts:
        try:
            texts[hit.file] = (
                (root / hit.file).read_text(encoding="utf-8", errors="replace").split("\n")
            )
        except OSError:
            texts[hit.file] = []
    lines = texts[hit.file]
    if not 0 < hit.line <= len(lines) or _HTML.search(lines[hit.line - 1]):
        return False
    for after in lines[hit.line :]:
        if _BLANK.match(after):
            continue
        return not _CLOSES.match(after)
    return False
