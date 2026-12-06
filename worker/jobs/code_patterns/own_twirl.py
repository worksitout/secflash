"""SecFlash's own line rule for Play's Twirl views (.scala.html): request data printed with
Html(...) or HtmlFormat.raw(...), which skip Twirl's escaping. The request is read in the view
itself (its implicit request, the flash scope), straight in the call or through a name a
@defining block gives it. Anything else printed raw (a helper's markup, a field the app made
into HTML) is left alone: where its text came from is not in the view. Written from Twirl's
docs (https://www.playframework.com/documentation/latest/ScalaTemplates); none of it comes from
another scanner's rule set. Files are read as text, never run.
Uses: re, .own_follow (Found), .own_text (close_of).
Used by: worker.jobs.code_patterns.own_views.
"""

import re

from worker.jobs.code_patterns.own_follow import Found
from worker.jobs.code_patterns.own_text import close_of

ENDINGS = {".scala.html": "twirl"}

_COMMENT = re.compile(r"@\*.*?\*@", re.S)
_RAW = re.compile(
    r"(?<![\w.])(?:play\s*\.\s*twirl\s*\.\s*api\s*\.\s*)?(?:Html|HtmlFormat\s*\.\s*raw)\s*\("
)
# What the view reads off the request: its implicit request and the flash scope.
_REQUEST = re.compile(
    r"(?<![\w.])(?:request|req)\s*\.\s*(?:getQueryString|queryString|rawQueryString|headers"
    r"|cookies|body|path|uri|flash|target)\b|(?<![\w.])flash\s*(?:\.\s*get\b|\()"
)
_DEFINING = re.compile(r"@defining\s*\(")
_BOUND = re.compile(r"\s*\{\s*([a-z_]\w*)\s*=>")


def check(rel: str, text: str) -> list[Found]:
    if "Html" not in text:
        return []
    text = _COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    named: set[str] = set()
    for m in _DEFINING.finditer(text):
        close = close_of(text, m.end() - 1)
        bound = _BOUND.match(text, close + 1) if close > 0 else None
        if bound and _REQUEST.search(text, m.end(), close):
            named.add(bound.group(1))
    names = re.compile(rf"(?<![\w.])(?:{'|'.join(map(re.escape, named))})\b") if named else None
    out: list[Found] = []
    for m in _RAW.finditer(text):
        close = close_of(text, m.end() - 1)
        if close < 0:
            continue
        value = text[m.end() : close]
        if _REQUEST.search(value) or (names and names.search(value)):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Found("own-scala-twirl-xss", line, line))
    return out
