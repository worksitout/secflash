"""SecFlash's own line rules for Jenkins' Stapler views: Jelly (.jelly) and Groovy views (.groovy
under a resources folder), read for output that skips escaping. A Jelly file without
<?jelly escape-by-default='true'?> writes each ${...} in its text and in the attributes of plain
HTML tags as it is; <j:out value="${...}"/> always does; a Groovy view's raw(...) does. A value is
left alone when it is escaped (h.escape, h.xmlEscape...), goes through the configured markup
formatter, is localised text (${%...}, _("...")), one of Jenkins' own addresses (rootURL,
resURL) or the output of Jenkins' annotators; a variable the view sets (<j:set>) is followed to
its value. The attributes of taglib tags (<f:entry title="${...}">, <j:if test=...>) are values
for the tag, not output. Written from the Jenkins developer documentation (Jelly and Stapler views,
"escape-by-default", securing views against XSS); none of it comes from another scanner's rule
set. Files are read as text, never run.
Uses: re, .own (Module), .own_follow (Found, Source). Used by: worker.jobs.code_patterns.own_views
(Jelly), worker.jobs.code_patterns.own (Groovy views).
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import close_of

ENDINGS = {".jelly": "jelly"}
MAX_PLACES = 30
_ESCAPED_FILE = re.compile(r"<\?jelly\s+escape-by-default\s*=\s*['\"]true['\"]\s*\?>")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_TAG = re.compile(r"<(?P<name>[A-Za-z_][\w:.-]*)(?P<attrs>(?:[^<>\"']|\"[^\"]*\"|'[^']*')*)/?>")
_EXPR = re.compile(r"\$\{(?P<code>(?:[^{}\"']|\"[^\"]*\"|'[^']*'|\{[^{}]*\})*)\}")
_SET = re.compile(
    r"<j:set\s+var\s*=\s*[\"'](?P<var>\w+)[\"'](?:\s+value\s*=\s*(?P<q>[\"'])(?P<v>.*?)(?P=q))?",
    re.S,
)
_OUT = re.compile(r"<j:out\s+value\s*=\s*(?P<q>[\"'])(?P<v>.*?)(?P=q)", re.S)
# What reads the request: printed as it is, the visitor's own text comes back as HTML.
_REQUEST = re.compile(r"\b(?:request2?|params)\b\s*\.\s*(?:getParameter|getHeader|getQueryString|"
                      r"getRequestURI|getRestOfPath|getOriginalRestOfPath|getReferer)\b"
                      r"|\b(?:request2?)\s*\.\s*(?:parameterMap|queryString)\b")  # fmt: skip
_SAFE = re.compile(
    r"^\s*(?:%|rootURL\s*$|resURL\s*$|imagesURL\s*$|app\s*\.\s*rootUrl\s*$|h\s*\.\s*(?:escape|"
    r"xmlEscape|htmlAttributeEscape|jsStringEscape|getCrumb|getCrumbRequestField|"
    r"getIconFilePath|getResourcePath|getVersion|getCurrentTime|generateId|getUserTimeZone)\b|"
    r"[\d.]+\s*$|true\s*$|false\s*$|null\s*$|empty\b|!|\(?\s*['\"][^'\"]*['\"]\s*\)?\s*$)"
    r"|markupFormatter\s*\.\s*translate\b|\.size\(\)\s*$|\.length\s*$|\b(?:it|instance)\s*\.\s*"
    r"(?:url|id|number|getUrl|getId|getNumber|iconColor|getIconColor|buildStatusUrl|"
    r"searchUrl|getSearchUrl|absoluteUrl|getAbsoluteUrl)\s*(?:\(\s*\))?\s*$"
    # Jenkins' annotators (changelog, console, test output) escape the text before marking it up.
    r"|\bannotate\w*\s*\(|Annotated\b"
)


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _blank(text: str, rx: re.Pattern[str]) -> str:
    return rx.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _rule(code: str) -> str | None:
    """The rule for a value printed as it is, or None when it is safe to print."""
    if _REQUEST.search(code):
        return "own-java-jelly-xss"
    if _SAFE.search(code):
        return None
    return "own-java-jelly-xss-value"


def check(rel: str, text: str) -> list[Found]:
    """Raw output in one Jelly view."""
    bare = _blank(text, _COMMENT)
    out: dict[int, Found] = {}
    # A variable the view sets: written out, it is what it was set to; one set to the view's own
    # markup (<j:set var="button">...</j:set>, no value) is HTML of the view's own.
    sets: dict[str, str | None] = {}
    for s in _SET.finditer(bare):
        value = re.search(r"\$\{(.*)\}", s.group("v") or "", re.S)
        sets[s.group("var")] = value.group(1) if value else (None if s.group("v") is None else "")
    for m in _OUT.finditer(bare):
        for e in _EXPR.finditer(m.group("v")):
            code = e.group("code").strip()
            if code in sets:
                code = sets[code] or "''"  # the view's own markup or text
            if rule := _rule(code):
                line = _line(bare, m.start())
                out.setdefault(line, Found(rule, line))
    if not _ESCAPED_FILE.search(bare[:2000]):
        for at, code in _printed(bare):
            if rule := _rule(code):
                line = _line(bare, at)
                out.setdefault(line, Found(rule, line))
    return sorted(out.values(), key=lambda f: f.line)[:MAX_PLACES]


def _printed(bare: str) -> Iterator[tuple[int, str]]:
    """(where, code) of each ${...} the view writes out: in text, or in a plain HTML tag's
    attribute. A taglib tag's attributes (a name with a prefix) are handed to the tag."""
    tags = list(_TAG.finditer(bare))
    inside = [(t.start(), t.end(), ":" in t.group("name")) for t in tags]
    for e in _EXPR.finditer(bare):
        tag = next(((a, b, lib) for a, b, lib in inside if a <= e.start() < b), None)
        if tag is not None and tag[2]:
            continue  # an attribute of <f:...>, <j:...>, <st:...>, <l:...>
        if re.match(r"<\?|<!\[CDATA\[", bare[max(0, e.start() - 40) : e.start()][-12:]):
            continue
        yield e.start(), e.group("code")


# --- Groovy views -------------------------------------------------------------------------------

_GROOVY_VIEW = re.compile(
    r"(?:^|/)src/main/resources/.+\.groovy$|(?:^|/)resources/.+/[a-z]\w*\.groovy$"
)
_RAW = re.compile(r"(?<![\w.])raw\s*\(")


def groovy_view(src: Source) -> Iterator[Found]:
    """raw(...) in a Stapler Groovy view writes its text as HTML."""
    if not _GROOVY_VIEW.search(src.rel):
        return
    for m in _RAW.finditer(src.bare):
        if not src.is_code(m.start()):
            continue
        close = close_of(src.bare, m.end() - 1)
        if close < 0:
            continue
        code = src.clean[m.end() : close]
        if re.match(r"\s*_\s*\(", code) or re.fullmatch(r"\s*(['\"]).*\1\s*", code, re.S):
            continue  # localised or fixed text
        if rule := _rule(code):
            yield src.found(rule, m.start())


MODULE = Module(checks={"groovy": (groovy_view,)}, words={"groovy": r"\braw\s*\("})
