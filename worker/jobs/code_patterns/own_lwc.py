"""SecFlash's own line rules for Salesforce Lightning Web Components (a component's JavaScript
under an lwc folder): a value from outside the component written into the page as HTML
(innerHTML, outerHTML, insertAdjacentHTML on an element the component holds, usually one marked
lwc:dom="manual"). Outside means: an @api property (set by the page, the URL of an Experience Cloud
page, a flow or a parent, and with a record it holds what any user typed into the record), what
an @api setter is handed, the page's address and CurrentPageReference state, what an input event
carries (event.target.value, event.detail) and a Lightning Message Service message. The value is
followed through the component's fields (this.x) and its own variables. LWC's template escapes
everything it prints, so only these writes are read. Written from the LWC developer guide
("Security with Lightning Locker / Lightning Web Security", "lwc:dom") and the DOM standard; none
of it comes from another scanner's rule set. Files are read as text, never run.
Uses: re, .own (Module), .own_follow (Found, Source). Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source

ROUNDS = 6
_LWC_FILE = re.compile(r"(?:^|/)lwc/([\w-]+)/[\w.-]+\.(?:js|ts)$")
_API = re.compile(r"@api\s+(?:(?:get|set)\s+)?([A-Za-z_$][\w$]*)")
_SETTER = re.compile(r"\bset\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)")
_SOURCE = re.compile(
    r"\b[\w$]+\s*\.\s*target\s*\.\s*value\b|\b(?:event|evt|e)\s*\.\s*detail\b"
    r"|\b(?:window\s*\.\s*|document\s*\.\s*)?location\s*\.\s*(?:search|hash|pathname|href)\b"
    r"|\bURLSearchParams\b|\b[\w$]*[pP]age[rR]ef\w*\s*\.\s*state\b|\bdocument\s*\.\s*referrer\b"
)
_FIELD_SET = re.compile(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*=(?![=>])\s*([^;\n]+)")
_LOCAL_SET = re.compile(
    r"(?<![\w$.])(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=(?![=>])\s*([^;\n]+)"
)
_SINK = re.compile(
    r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(?P<a>[^;\n]+)"
    r"|\.\s*insertAdjacentHTML\s*\(\s*[^,]+,\s*(?P<b>[^;\n]+)"
)
# Escaped first, or highlighted by highlight.js (which escapes the code it marks up).
_CLEAN = re.compile(
    r"\b(?:\w*[eE]scape\w*|\w*[sS]anitize\w*|DOMPurify\s*\.\s*sanitize|hljs\s*\.\s*\w+)\s*\("
)
# A Lightning Message Service handler: subscribe(ctx, CHANNEL, (message) => this.on(message)).
_SUBSCRIBED = re.compile(
    r"\bsubscribe\s*\([^;]*?\(\s*([A-Za-z_$][\w$]*)\s*\)\s*=>\s*this\s*\.\s*([A-Za-z_$][\w$]*)\s*\("
)
_ONLY_TEXT = re.compile(r"\s*(['\"])[^'\"\n]*\1\s*;?\s*\)?\s*$|\s*`[^`$]*`\s*;?\s*\)?\s*$")


def _outside(expr: str, fields: set[str], names: set[str]) -> bool:
    if _CLEAN.search(expr) or _ONLY_TEXT.match(expr):
        return False
    if _SOURCE.search(expr):
        return True
    for m in re.finditer(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)", expr):
        if m.group(1) in fields:
            return True
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", expr) for n in names)


def lwc_xss(src: Source) -> Iterator[Found]:
    if not _LWC_FILE.search(src.rel):
        return
    text = src.clean  # template strings keep their ${...}
    fields = set(_API.findall(src.bare))
    names = {p for prop, p in _SETTER.findall(src.bare) if prop in fields}
    for _arg, handler in _SUBSCRIBED.findall(src.bare):  # what a message handler is handed
        head = re.search(rf"(?m)^\s*{re.escape(handler)}\s*\(\s*([A-Za-z_$][\w$]*)", src.bare)
        if head:
            names.add(head.group(1))
    sets = [(True, m.group(1), m.group(2)) for m in _FIELD_SET.finditer(text)]
    sets += [(False, m.group(1), m.group(2)) for m in _LOCAL_SET.finditer(text)
             if not text[max(0, m.start(1) - 5) : m.start(1)].rstrip().endswith(".")]  # fmt: skip
    for _ in range(ROUNDS):
        grew = False
        for field, name, expr in sets:
            held = fields if field else names
            if name not in held and _outside(expr, fields, names):
                held.add(name)
                grew = True
        if not grew:
            break
    for m in _SINK.finditer(text):
        expr = m.group("a") or m.group("b") or ""
        if src.is_code(m.start()) and _outside(expr, fields, names):
            yield src.found("own-js-lwc-xss", m.start())


MODULE = Module(checks={"js": (lwc_xss,)}, words={"js": r"innerHTML|outerHTML|insertAdjacentHTML"})
