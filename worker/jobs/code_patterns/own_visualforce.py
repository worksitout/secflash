"""SecFlash's own line rules for Salesforce pages: Visualforce pages and components (.page,
.component) and Aura components (.cmp). Output that skips the page's escaping: a merge field in
an apex tag with escape="false", in an inline <script> or an on... handler without JSENCODE (the
page escapes HTML, not JavaScript), an <aura:unescapedHtml> value, a script loaded from a
controller's value, and a remote call's result put into the page with {escape: false} (by
default Visualforce escapes it). The page's own URL parameter ($CurrentPage.parameters), or a
controller property the paired Apex class fills from the page's parameters, printed that way is
the finding; any other value with escaping switched off is a note (in a script or a handler the
page's own settings fill most merge fields, so only the visitor's text counts there). Also a page
whose action attribute calls a controller method that changes records: it runs on a plain GET,
which another site can make the user's browser send, unless its X.page-meta.xml asks for the
CSRF token (confirmationTokenRequired). Written from the Visualforce Developer Guide (escape,
JSENCODE, page action) and the Lightning Aura Components guide; none of it comes from another
scanner's rule set.
Uses: re, posixpath, .own_follow (Found), .own_repo (Repo). Used by: .own_views.
"""

import posixpath
import re
from typing import TYPE_CHECKING

from worker.jobs.code_patterns.own_follow import Found

if TYPE_CHECKING:
    from worker.jobs.code_patterns.own_repo import Repo

ENDINGS = {".page": "visualforce", ".component": "visualforce", ".cmp": "visualforce"}
MAX_BYTES = 400_000  # a controller larger than this is not read

# An HTML comment; a conditional one (<!--[if IE]> ... <![endif]-->) is markup old browsers run,
# and the page fills its merge fields like any other, so it is read.
_COMMENT = re.compile(r"<!--(?!\[if\b).*?-->", re.S)
_MERGE = re.compile(r"\{!(?P<e>[^{}]*(?:\{[^{}]*\}[^{}]*)*)\}")
_PARAM = re.compile(r"(?i)\$CurrentPage\s*\.\s*parameters\s*(?:\.\s*(\w+)|\[\s*'(\w+)'\s*\])")
_ENCODED = re.compile(r"(?i)\b(?:JSENCODE|JSINHTMLENCODE|HTMLENCODE|URLENCODE)\s*\(")
# A merge field that prints no visitor text: a label, a resource, a number, a boolean test.
_OWN = re.compile(
    r"(?i)^\s*(?:\$(?:Label|Resource|Setup|Api|Site|Organization|ObjectType|Permission"
    r"|Action|RemoteAction|Component|User\.Id|Page)\b|URLFOR\s*\(|NOT\s*\(|IF\s*\(|LEN\s*\("
    r"|ISBLANK\s*\(|ISNULL\s*\(|TEXT\s*\(|[\d.]+\s*$|(?:true|false)\s*$"
    # a record id: fifteen or eighteen letters and digits
    r"|(?:[\w$]+\s*\.\s*)*\w*Id\s*$)"
)
_TAG = re.compile(r"<(?P<name>[\w:]+)(?P<attrs>(?:[^<>\"']|\"[^\"]*\"|'[^']*')*)/?>", re.S)
_ESCAPE_OFF = re.compile(r"""(?i)\bescape\s*=\s*["']\s*(?:false|\{!\s*false\s*\})\s*["']""")
_VALUE = re.compile(r"""(?i)\bvalue\s*=\s*(?:"(?P<d>[^"]*)"|'(?P<s>[^']*)')""")
_HANDLER = re.compile(r"""(?i)\bon[a-z]+\s*=\s*(?:"(?P<d>[^"]*)"|'(?P<s>[^']*)')""")
_SCRIPT = re.compile(r"<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>", re.S | re.I)
_REMOTE_RAW = re.compile(r"\bescape\s*:\s*false\b")
_DOM_SINK = re.compile(
    r"\.\s*(?:append|prepend|after|before|html|replaceWith)\s*\(\s*(?!['\"]|\))"
    r"|\.\s*(?:inner|outer)HTML\s*\+?=(?!=)\s*(?!['\"])|document\s*\.\s*write(?:ln)?\s*\((?!['\"])"
)
_PAGE_ACTION = re.compile(r"""(?is)<apex:page\b[^>]*?\baction\s*=\s*["']\s*\{!\s*(\w+)\s*\}""")
_CONTROLLERS = re.compile(r"""(?i)\b(?:controller|extensions)\s*=\s*["']([\w,\s.]+)["']""")
_DML = re.compile(
    r"(?i)(?:^|[;{}])\s*(?:insert|update|upsert|delete|undelete|merge)\s+\w"
    r"|\bDatabase\s*\.\s*(?:insert|update|upsert|delete|undelete|merge)\s*\("
)
_FROM_PARAMS = r"ApexPages\s*\.\s*currentPage\s*\(\s*\)\s*\.\s*getParameters\s*\(\s*\)"


def language_of(rel: str) -> str | None:
    return next((lang for end, lang in ENDINGS.items() if rel.endswith(end)), None)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _classes(rel: str, text: str, repo: "Repo | None") -> list[tuple[str, str]]:
    """(file, text) of the Apex classes the page names as its controller and extensions, looked
    up in the classes folder beside the page's folder (src/pages -> src/classes)."""
    if repo is None:
        return []
    m = _CONTROLLERS.findall(text[:4000])
    names = [n.strip().rsplit(".", 1)[-1] for found in m for n in found.split(",") if n.strip()]
    folder = posixpath.dirname(rel)
    if rel.endswith(".cmp"):  # aura/Name/Name.cmp
        folder = posixpath.dirname(folder)
    out = []
    for name in names:
        for cls in (
            posixpath.normpath(posixpath.join(folder, "..", "classes", f"{name}.cls")),
            posixpath.join(posixpath.dirname(rel), f"{name}.cls"),  # kept beside the page
        ):
            body = repo.read(cls, MAX_BYTES)
            if body:
                out.append((cls, body))
                break
    return out


def _filled(classes: list[tuple[str, str]]) -> dict[str, tuple[str, int]]:
    """Controller properties set from the page's parameters: name -> (class file, line)."""
    out: dict[str, tuple[str, int]] = {}
    for cls, body in classes:
        held = {
            v: _line(body, m.start())
            for m in re.finditer(rf"\b(\w+)\s*=\s*{_FROM_PARAMS}", body)
            for v in [m.group(1)]
        }
        for name, line in held.items():
            out.setdefault(name.lower(), (cls, line))
    return out


def _origin(expr: str, filled: dict[str, tuple[str, int]]) -> tuple[str, int] | None:
    """Where the visitor's text in a merge field comes from: ("", 0) for the page's own URL
    parameter, (class file, line) for a property its controller fills from one, else None."""
    if _PARAM.search(expr):
        return ("", 0)
    for word in re.findall(r"[A-Za-z_]\w*", expr):
        if word.lower() in filled:
            return filled[word.lower()]
    return None


def _report(text: str, at: int, expr: str, filled, out: list[Found], note: bool = True) -> None:
    """A merge field printed where the page does not escape it for that place. note: a value
    from elsewhere is reported as a note (escaping switched off on purpose); in a script or a
    handler only the visitor's own text is, since there the page's settings fill most of them."""
    if _OWN.match(expr) or _ENCODED.search(expr):
        return
    line = _line(text, at)
    origin = _origin(expr, filled)
    if origin is None:
        if note:
            out.append(Found("own-apex-vf-xss-value", line))
    elif origin[0]:
        out.append(Found("own-apex-vf-xss", line, origin[1], origin_file=origin[0]))
    else:
        out.append(Found("own-apex-vf-xss", line, line))


def check(rel: str, text: str, repo: "Repo | None" = None) -> list[Found]:
    """What the page rules find in one Visualforce page or component, or Aura component."""
    if "<apex:" not in text and "<aura:" not in text and "{!" not in text:
        return []
    text = _COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    classes = _classes(rel, text, repo)
    filled = _filled(classes)
    aura = rel.endswith(".cmp")  # {!c.save} in a handler is an action, not text
    out: list[Found] = []
    for tag in _TAG.finditer(text):
        name, attrs = tag.group("name").lower(), tag.group("attrs")
        value = _VALUE.search(attrs)
        raw = name == "aura:unescapedhtml" or bool(_ESCAPE_OFF.search(attrs))
        if value and (raw or name == "apex:includescript"):
            for m in _MERGE.finditer(value.group("d") or value.group("s") or ""):
                _report(text, tag.start(), m.group("e"), filled, out)
        for h in [] if aura else _HANDLER.finditer(attrs):
            for m in _MERGE.finditer(h.group("d") or h.group("s") or ""):
                _report(text, tag.start(), m.group("e"), filled, out, note=False)
    for script in [] if aura else _SCRIPT.finditer(text):
        if re.search(r"\bsrc\s*=", script.group("attrs")):
            continue
        body, start = script.group("body"), script.start("body")
        for m in _MERGE.finditer(body):
            _report(text, start + m.start(), m.group("e"), filled, out, note=False)
        if _REMOTE_RAW.search(body):  # a remote call's result, not escaped, put into the page
            for m in _DOM_SINK.finditer(body):
                out.append(Found("own-apex-vf-xss-value", _line(text, start + m.start())))
    if not _token_required(rel, repo):
        out += _page_action(text, classes)
    return list({(f.rule, f.line): f for f in out}.values())


def _token_required(rel: str, repo: "Repo | None") -> bool:
    """The page's settings (X.page-meta.xml) ask for Salesforce's CSRF token on GET."""
    meta = repo.read(rel + "-meta.xml", MAX_BYTES) if repo is not None else None
    return bool(meta and re.search(r"<confirmationTokenRequired>\s*true\b", meta))


def _page_action(text: str, classes: list[tuple[str, str]]) -> list[Found]:
    """<apex:page action="{!m}"> whose controller method m changes records."""
    m = _PAGE_ACTION.search(text)
    if m is None:
        return []
    method = re.escape(m.group(1))
    for _cls, body in classes:
        head = re.search(rf"(?i)\b(?:PageReference|void)\s+{method}\s*\([^()]*\)\s*\{{", body)
        if head is None:
            continue
        depth, i = 0, head.end() - 1
        while i < len(body):
            depth += {"{": 1, "}": -1}.get(body[i], 0)
            if depth == 0:
                break
            i += 1
        if _DML.search(body, head.end(), i):
            return [Found("own-apex-vf-csrf", _line(text, m.start()))]
    return []
