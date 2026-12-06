"""SecFlash's own line rules for server-side view files, read only for output that skips the
template's escaping: ERB (`raw`, `.html_safe`, `<%==`), Haml (the same two and `!=`), Slim (the
same two and `==`), Blade (`{!! !!}`), Twig (`|raw`) and Jinja or Django templates (`|safe`,
`{% autoescape off %}`: an .html, .jinja or .j2 file in a templates folder); Razor, Blazor and Web
Forms files go to own_razor.py. Request data printed that way is the finding (for a Jinja or
Django template, also a value the view that renders it filled from the request: own_repo); in a
Ruby view a record's field or an instance variable printed that way is a note, because where its
text came from is not in the view. A page's own inline <script> that writes the address bar into
the page (document.write, innerHTML) is read in every view. Written from the frameworks' own
documentation; none of it comes from another scanner's rule set. Phoenix's EEx, HEEx and LEEx
templates go to own_eex.py, Visualforce pages and Aura components to own_visualforce.py,
Twirl views to own_twirl.py, GSP views to own_gsp.py and Jenkins' Jelly views to own_jelly.py.
Uses: re, .own_follow (Source, Found), .own_text, .own_web_xss (the Ruby and PHP patterns),
.own_razor, .own_eex, .own_visualforce, .own_twirl, .own_gsp, .own_jelly, .own_cross (the
address bar as a source), .own_repo (Repo).
Used by: worker.jobs.code_patterns.own (check_text).
"""

import re
from typing import TYPE_CHECKING

from worker.jobs.code_patterns import (
    own_eex,
    own_gsp,
    own_jelly,
    own_razor,
    own_twirl,
    own_visualforce,
)
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import blank, close_of, drop_calls
from worker.jobs.code_patterns.own_web_xss import (
    PHP_ESCAPES,
    RB_ESCAPES,
    RB_HARMLESS_END,
    RB_RAW,
    RB_SAFE,
)

if TYPE_CHECKING:
    from worker.jobs.code_patterns.own_repo import Repo

ENDINGS = {
    ".blade.php": "blade",
    ".erb": "erb",
    ".twig": "twig",
    ".haml": "haml",
    ".slim": "slim",
    **own_razor.ENDINGS,
    **own_eex.ENDINGS,
    **own_visualforce.ENDINGS,
    **own_twirl.ENDINGS,
    **own_gsp.ENDINGS,
    **own_jelly.ENDINGS,
}
# Jinja and Django templates: by their own endings, or an HTML file in a templates folder.
JINJA_ENDINGS = (".jinja", ".jinja2", ".j2")
_IN_TEMPLATES = re.compile(r"(?:^|/)templates/[^\n]*\.(?:html?|djhtml)$")
VIEW_LANGS = frozenset({*ENDINGS.values(), "jinja"})
# Mail and other plain-text views: no browser reads them as HTML.
_NOT_HTML = re.compile(r"\.(?:text|txt|csv|json|ics|yml|yaml)\.\w+$")

_ERB_TAG = re.compile(r"<%(?P<kind>==|=|-|#)?(?P<code>.*?)-?%>", re.S)
_ERB_WORDS = re.compile(r"html_safe|\braw\b|<%==")
# A stored value: an instance variable, or a field of something (post.body, @page.title).
_RB_VALUE = re.compile(r"(?:@{1,2}[a-z_]\w*(?:\.[a-z_]\w*)*|[a-z_]\w*(?:\.[a-z_]\w*)+)")
_RB_VALUE_END = re.compile(rf"(?<![\w.@:]){_RB_VALUE.pattern}\s*$")
_RB_WHOLE = re.compile(rf"\s*\(?\s*{_RB_VALUE.pattern}\s*\)?\s*")
_RB_OWN_TEXT = re.compile(
    r"_(?:path|url|html|id|count)$|\.(?:id|size|count|length)$"
    # A field named for text the app made into HTML itself (rendered Markdown, linked text).
    r"|(?:^|[.@_])(?:markdown|markeddown|linkified|rendered|saniti[sz]ed|escaped|svg|html)"
    r"(?:_\w+)?$"
)

_BLADE_RAW = re.compile(r"\{!!(.*?)!!\}", re.S)
_BLADE_REQUEST = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$request\s*->|(?<![\w$>:])request\s*\("
    r"|(?<![\w$\\])(?:Request|Input)\s*::|(?<![\w$>:])old\s*\("
)
_TWIG_OUT = re.compile(r"\{\{(.*?)\}\}", re.S)
_TWIG_SET = re.compile(r"\{%-?\s*set\s+(\w+)\s*=\s*(.*?)-?%\}", re.S)
_TWIG_REQUEST = (
    r"\bapp\s*\.\s*request\s*\.\s*(?:query|request|cookies|headers|attributes|get|uri"
    r"|requestUri|pathInfo|queryString|content)\b"
)
_TWIG_RAW = re.compile(r"\|\s*raw\b")
_TWIG_ESCAPED = re.compile(r"\|\s*(?:e|escape|striptags|url_encode|json_encode)\b")


def language_of(rel: str) -> str | None:
    """Which view language a file is in, by its ending; None for anything else."""
    if _NOT_HTML.search(rel):
        return None
    for end, lang in ENDINGS.items():
        if rel.endswith(end):
            return lang
    if rel.endswith(JINJA_ENDINGS) or _IN_TEMPLATES.search(rel):
        return "jinja"
    return None


def check(lang: str, rel: str, text: str, repo: "Repo | None" = None) -> list[Found]:
    """What the view rules find in one file's text."""
    if lang in own_razor.ENDINGS.values():
        found = own_razor.check(lang, rel, text)
    elif lang == "twirl":
        found = own_twirl.check(rel, text)
    elif lang == "gsp":
        found = own_gsp.check(rel, text, repo)
    elif lang == "jelly":
        found = own_jelly.check(rel, text)
    elif lang == "eex":
        found = own_eex.check(rel, text, repo)
    elif lang == "visualforce":
        found = own_visualforce.check(rel, text, repo)
    elif lang == "jinja":
        found = _jinja(rel, text, repo)
    else:
        rules = {"erb": _erb, "blade": _blade, "twig": _twig, "haml": _haml, "slim": _slim}
        found = rules[lang](rel, text)
    if lang in ("erb", "blade", "twig", "jinja"):
        found += _dom(rel, text)
    return list({(f.rule, f.line): f for f in found}.values())


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


# --- ERB ---------------------------------------------------------------------------------------


def _erb(rel: str, text: str) -> list[Found]:
    if not _ERB_WORDS.search(text):
        return []
    tags: list[tuple[str, int, int]] = []
    for m in _ERB_TAG.finditer(text):
        if m.group("kind") != "#":
            tags.append((m.group("kind") or "", m.start("code"), m.end("code")))
    return _ruby_view(rel, text, tags)


def _ruby_view(rel: str, text: str, tags: list[tuple[str, int, int]]) -> list[Found]:
    """What the Ruby inside a view prints unescaped. tags: (kind, from, to) of each piece of
    Ruby in the text; the kind "==" is output that skips escaping by itself."""
    parts: list[str] = []
    last = 0
    for _, a, b in tags:
        parts += [blank(text[last:a]), text[a:b]]
        last = b
    parts.append(blank(text[last:]))
    src = Source(rel, "ruby", "".join(parts))  # the Ruby of the tags, each where it was
    out: list[Found] = []
    for kind, a, b in tags:
        if kind == "==":
            out += _erb_output(src, a, a, b)
        for m in RB_SAFE.finditer(src.bare, a, b):
            if not RB_HARMLESS_END.search(src.bare[a : m.start()]):
                out += _erb_output(src, m.start(), a, m.start(), receiver=True)
        for m in RB_RAW.finditer(src.bare, a, b):
            out += _erb_output(src, m.start(), m.end(), b)
    return out


# --- Haml and Slim -----------------------------------------------------------------------------

_HAML_WORDS = re.compile(r"html_safe|\braw\b|!=|^\s*!\s", re.M)
_SLIM_WORDS = re.compile(r"html_safe|\braw\b|==")
_HAML_TAG = re.compile(r"[ \t]*(?:[%.#][\w:.#-]+)+")
_HAML_OUT = re.compile(r"[<>]*(?P<kind>!=|&=|=|~|-)(?=\s)")
_HAML_LINE = re.compile(r"[ \t]*(?P<kind>!=|&=|=|~|-(?!#))(?=\s)")
_HAML_COMMENT = re.compile(r"[ \t]*(?:-#|/)")
_SLIM_LINE = re.compile(
    r"[ \t]*(?:(?![-=|'/])[\w.#-]+(?:[ \t]+[\w:@.-]+=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s=]+))*[ \t]*)?"
    r"(?P<kind>==|=|-)[<>']*(?=\s)"
)
_SLIM_COMMENT = re.compile(r"[ \t]*/")
_HOLE = re.compile(r"#\{([^{}\n]*)\}")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _lines(text: str, comment: re.Pattern[str]) -> list[tuple[int, str]]:
    """(offset, line) of each line that is not a comment or inside a comment's block."""
    out = []
    at = 0
    hidden = -1  # the indentation of the comment line whose block is being skipped
    for line in text.split("\n"):
        here = at
        at += len(line) + 1
        if not line.strip() or (hidden >= 0 and _indent(line) > hidden):
            continue
        hidden = _indent(line) if comment.match(line) else -1
        if hidden < 0:
            out.append((here, line))
    return out


def _haml(rel: str, text: str) -> list[Found]:
    """Haml: `= x` is escaped, `!= x` is not; the Ruby after a tag (%p= x, .note!= x), on a
    line of its own (- x) and in #{...} of plain text is read."""
    if not _HAML_WORDS.search(text):
        return []
    tags: list[tuple[str, int, int]] = []
    for at, line in _lines(text, _HAML_COMMENT):
        start = 0
        if tag := _HAML_TAG.match(line):
            start = tag.end()
            while start < len(line) and line[start] in "{([":
                end = close_of(line, start)
                if end < 0:
                    break
                start = end + 1
            out = _HAML_OUT.match(line, start)
        else:
            out = _HAML_LINE.match(line)
        if out:
            kind = "==" if out.group("kind") == "!=" else ""
            tags.append((kind, at + out.end(), at + len(line)))
            continue
        unescaped = line.lstrip().startswith("! ")
        for hole in _HOLE.finditer(line, start):
            tags.append(("==" if unescaped else "", at + hole.start(1), at + hole.end(1)))
    return _ruby_view(rel, text, tags)


def _slim(rel: str, text: str) -> list[Found]:
    """Slim: `= x` is escaped, `== x` is not; the Ruby after a tag (p = x, .note == x), on a
    line of its own (- x) and in #{...} of text is read."""
    if not _SLIM_WORDS.search(text):
        return []
    tags: list[tuple[str, int, int]] = []
    for at, line in _lines(text, _SLIM_COMMENT):
        if out := _SLIM_LINE.match(line):
            kind = "==" if out.group("kind") == "==" else ""
            tags.append((kind, at + out.end(), at + len(line)))
            continue
        for hole in _HOLE.finditer(line):
            tags.append(("", at + hole.start(1), at + hole.end(1)))
    return _ruby_view(rel, text, tags)


def _erb_output(src: Source, at: int, a: int, b: int, receiver: bool = False) -> list[Found]:
    """One place where a tag prints [a, b) unescaped: request data is the finding, a stored
    value the note, the app's own text (a literal, a helper's result) nothing."""
    if origin := src.dirty(a, b, RB_ESCAPES):
        return [src.found("own-rb-xss", at, origin)]
    code = src.bare[a:b]
    value = _RB_VALUE_END.search(code) if receiver else _RB_WHOLE.fullmatch(code)
    if value is None:
        return []
    name = value.group(0).strip(" ()")
    if re.fullmatch(r"[a-z_]\w*\.to_s", name):
        return []  # a local of the view turned into text, not a record's field
    if _RB_OWN_TEXT.search(name) or RB_HARMLESS_END.search(name):
        return []
    return [src.found("own-rb-xss-value", at)]


# --- Blade and Twig ----------------------------------------------------------------------------


def _blade(rel: str, text: str) -> list[Found]:
    out = []
    for m in _BLADE_RAW.finditer(text):
        if _BLADE_REQUEST.search(drop_calls(m.group(1), PHP_ESCAPES)):
            out.append(Found("own-php-xss", _line(text, m.start())))
    return out


def _twig(rel: str, text: str) -> list[Found]:
    if not _TWIG_RAW.search(text):
        return []
    held = [
        name
        for name, value in _TWIG_SET.findall(text)
        if re.search(_TWIG_REQUEST, value) and not _TWIG_ESCAPED.search(value)
    ]
    request = re.compile(
        "|".join([_TWIG_REQUEST, *(rf"(?<![\w.]){re.escape(n)}\b(?!\s*\()" for n in held)])
    )
    out = []
    for m in _TWIG_OUT.finditer(text):
        expr = m.group(1)
        if _TWIG_RAW.search(expr) and request.search(expr) and not _TWIG_ESCAPED.search(expr):
            out.append(Found("own-php-xss", _line(text, m.start())))
    return out


# --- Jinja and Django --------------------------------------------------------------------------

_JINJA_OUT = re.compile(r"\{\{(.*?)\}\}", re.S)
_JINJA_SAFE = re.compile(r"\|\s*safe\b")
_JINJA_ESCAPED = re.compile(
    r"\|\s*(?:e|escape|forceescape|striptags|urlencode|tojson|json_script)\b"
)
_JINJA_OFF = re.compile(
    r"\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}(.*?)\{%-?\s*endautoescape", re.S
)
_JINJA_FIRST = re.compile(r"\s*([A-Za-z_]\w*)")
_JINJA_OWN = {"csrf_token", "csrf_input", "field", "widget", "wtf", "formset"}
_JINJA_TEXT = re.compile(r"\s*(['\"])[^'\"]*\1\s*\|\s*safe\s*")
_JINJA_REQUEST = re.compile(
    r"\s*request\s*\.\s*(?:args|form|values|GET|POST|COOKIES|cookies|headers)\b"
)


def _jinja(rel: str, text: str, repo: "Repo | None") -> list[Found]:
    """{{ x|safe }}, and {{ x }} inside {% autoescape off %}: the value goes into the page as
    HTML. A value the rendering view filled from the request, or the request read right in the
    template, is the finding."""
    if not (_JINJA_SAFE.search(text) or "autoescape" in text):
        return []
    values = repo.template_values(rel) if repo is not None else {}
    raw = [
        (m.start(), m.group(1)) for m in _JINJA_OUT.finditer(text) if _JINJA_SAFE.search(m.group(1))
    ]
    for block in _JINJA_OFF.finditer(text):
        for m in _JINJA_OUT.finditer(block.group(1)):
            raw.append((block.start(1) + m.start(), m.group(1)))
    out = []
    for at, expr in raw:
        first = _JINJA_FIRST.match(expr)
        if _JINJA_ESCAPED.search(expr) or first is None or _JINJA_TEXT.fullmatch(expr):
            continue
        if first.group(1) in _JINJA_OWN or first.group(1).endswith("form"):
            continue  # HTML the framework makes and escapes itself: a token, a form's widgets
        line = _line(text, at)
        if _JINJA_REQUEST.match(expr):
            out.append(Found("own-py-xss", line, line))
        elif first.group(1) in values:
            file, origin = values[first.group(1)]
            out.append(Found("own-py-xss", line, origin, origin_file=file))
        # Any other value is left alone: |safe and autoescape off are mostly the app's own HTML
        # (rendered Markdown) or plain-text mail and messages, as real projects show.
    return out


# --- a page's own inline script ----------------------------------------------------------------

_SCRIPT = re.compile(r"<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>", re.S | re.I)
_TEMPLATE_TAG = re.compile(r"<%.*?%>|\{\{.*?\}\}|\{%.*?%\}|\{!!.*?!!\}|<\?.*?\?>|\{#.*?#\}", re.S)
_DOM_SINK = re.compile(
    r"document\s*\.\s*write(?:ln)?\s*\(|\.\s*(?:inner|outer)HTML\s*\+?=(?!=)"
    r"|insertAdjacentHTML\s*\([^,()]*,"
)


def _dom(rel: str, text: str) -> list[Found]:
    """The view's inline scripts read as JavaScript: the address bar written into the page."""
    from worker.jobs.code_patterns.own_cross import DOM_CLEAN, DOM_SOURCES

    if "location" not in text and "document.URL" not in text and "referrer" not in text:
        return []
    parts: list[str] = []
    last = 0
    for m in _SCRIPT.finditer(text):
        if re.search(r"\bsrc\s*=", m.group("attrs")):
            continue
        body = _TEMPLATE_TAG.sub(lambda t: blank(t.group(0)), m.group("body"))
        parts += [blank(text[last : m.start("body")]), body]
        last = m.end("body")
    if not parts:
        return []
    parts.append(blank(text[last:]))
    src = Source(rel, "js", "".join(parts))
    out = []
    for m in _DOM_SINK.finditer(src.bare):
        if m.group(0).endswith("("):
            close = close_of(src.bare, src.bare.index("(", m.start()))
            span = (m.end(), close if close > 0 else m.end())
        else:
            span = (m.end(), src.statement(m.end())[1])
        if origin := src.dirty(*span, DOM_CLEAN, DOM_SOURCES):
            out.append(src.found("own-js-xss-dom", m.start(), origin))
    return out
