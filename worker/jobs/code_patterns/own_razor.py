"""SecFlash's own line rules for ASP.NET view files, read only for output that skips the view's
escaping: Razor's `@Html.Raw(...)` (.cshtml), Blazor's `(MarkupString)x` and `new MarkupString(x)`
(.razor), and in Web Forms files (.aspx, .ascx, .master) `<%= %>` with request data and a
page that switches request validation off. Request data
printed that way is the finding; a field of the model, ViewBag or ViewData is a note, because
where its text came from is not in the view. Fixed text and the result of a call are left alone.
Written from Microsoft Learn (https://learn.microsoft.com/en-us/aspnet/core/security/
cross-site-scripting : Razor encodes @ output; https://learn.microsoft.com/en-us/dotnet/api/
microsoft.aspnetcore.components.markupstring); none comes from another scanner's rule set.
Uses: re, .own_follow (Found), .own_text, .own_dotnet_read.
Used by: worker.jobs.code_patterns.own_views (check).
"""

import re

from worker.jobs.code_patterns.own_dotnet_read import REQUEST, skipped
from worker.jobs.code_patterns.own_follow import Found
from worker.jobs.code_patterns.own_text import blank, calls_of, close_of, drop_calls

ENDINGS = {
    ".cshtml": "razor", ".razor": "razor", ".aspx": "aspx", ".ascx": "aspx", ".master": "aspx",
}  # fmt: skip

_COMMENT = re.compile(r"@\*.*?\*@|<!--.*?-->", re.S)
_RAW = re.compile(r"(?<![\w])(?<!@@)Html\s*\.\s*Raw\s*\(")  # @@ prints a literal @
_MARKUP_NEW = re.compile(r"(?<![\w.])new\s+MarkupString\s*\(")
_MARKUP_CAST = re.compile(r"\(\s*MarkupString\s*\)\s*(?P<x>\(?\s*[A-Za-z_@][\w.?\[\]\"]*)")
_ESCAPES = calls_of(
    r"[\w.]*HtmlEncode|[\w.]*\.Encode|[\w.]*Sanitiz\w*|[\w.]*UrlEncode|[\w.]*EscapeDataString"
)
_FIXED = re.compile(r"\s*@?\"(?:\"\"|[^\"])*\"\s*")
# A stored value: a field of the model, of ViewBag, ViewData or TempData, or of a loop's item.
_VALUE = re.compile(
    r"\s*\(?\s*@?(?P<name>(?:Model|ViewBag|ViewData|TempData|[A-Za-z_]\w*)"
    r"(?:\s*\??\.\s*\w+|\[[^\]\n]*\])+|Model)\s*\)?\s*"
)
_LOCAL = re.compile(r"\s*\(?\s*@?(?P<name>[A-Za-z_]\w*)\s*\)?\s*")
# A field named for HTML the app made itself.
_OWN_TEXT = re.compile(
    r"(?:Html|HTML|Markup|Saniti[sz]ed|Rendered|Encoded|Escaped|Svg|SVG|Icon|Json|JSON|Script"
    r"|Style)\w*\"?\]?$|(?:^|[.\[\"_])(?:html|markup|saniti[sz]ed|rendered|svg|icon|json|script"
    r"|style)\w*\"?\]?$"
)
_FROM_QUERY = re.compile(
    r"\[\s*SupplyParameterFromQuery\b[^\]\n]*\]\s*(?:\[[^\]\n]*\]\s*)*"
    r"(?:public|private|protected|internal)?\s*[\w.<>?\[\]]+\s+([A-Za-z_]\w*)\s*\{"
)
_ASPX_COMMENT = re.compile(r"<%--.*?--%>|<!--.*?-->", re.S)
_ASPX_PRINTS = re.compile(r"<%=(.*?)%>", re.S)
# A loop over what the controller handed the view: each item is a stored value too.
_LOOP = re.compile(
    r"foreach\s*\(\s*[\w.<>?\[\]]+\s+([A-Za-z_]\w*)\s+in\s+(?:Model|ViewBag|ViewData)\b"
)
_PAGE_VALIDATION_OFF = re.compile(r"(?is)<%@\s*Page\b[^%]*?\bValidateRequest\s*=\s*\"false\"")


def check(lang: str, rel: str, text: str) -> list[Found]:
    """What the view rules find in one ASP.NET view."""
    if skipped(rel):
        return []
    if lang == "aspx":
        return _web_forms(_ASPX_COMMENT.sub(lambda m: blank(m.group(0)), text))
    text = _COMMENT.sub(lambda m: blank(m.group(0)), text)
    asked = _asked(text)
    out: list[Found] = []
    for rx in (_RAW, _MARKUP_NEW):
        for m in rx.finditer(text):
            end = close_of(text, m.end() - 1)
            if end > 0:
                out += _printed(text[m.end() : end], m.start(), text, asked)
    for m in _MARKUP_CAST.finditer(text):
        out += _printed(m.group("x"), m.start(), text, asked)
    return out


def _web_forms(text: str) -> list[Found]:
    out = [
        Found("own-cs-validation-off", _line(text, m.start()))
        for m in _PAGE_VALIDATION_OFF.finditer(text)
    ]
    for m in _ASPX_PRINTS.finditer(text):  # <%= x %> prints as it is, <%: x %> escapes
        if REQUEST.search(drop_calls(m.group(1), _ESCAPES)):
            out.append(Found("own-cs-xss", _line(text, m.start())))
    return out


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _asked(text: str) -> set[str]:
    """Names in the view that hold request data: a local given some, or a Blazor property the
    address fills ([SupplyParameterFromQuery])."""
    names = set(_FROM_QUERY.findall(text))
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]*);", text):
        if REQUEST.search(drop_calls(m.group(2), _ESCAPES)):
            names.add(m.group(1))
    return names


def _printed(expr: str, at: int, text: str, asked: set[str]) -> list[Found]:
    """One expression printed unescaped: request data is the finding, a stored value the note,
    fixed text and what a call hands back nothing."""
    line = _line(text, at)
    if _FIXED.fullmatch(expr):
        return []
    raw = drop_calls(expr, _ESCAPES)
    if REQUEST.search(raw):
        return [Found("own-cs-xss", line)]
    local = _LOCAL.fullmatch(raw)
    if local and local.group("name") in asked:
        return [Found("own-cs-xss", line)]
    looped = local is not None and local.group("name") in _LOOP.findall(text[:at])
    if local and looped and not _OWN_TEXT.search(local.group("name")):
        return [Found("own-cs-xss-value", line)]
    value = _VALUE.fullmatch(raw)
    if value is None or _OWN_TEXT.search(value.group("name")):
        return []
    if value.group("name").split(".")[0].split("[")[0].strip() in asked:
        return [Found("own-cs-xss", line)]
    return [Found("own-cs-xss-value", line)]
