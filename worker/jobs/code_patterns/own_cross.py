"""SecFlash's own line rules for paths across files, with what own_repo learnt in its first pass:
request data a controller hands to a method of a service class that uses it as a file path, an
outgoing address, a command or an XPath query (NestJS and plain classes: the field's type comes
from the constructor or from `new`), placed at that call with the controller's lines as the
start of its flow; a value given to the app's own React component that puts it into the page as
HTML; and PHP's include of a file name that holds request data, also when the name was set from
the request in another file that this one includes. Written from the languages' and frameworks'
own documentation; none of it comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_repo, .own_repo_js, .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_repo_js import classes_of, fields_of
from worker.jobs.code_patterns.own_text import calls_of, close_of, split_top

KIND_RULE = {
    "path": "own-js-path",
    "ssrf": "own-js-ssrf",
    "shell": "own-js-shell",
    "xpath": "own-js-xpath",
}
_THIS_FIELD_CALL = re.compile(r"\bthis\s*\.\s*([\w$]+)\s*\.\s*([\w$]+)\s*\(")
_NEW_OBJECT = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([\w$]+)\s*=\s*new\s+([A-Z][\w$]*)\s*\(")


def _service_calls(src: Source) -> Iterator[Found]:
    """A call of a service method that reaches a dangerous call, made with request data."""
    repo = src.repo
    if repo is None or not repo.methods:
        return
    calls: list[tuple[str, str, int, int]] = []  # (class, method, where, its opening bracket)
    for _cls, a, b in classes_of(src):
        fields = fields_of(src, a, b)
        for m in _THIS_FIELD_CALL.finditer(src.bare, a, b):
            if kind := fields.get(m.group(1)):
                calls.append((kind, m.group(2), m.start(), m.end() - 1))
    for obj in _NEW_OBJECT.finditer(src.bare):
        rx = re.compile(rf"(?<![\w$.]){re.escape(obj.group(1))}\s*\.\s*([\w$]+)\s*\(")
        for m in rx.finditer(src.bare, obj.end()):
            calls.append((obj.group(2), m.group(1), m.start(), m.end() - 1))
    for kind, method, at, open_at in calls:
        reaches = repo.methods.get((kind, method))
        close = close_of(src.bare, open_at) if reaches else -1
        if not reaches or close < 0:
            continue
        args = split_top(src.bare, open_at + 1, close)
        for r in reaches:
            origin = src.dirty(*args[r.index]) if r.index < len(args) else 0
            if not origin:
                continue
            file, line = r.steps[-1]
            via = ((src.rel, src.line(at)), *r.steps[:-1])
            if file == src.rel:
                yield Found(KIND_RULE[r.kind], line, origin, via=via[1:])
            else:
                yield Found(KIND_RULE[r.kind], line, origin, at=file, origin_file=src.rel, via=via)


# --- the app's own HTML component --------------------------------------------------------------

_WHOLE = (
    r"(?:(?:window\s*\.\s*)?(?:document\s*\.\s*)?location\s*\.\s*href"
    r"|document\s*\.\s*(?:URL|documentURI|baseURI))\b"
)
# What the visitor's browser hands the page: its address, the page it came from, the window name.
DOM_SOURCES = re.compile(
    r"(?<![\w$.])(?:window\s*\.\s*)?(?:document\s*\.\s*)?location\s*\.\s*(?:search|hash"
    r"|pathname)\b|\bdocument\s*\.\s*referrer\b|\bwindow\s*\.\s*name\b|\buseSearchParams\s*\("
    r"|\bnew\s+URLSearchParams\s*\("
    # The whole address is sent percent-encoded: a part cut out of it or decoded is the risk.
    rf"|{_WHOLE}(?=\s*\.\s*(?:substring|substr|slice|split|match|replace)\b)"
    rf"|(?:decodeURI(?:Component)?|unescape)\s*\(\s*{_WHOLE}"
)
DOM_CLEAN = calls_of(r"(?:DOMPurify\s*\.\s*)?sanitize\w*|escape\w*|encodeURIComponent|encodeURI")
_ONLY_TEXT = re.compile(r"\s*(['\"])[^'\"\n]*\1\s*|\s*`[^`$]*`\s*|\s*\d+\s*")


def _html_props(src: Source) -> Iterator[Found]:
    """<InnerHtml html={...}>: the value goes into the page as HTML. From the address bar it is
    the finding; any other value that is not plain text written here is the note."""
    repo = src.repo
    if repo is None or not repo.components:
        return
    for name, prop in repo.components.items():
        tag = re.compile(rf"<{re.escape(name)}\b")
        attr = re.compile(rf"(?<![\w$-]){re.escape(prop)}\s*=\s*\{{")
        for m in tag.finditer(src.bare):
            end = src.bare.find(">", m.end())
            a = attr.search(src.bare, m.end(), end + 400 if end > 0 else m.end() + 400)
            if a is None:
                continue
            close = close_of(src.bare, a.end() - 1)
            if close < 0:
                continue
            span = (a.end(), close)
            if _ONLY_TEXT.fullmatch(src.clean[span[0] : span[1]]):
                continue
            if origin := src.dirty(*span, DOM_CLEAN, DOM_SOURCES):
                yield src.found("own-js-xss-dom", m.start(), origin)
            else:
                yield src.found("own-js-html-prop", m.start())


# --- PHP include -------------------------------------------------------------------------------

_PHP_INCLUDE = re.compile(r"(?<![\w$>:\\])(?:include|require)(?:_once)?\b")
_INCLUDE_CLEAN = calls_of(r"basename|intval|realpath")
_INCLUDE_CHECKS = r"(?:in_array|array_key_exists|preg_match|ctype_\w+|is_numeric)"


def _php_include(src: Source) -> Iterator[Found]:
    """include/require of a file name that holds request data: the visitor picks which code
    runs (or which file is shown)."""
    for m in _PHP_INCLUDE.finditer(src.bare):
        if not src.is_code(m.start()):
            continue
        end = src.statement(m.end())[1]
        above = src.window(src.line(m.start()), 30, clean=True)
        names = set(re.findall(r"\$\w+", src.bare[m.end() : end]))
        if any(re.search(rf"{_INCLUDE_CHECKS}\s*\([^;\n]*{re.escape(n)}\b", above) for n in names):
            continue  # the name is checked against a list or a pattern first
        if origin := src.dirty(m.end(), end, _INCLUDE_CLEAN):
            yield src.found("own-php-include", m.start(), origin)


MODULE = Module(
    checks={"js": (_service_calls, _html_props), "php": (_php_include,)},
    words={"js": r"\bthis\s*\.|new\s+[A-Z]|<[A-Z]", "php": r"include|require"},
)
