"""SecFlash's own line rules for more choices in JavaScript server code: a template engine
told to put values into pages unescaped (swig, nunjucks, Handlebars), the whole request handed
to the template engine as its options, template text filled with a value by replace() and then
compiled, and the secret that signs session cookies written in the code as a short text
(express-session, cookie-session, cookie-parser; filed as a key in the code, not as a sign-in
token's secret). Each rule is written from the library's own documentation; none comes from
another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found, pairs), .own_jwt (SHORT_SECRET,
NOT_LIVE). Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source, code_at, pairs
from worker.jobs.code_patterns.own_jwt import NOT_LIVE, SHORT_SECRET

# --- template escaping switched off -----------------------------------------------------------

_ESCAPE_OFF = (
    (re.compile(r"swig|nunjucks|consolidate"), re.compile(r"\bautoescape\s*:\s*false\b")),
    (re.compile(r"(?i)handlebars|\bhbs\b"), re.compile(r"\bnoEscape\s*:\s*true\b")),
)


def _js_autoescape(src: Source) -> Iterator[Found]:
    for engine, switch in _ESCAPE_OFF:
        if not engine.search(src.clean):
            continue
        for m in switch.finditer(src.clean):
            if src.is_code(m.start()):
                yield src.found("own-js-autoescape", m.start())


# --- the whole request as the template's options ----------------------------------------------

# Express hands the second argument of render() to the engine, settings and all: a visitor who
# fills it picks the layout file or the engine's own options, not only the page's values.
_RENDER = re.compile(r"(?<![\w$])(?:res|response)\s*\.\s*render\s*\(")
_WHOLE = re.compile(r"(?:req|request)\s*\.\s*(?:body|query)")


def _js_render_options(src: Source) -> Iterator[Found]:
    for call in src.calls(_RENDER):
        if len(call.args) < 2:
            continue
        text = code_at(src, call.args[1])
        spread = text.startswith("{") and any(
            key == "" and _WHOLE.fullmatch(code_at(src, value).removeprefix("...").strip())
            for key, value in pairs(src, call.args[1])
            if code_at(src, value).startswith("...")
        )
        if spread or _WHOLE.fullmatch(text):
            yield src.found("own-js-template-options", call.start)


# --- template text filled by replace() before it is compiled ----------------------------------

# A template engine handed the template's own text. When that text was filled with a value by
# replace() first, the value is template code: #{...} in pug, <%= %> in EJS runs on the server.
_COMPILE = re.compile(
    r"(?<![\w$.])(?:pug|jade|ejs|handlebars|Handlebars|hbs|nunjucks|Mustache|mustache|doT|_)"
    r"\s*\.\s*(?:compile|render|renderString|template)\s*\("
)
_LOCAL = re.compile(r"[A-Za-z_$][\w$]*")
_NOT_VALUES = frozenset({"undefined", "null", "true", "false", "this"})


def _js_template_fill(src: Source) -> Iterator[Found]:
    for call in src.calls(_COMPILE):
        name = _LOCAL.fullmatch(src.bare[slice(*call.args[0])].strip()) if call.args else None
        if name is None:
            continue
        t = re.escape(name.group(0))
        fill = re.compile(rf"(?<![\w$.]){t}\s*=\s*{t}\s*\.\s*replace(?:All)?\s*\(")
        for filled in src.calls(fill):
            if filled.start > call.start or len(filled.args) < 2:
                continue
            value = src.bare[slice(*filled.args[1])].strip()
            # A local variable: not text written here, not an escaping call, not config.
            if _LOCAL.fullmatch(value) and value not in _NOT_VALUES:
                yield src.found("own-js-template-fill", filled.start)


# --- the secret that signs session cookies ----------------------------------------------------

_SESSION_USED = re.compile(r"['\"](?:express-session|cookie-session|cookie-parser)['\"]")
_SESSION = re.compile(r"(?<![\w$.])(?:session|expressSession|cookieSession)\s*\(")
_COOKIE_PARSER = re.compile(r"(?<![\w$.])cookieParser\s*\(")


def _short(src: Source, a: int, b: int) -> bool:
    value = src.literal(a, b)
    return value is not None and len(value) < SHORT_SECRET


def _js_session_secret(src: Source) -> Iterator[Found]:
    if NOT_LIVE.search(src.rel) or not _SESSION_USED.search(src.clean):
        return
    for call in src.calls(_SESSION):
        if not call.args or not src.bare[slice(*call.args[0])].lstrip().startswith("{"):
            continue
        for key, value in pairs(src, call.args[0]):
            if key == "secret" and _short(src, *value):
                yield src.found("own-js-cookie-key", value[0])
    for call in src.calls(_COOKIE_PARSER):
        if call.args and _short(src, *call.args[0]):
            yield src.found("own-js-cookie-key", call.start)


MODULE = Module(
    checks={"js": (_js_autoescape, _js_render_options, _js_session_secret, _js_template_fill)},
    words={
        "js": r"autoescape|noEscape|\.\s*render\s*\(|express-session|cookie-session|cookie-parser"
        r"|\.\s*(?:compile|renderString|template)\s*\("
    },
)
