"""SecFlash's own line rules that follow request data into a dangerous call: a template built
from input (also template text written with input in it), a MongoDB query object or $where
text filled with input, a redirect to an address from input or behind a check that only looks
whether the address holds an allowed one, and input put into HTML (PHP output and a page's own
script, Rails html_safe and raw, Angular's bypassSecurityTrust: those rules are in
own_web_xss.py, and MODULE here lists them). Each rule is written from the language's and the
framework's own documentation; none comes from another scanner's rule set.
Uses: re, .own (Check, Module), .own_follow (Source, Found, readers), .own_text, .own_web_xss.
Used by: worker.jobs.code_patterns.own, .own_writes (the MongoDB and plain-value patterns).
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Check, Module
from worker.jobs.code_patterns.own_follow import Found, Source, Span, code_at, pairs
from worker.jobs.code_patterns.own_repo_js import guarded_by_if as _js_if_guarded
from worker.jobs.code_patterns.own_text import calls_of, close_of, split_top
from worker.jobs.code_patterns.own_web_xss import _ng_trust, _php_dom, _php_xss, _rb_xss

# --- shared readers ---------------------------------------------------------------------------

_OWN_START = re.compile(r"\s*[fFbBrR]{0,2}(['\"`])(.?)(.?)")
_ONLY_SCHEME = re.compile(r"(?:[A-Za-z][\w+.-]*:)?//(?:['\"`]|\$\{|#\{|\{)")


def _own_prefix(src: Source, span: Span) -> bool:
    """Whether the expression is text that starts with the app's own words ("/users/" + id):
    the visitor then fills in a part, not the whole."""
    m = _OWN_START.match(src.clean, span[0], span[1])
    if m is None or not m.group(2) or m.group(2) == m.group(1):
        return False
    if _ONLY_SCHEME.match(src.clean, m.start(2), span[1]):
        return False  # "http://" + host: the visitor still picks the site
    start = m.group(2) + m.group(3)
    return start not in ("${", "#{", "{$") and start[0] not in "{$"


def _guarded(src: Source, offset: int, span: Span, guard: re.Pattern[str], before: int) -> bool:
    """Whether a line above the call checks one of the names the expression uses."""
    names = set(re.findall(r"[A-Za-z_$@][\w$]*", src.bare[span[0] : span[1]])) - {
        "req", "request", "res", "query", "body", "params", "args", "get", "GET", "POST",
    }  # fmt: skip
    line = src.line(offset)
    for text in src.window(line, before, clean=True).splitlines()[:-1]:
        if guard.search(text) and any(
            re.search(rf"(?<![\w$]){re.escape(n)}(?![\w$])", text) for n in names
        ):
            return True
    return False


# --- template built from input ----------------------------------------------------------------

_PY_TEMPLATE = re.compile(r"(?:(?<![\w])(?:render_template_string|Template)|\.\s*from_string)\s*\(")
_JS_TEMPLATE = re.compile(
    r"(?<![\w$])(?:doT\s*\.\s*(?:template|compile)|(?:pug|jade|ejs|swig)\s*\.\s*(?:compile|render)"
    r"|(?:[Hh]andlebars|hbs)\s*\.\s*compile|nunjucks\s*\.\s*renderString"
    r"|(?:_|lodash)\s*\.\s*template)\s*\("
)
_PHP_TEMPLATE = re.compile(r"(?:->\s*createTemplate|(?<![\w$])Blade\s*::\s*render)\s*\(")
_PHP_SMARTY = re.compile(r"->\s*(?:fetch|display)\s*\(")


def _template(rule: str, rx: re.Pattern[str]) -> Check:
    def check(src: Source) -> Iterator[Found]:
        for call in src.calls(rx):
            if call.args and (origin := src.dirty(*call.args[0])):
                yield src.found(rule, call.start, origin)

    return check


# The address of the request, which Flask and Django hand over decoded: text for a page is
# fine, a template made of it is not. Only the template rule counts these.
_PY_ADDRESS = re.compile(
    r"(?<![\w])request\s*\.\s*(?:url|base_url|full_path|path|path_info|referrer)\b"
    r"|(?<![\w])request\s*\.\s*(?:get_full_path|build_absolute_uri)\s*\("
)
# Text over several lines that holds template tags ({% block %}), with a value put into it.
_PY_LONG_TEXT = re.compile(r"(?P<f>[fF])?(?P<q>\"\"\"|''')(?P<body>.*?)(?P=q)", re.S)
_TEMPLATE_TAG = re.compile(r"\{%-?\s*(?:extends|block|include|if|for|set|macro|import)\b")
_JS_TEMPLATE_MODULE = re.compile(
    r"(?:import\s+(?:\*\s+as\s+)?(?P<a>[\w$]+)\s+from\s+"
    r"|(?:const|let|var)\s+(?P<b>[\w$]+)\s*=\s*require\s*\(\s*)"
    r"['\"](?:dot|pug|jade|ejs|swig|handlebars|nunjucks)['\"]"
)


_PY_EXCEPT = re.compile(r"(?m)^([ \t]*)except\b[^\n:]*\bas\s+(\w+)\s*:")


def _exception_text(src: Source, a: int, b: int) -> int:
    """The line request data comes in on when the template is the text of an exception (str(e))
    raised in a try block that works with request data: the message often holds the input (a
    database error quotes the query)."""
    spans = [(a, b)]
    name = re.fullmatch(r"\s*(\w+)\s*", src.bare[a:b])
    if name:
        spans += [(va, vb) for _, va, vb, _ in src.assignments(name.group(1), a)[:1]]
    caught = list(_PY_EXCEPT.finditer(src.bare, max(0, a - 20000), a))
    if not caught:
        return 0
    m = caught[-1]
    used = re.compile(rf"(?<![\w.]){re.escape(m.group(2))}(?!\w)")
    if not any(used.search(src.bare, x, y) for x, y in spans):
        return 0
    tried = re.compile(rf"(?m)^{re.escape(m.group(1))}try\s*:")
    tries = list(tried.finditer(src.bare, 0, m.start()))
    return src.dirty(tries[-1].end(), m.start()) if tries else 0


def _py_template(src: Source) -> Iterator[Found]:
    for call in src.calls(_PY_TEMPLATE):
        if not call.args:
            continue
        first = call.args[0]
        if origin := (
            src.dirty(*first)
            or src.dirty(*first, sources=_PY_ADDRESS)
            or _exception_text(src, *first)
        ):
            yield src.found("own-py-template", call.start, origin)
    for m in _PY_LONG_TEXT.finditer(src.clean):
        if not src.is_code(m.start("q")) or not _TEMPLATE_TAG.search(m.group("body")):
            continue
        end = src.bare.find("\n", m.end())  # with what the line puts in: % value, .format(..)
        end = end if end >= 0 else len(src.bare)
        if origin := src.dirty(m.start(), end) or src.dirty(m.start(), end, sources=_PY_ADDRESS):
            yield src.found("own-py-template", m.start(), origin)


def _js_template(src: Source) -> Iterator[Found]:
    """The engines by their usual names, and by the name this file imports one under."""
    names = {m.group("a") or m.group("b") for m in _JS_TEMPLATE_MODULE.finditer(src.clean)}
    patterns = [_JS_TEMPLATE]
    if names:
        listed = "|".join(sorted(re.escape(n) for n in names))
        patterns.append(
            re.compile(
                rf"(?<![\w$.])(?:{listed})\s*\.\s*(?:template|compile|render|renderString)\s*\("
            )
        )
    seen: set[int] = set()
    for rx in patterns:
        for call in src.calls(rx):
            if call.start not in seen and call.args and (origin := src.dirty(*call.args[0])):
                seen.add(call.start)
                yield src.found("own-js-template", call.start, origin)


def _php_smarty(src: Source) -> Iterator[Found]:
    for call in src.calls(_PHP_SMARTY):
        if not call.args:
            continue
        a, b = call.args[0]
        if re.match(r"\s*['\"](?:string|eval):", src.clean[a:b]) and (origin := src.dirty(a, b)):
            yield src.found("own-php-template", call.start, origin)


# --- MongoDB query filled with input ----------------------------------------------------------

MONGO = {
    "js": re.compile(
        r"mongoose|mongodb|MongoClient|monk\s*\(|mongojs|marsdb|nedb|\.\s*collection\s*\("
        r"|Collection\s*\.\s*(?:find|update|remove|insert|count)"
    ),
    "python": re.compile(r"pymongo|MongoClient|motor|mongoengine|PyMongo"),
}
_JS_QUERY = re.compile(
    r"\.\s*(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOneAndReplace"
    r"|updateOne|updateMany|deleteOne|deleteMany|countDocuments|count|remove|update|replaceOne"
    r"|exists)\s*\("
)
_PY_QUERY = re.compile(
    r"\.\s*(?:find|find_one|find_one_and_update|find_one_and_delete|find_one_and_replace"
    r"|update_one|update_many|delete_one|delete_many|count_documents|replace_one)\s*\("
)
# A value read as it came: names, .a, [..] and Python's .get(..), nothing called on it.
RAW = {
    "js": re.compile(r"[\w$]+(?:\s*\??\.\s*[\w$]+|\s*\[[^\]]*\])*"),
    "python": re.compile(r"\w+(?:\s*\.\s*\w+|\s*\[[^\]]*\]|\s*\.\s*get\([^()]*\)|\(\s*\))*"),
}
# JavaScript: a body or a query string can hold an object ({"$ne": 1}); a route part can't.
_JS_OBJECTS = re.compile(
    r"(?<![\w$.])(?:req|request)\s*\.\s*(?:body|query)\b"
    r"|(?<![\w$.])ctx\s*\.\s*(?:query|request\s*\.\s*(?:body|query))\b"
)
_NOSQL_CLEAN = {
    "js": calls_of(r"String|sanitize\w*|mongoSanitize|ObjectId|escape\w*"),
    "python": calls_of(r"str|ObjectId|escape\w*"),
}
# Python: only a JSON body can hold an object where text was expected.
PY_JSON = re.compile(r"(?<![\w])request\s*\.\s*(?:json|get_json|data)\b")
_SQL_STYLE_KEYS = {"where", "include", "attributes", "select", "data", "orderBy"}


def _nosql(src: Source) -> Iterator[Found]:
    lang = src.lang
    if not MONGO[lang].search(src.clean):
        return
    rule = "own-js-nosql" if lang == "js" else "own-py-nosql"
    json_only = PY_JSON if lang == "python" else _JS_OBJECTS
    for call in src.calls(_JS_QUERY if lang == "js" else _PY_QUERY):
        if not call.args:
            continue
        first = call.args[0]
        text = code_at(src, first)
        if not text.startswith("{"):
            if RAW[lang].fullmatch(text) and (
                origin := src.dirty(*first, _NOSQL_CLEAN[lang], json_only)
            ):
                yield src.found(rule, call.start, origin)
            continue
        entries = list(pairs(src, first))
        if _SQL_STYLE_KEYS & {key for key, _ in entries}:
            continue  # an SQL library's options, which bind their values
        for key, value in entries:
            raw = code_at(src, value).removeprefix("...").strip()
            if key == "$where":
                origin = src.dirty(*value)
            elif RAW[lang].fullmatch(raw):
                origin = src.dirty(*value, _NOSQL_CLEAN[lang], json_only)
                if origin and re.search(
                    rf"typeof\s+{re.escape(raw)}|isinstance\s*\(\s*{re.escape(raw)}",
                    src.window(src.line(call.start), 15),
                ):
                    origin = 0  # its type is checked above
            else:
                origin = 0
            if origin:
                yield src.found(rule, call.start, origin)
                break


# --- redirect to an address from input --------------------------------------------------------

_JS_REDIRECT = re.compile(
    r"(?<![\w$])(?:(?:res|response|reply|ctx)\s*\.\s*redirect|NextResponse\s*\.\s*redirect)\s*\("
)
_JS_REDIRECT_OBJECT = re.compile(r"\breturn\s*\{\s*(?P<name>url)\b\s*(?P<colon>:\s*)?")
# An address tested only for holding an allowed one somewhere in it ("evil.com/?good.com").
_JS_HOLDS = r"\s*\.\s*(?:includes|indexOf)\s*\("
_JS_EXACT = re.compile(
    r"new URL\s*\(|\bhostname\b|\.\s*(?:origin|host)\b|\.\s*(?:has|test|startsWith)\s*\("
)
_JS_CHECK_FUNCTION = re.compile(
    r"(?:function\s+[\w$]*[Rr]edirect[\w$]*\s*\((?P<pa>[^)]*)\)"
    r"|(?:const|let|var)\s+[\w$]*[Rr]edirect[\w$]*\s*=\s*(?:async\s*)?"
    r"(?:function\s*)?\((?P<pb>[^)]*)\)[^{\n]*)\s*\{"
)
_JS_PARAM = re.compile(r"(?<![\w$:.])([A-Za-z_$][\w$]*)\s*(?=[:,=?]|$)")
_PY_REDIRECT = re.compile(
    r"(?<![\w.])(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)"
    r"\s*\(|(?<![\w])(?:flask|shortcuts)\s*\.\s*redirect\s*\("
)
_REDIRECT_CLEAN = {
    "js": calls_of(r"encodeURIComponent|encodeURI"),
    "python": calls_of(r"url_for|reverse|reverse_lazy|resolve_url|quote|quote_plus|urlencode"),
}
_REDIRECT_GUARD = re.compile(
    r"startsWith|startswith|includes\s*\(|indexOf|\.test\s*\(|\.has\s*\(|[Aa]llow|ALLOW"
    r"|[Ww]hitelist|[Ss]afe"
    r"|url_has_allowed_host_and_scheme|urlparse|urlsplit|netloc|new URL\s*\(|hostname|\.origin\b"
    r"|\bnot\s+in\b|\bin\s+[A-Z_]{3,}"
)
_NUMBER = re.compile(r"\s*\d+\s*")
_PY_KEYWORD = re.compile(r"\s*(?:url|location|to)\s*=(?!=)\s*")


def _js_leaves_unless_allowed(src: Source, offset: int, span: Span) -> bool:
    """An `if (!isOriginAllowed(body.redirectUri, ...)) throw` further up than the window of
    _guarded (cal.com's OAuth flow, 17 lines up): the code leaves unless the address is allowed."""
    floor = src.lines.span(max(1, src.line(offset) - 60), src.line(offset))[0]
    names = set(re.findall(r"[A-Za-z_$][\w$]*", src.bare[span[0] : span[1]])) - {
        "req", "request", "res", "query", "body", "params", "url",
    }  # fmt: skip
    return any(_js_if_guarded(src, n, floor, offset) for n in names)


def _redirect(src: Source) -> Iterator[Found]:
    lang = src.lang
    rule = "own-js-redirect" if lang == "js" else "own-py-redirect"
    if "edirect" not in src.bare:
        return
    targets: list[tuple[int, Span]] = []
    for call in src.calls(_JS_REDIRECT if lang == "js" else _PY_REDIRECT):
        spans = [s for s in call.args if not _NUMBER.fullmatch(src.bare[s[0] : s[1]])]
        if not spans:
            continue
        a, b = spans[0]
        if lang == "python":
            for s0, s1 in call.args:
                if keyword := _PY_KEYWORD.match(src.bare, s0, s1):
                    a, b = keyword.end(), s1
        targets.append((call.start, (a, b)))
    if lang == "js" and "@Redirect" in src.bare:  # NestJS: the method returns { url }
        for m in _JS_REDIRECT_OBJECT.finditer(src.bare):
            if not m.group("colon"):  # { url }: the name is the value
                targets.append((m.start(), m.span("name")))
                continue
            end = src.statement(m.end())[1]
            value = split_top(src.bare, m.end(), end)
            if value:
                targets.append((m.start(), (value[0][0], value[0][1])))
    for offset, span in targets:
        clean = _REDIRECT_CLEAN[lang]
        if _own_prefix(src, span) or _added_to_own(src, span, clean) or _own_base(src, span, clean):
            continue
        origin = src.dirty(*span, _REDIRECT_CLEAN[lang])
        if not origin:
            continue
        if not _guarded(src, offset, span, _REDIRECT_GUARD, 12) and not (
            lang == "js" and _js_leaves_unless_allowed(src, offset, span)
        ):
            yield src.found(rule, offset, origin)
        elif lang == "js" and _only_holds(src, offset, span):
            yield src.found("own-js-redirect-weak", offset)
    if lang == "js":
        yield from _weak_check_function(src)


def _added_to_own(src: Source, span: Span, clean: re.Pattern[str]) -> bool:
    """Whether the address is a name that starts as the app's own (reverse(...), "/search")
    and only has request data added to its end (url += "?q=" + q): the visitor fills in a
    part, not the whole."""
    name = re.fullmatch(r"\s*([A-Za-z_$][\w$]*)\s*", src.bare[span[0] : span[1]])
    added = False
    for _, a, b, appended in src.assignments(name.group(1), span[0]) if name else ():
        if appended:
            added = True
            continue
        empty = src.bare[a:b].strip().rstrip(";") in ('""', "''", "``")
        return added and not empty and not src.dirty(a, b, clean)
    return False


_HOLE_FIRST = re.compile(r"\s*[fF]?[`'\"]{1,3}(?P<hole>\$?\{[^{}`]*\})")


def _own_base(src: Source, span: Span, clean: re.Pattern[str]) -> bool:
    """Whether the address starts with a value of the app's own and a slash before anything
    of the visitor's (config.url + "/" + id, `${base}/groups/${slug}`): a path on this site."""
    a, b = span
    hole = _HOLE_FIRST.match(src.bare, a, b)
    if hole and src.clean[hole.end() : hole.end() + 1] == "/":
        return not src.dirty(hole.start("hole"), hole.end("hole"), clean)
    parts = split_top(src.bare, a, b, "+")
    if len(parts) < 2 or not src.bare[slice(*parts[0])].strip():
        return False
    slash = re.match(r"\s*['\"`]/", src.clean[slice(*parts[1])])
    return bool(slash) and not src.dirty(*parts[0], clean)


def _held(src: Source, names: set[str], a: int, b: int) -> list[int]:
    """Where, in [a, b), one of the names is tested for holding an address: another name (an
    entry of a list) or text that looks like one. `x.includes("?")` is not such a test."""
    if not names:
        return []
    listed = "|".join(sorted(re.escape(n) for n in names))
    out = []
    for call in src.calls(re.compile(rf"(?<![\w$.])(?:{listed}){_JS_HOLDS}")):
        if not (a <= call.start < b and call.args):
            continue
        text = src.literal(*call.args[0])
        if text is None or (len(text) >= 4 and ("." in text or "/" in text)):
            out.append(call.start)
    return out


def _only_holds(src: Source, offset: int, span: Span) -> bool:
    """Whether the only check above a redirect is that the address holds some text."""
    names = set(re.findall(r"[A-Za-z_$][\w$]*", src.bare[span[0] : span[1]]))
    line = src.line(offset)
    a, b = src.lines.span(line - 12, line - 1)
    named = [
        text
        for text in src.clean[a:b].splitlines()
        if any(re.search(rf"(?<![\w$]){re.escape(n)}(?![\w$])", text) for n in names)
    ]
    # Any other kind of check on the same value (an exact list, a parsed host) settles it.
    return bool(_held(src, names, a, b)) and not any(
        _REDIRECT_GUARD.search(re.sub(_JS_HOLDS, " ", text)) for text in named
    )


def _weak_check_function(src: Source) -> Iterator[Found]:
    """A function that says whether a redirect is allowed, and only looks whether the address
    holds an allowed one."""
    for m in _JS_CHECK_FUNCTION.finditer(src.bare):
        end = close_of(src.bare, m.end() - 1)
        params = _JS_PARAM.findall(m.group("pa") or m.group("pb") or "")
        if end < 0 or _JS_EXACT.search(src.bare, m.end(), end):
            continue  # the address is parsed or compared whole as well
        for at in _held(src, set(params[:3]), m.end(), end)[:1]:
            yield src.found("own-js-redirect-weak", at)


MODULE = Module(
    checks={
        "python": (_py_template, _nosql, _redirect),
        "js": (_js_template, _nosql, _redirect, _ng_trust),
        "ruby": (_rb_xss,),
        "php": (_template("own-php-template", _PHP_TEMPLATE), _php_smarty, _php_xss, _php_dom),
    },
    words={
        "python": r"[Tt]emplate|from_string|find|update_|delete_|count_documents|replace_one"
        r"|[Rr]edirect|\{%",
        "js": r"template|compile|render|find|update|delete|count|remove|replaceOne|exists"
        r"|[Rr]edirect|bypassSecurityTrust",
        "ruby": r"html_safe|raw",
        "php": r"createTemplate|Blade|fetch|display|echo|print|<\?=|<\w",
    },
)
