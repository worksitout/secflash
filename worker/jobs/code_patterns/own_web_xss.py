"""SecFlash's own line rules that follow request data into HTML: what a PHP page prints and the
HTML text it builds (also a database row's field printed as stored), a page's own script that
writes the address bar into the page, Rails html_safe and raw, and Angular's bypassSecurityTrust.
Written from the language's and the framework's own documentation, like the rest of own_web.
Uses: re, .own_follow (Source, Found), .own_text (calls_of).
Used by: worker.jobs.code_patterns.own_web (MODULE), .own_views (the Ruby and PHP escaping
patterns).
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import calls_of

PHP_ESCAPES = calls_of(
    r"htmlspecialchars|htmlentities|strip_tags|json_encode|urlencode|rawurlencode"
    r"|http_build_query|number_format|e|esc_html|esc_attr|esc_url|esc_js|esc_textarea|wp_kses\w*"
    r"|sanitize_\w+|filter_var|filter_input|md5|sha1|hash|base64_encode|bin2hex|date|preg_match"
    r"|strcmp|purify|clean|escape\w*|h|session_id|nl2br\s*\(\s*htmlspecialchars"
)
_PHP_ECHO = re.compile(r"(?<![\w$>:])(?:echo|print|printf)\b|<\?=")
_PHP_BUILDS = re.compile(r"\s*(?:return\b|\$[\w>\-\[\]'\" ]+?\.?=(?![=>]))")
_TAG_IN_TEXT = re.compile(r"<\s*/?[a-zA-Z!]")


def _php_xss(src: Source) -> Iterator[Found]:
    """Request data in what a page prints, and in text with HTML tags that the code builds
    (the page that prints it is often another file)."""
    done: set[int] = set()
    for m in _PHP_ECHO.finditer(src.bare):
        start, end = src.statement(m.end())
        if start in done:
            continue
        done.add(start)
        if origin := src.dirty(m.end(), end, PHP_ESCAPES):
            yield src.found("own-php-xss", m.start(), origin)
        elif _php_stored(src, m.end(), end):
            yield src.found("own-php-xss-value", m.start())
    for m in _TAG_IN_TEXT.finditer(src.clean):
        if src.is_code(m.start()):
            continue
        start, end = src.statement(m.start())
        built = _PHP_BUILDS.match(src.bare, start, end)
        if start in done or built is None:
            continue
        before = src.bare[built.end() : m.start()]
        if before.count("(") > before.count(")"):
            continue  # the tag is handed to a function (a filter's pattern), not built into text
        done.add(start)
        lead = len(src.bare[start:end]) - len(src.bare[start:end].lstrip())
        if origin := src.dirty(built.end(), end, PHP_ESCAPES):
            yield src.found("own-php-xss", start + lead, origin)
        elif _php_stored(src, built.end(), end):
            yield src.found("own-php-xss-value", start + lead)


# A row read from the database (mysqli, PDO, pg): text a visitor may have stored earlier.
_PHP_ROW = re.compile(
    r"(?<![\w$>:])(?:mysqli?_fetch_(?:row|assoc|array|object)|pg_fetch_(?:row|assoc|array|object))"
    r"\s*\(|->\s*(?:fetch|fetch_row|fetch_assoc|fetch_array|fetch_object|fetchAll|fetchObject"
    r"|fetchColumn)\s*\("
)
# Fields that hold a number, a date or a yes/no by their name: nothing a browser runs.
_PHP_FIELD = re.compile(r"\$\w+\s*(\[[^\]\n]*\]|->\s*\w+)(?!\s*\()")
_PHP_PLAIN_FIELD = re.compile(
    r"(?i)(?:\[\s*['\"]?|->\s*)(?:\w*_)?(?:id|count|total|num|number|qty|quantity|price|amount"
    r"|date|time|created|updated|year|age|size|status|active|enabled)(?:_at|_on)?(?:['\"]?\s*\])?"
)


def _php_stored(src: Source, a: int, b: int) -> bool:
    """Whether the expression prints a field of a database row as it was stored."""
    if "fetch" not in src.bare:
        return False
    fields = _PHP_FIELD.findall(src.clean[a:b])
    if fields and all(_PHP_PLAIN_FIELD.fullmatch(f) for f in fields):
        return False
    return bool(src.dirty(a, b, PHP_ESCAPES, _PHP_ROW))


# A page's own script that writes the address bar into the page (inside PHP's text).
_DOM_WRITE = re.compile(r"document\s*\.\s*write(?:ln)?\s*\(|\.\s*(?:inner|outer)HTML\s*\+?=(?!=)")
_DOM_ADDRESS = re.compile(
    r"\blocation\s*\.\s*(?:href|hash|search)\b|\bdocument\s*\.\s*(?:URL|documentURI)\b"
)
_DOM_NAME = re.compile(r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=([^;\n]*)")
_DOM_CLEAN = re.compile(r"encodeURI|escape|sanitize|DOMPurify|textContent|innerText")


def _php_dom(src: Source) -> Iterator[Found]:
    if "location" not in src.clean and "document.URL" not in src.clean:
        return
    for m in _DOM_WRITE.finditer(src.clean):
        end = src.clean.find("\n", m.end())
        text = src.clean[m.end() : end if end >= 0 else len(src.clean)]
        above = src.window(src.line(m.start()), 6, clean=True)
        from_address = {
            name for name, value in _DOM_NAME.findall(above) if _DOM_ADDRESS.search(value)
        }
        used = _DOM_ADDRESS.search(text) or any(
            re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", text) for n in from_address
        )
        if used and not _DOM_CLEAN.search(text):
            yield src.found("own-php-xss", m.start())


RB_ESCAPES = calls_of(
    r"h|html_escape|sanitize|strip_tags|escape_once|escapeHTML|escape_html|to_json|json_escape"
)
RB_SAFE = re.compile(r"\.\s*html_safe\b")
RB_HARMLESS_END = re.compile(r"\.\s*(?:to_json|to_i|to_f|size|length|count|inspect)\s*$")
RB_RAW = re.compile(r"(?<![\w.:@])raw[ (]")


def _rb_xss(src: Source) -> Iterator[Found]:
    for m in RB_SAFE.finditer(src.bare):
        start = src.statement(m.start())[0]
        if RB_HARMLESS_END.search(src.bare[start : m.start()]):
            continue  # JSON text or a number: nothing a browser reads as a tag
        if origin := src.dirty(start, m.start(), RB_ESCAPES):
            yield src.found("own-rb-xss", m.start(), origin)
    for m in RB_RAW.finditer(src.bare):
        if origin := src.dirty(m.end(), src.statement(m.end())[1], RB_ESCAPES):
            yield src.found("own-rb-xss", m.start(), origin)


_NG_TRUST = re.compile(r"\.\s*bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(")


_NG_CHECKED = re.compile(r"(?i)allowed|allowlist|whitelist|DOMPurify|\.\s*sanitize\s*\(|\.origin\b")


def _ng_trust(src: Source) -> Iterator[Found]:
    for call in src.calls(_NG_TRUST):
        if not call.args or src.literal(*call.args[0]) is not None:
            continue
        # Trusted only after a check of where it points (an allowed origin) or a cleaning.
        if not _NG_CHECKED.search(src.window(src.line(call.start), 8, clean=True)):
            yield src.found("own-js-trust", call.start)
