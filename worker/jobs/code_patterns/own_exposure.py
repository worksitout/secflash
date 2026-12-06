"""SecFlash's own line rules for what a server hands out by its settings, in JavaScript, Python and
PHP: the sign-in cookie with HttpOnly or Secure off, a folder's contents listed to visitors,
error details (a stack, the file's path, a traceback) sent to the browser or the developer error
page switched on, data answered as JSONP, an upload kept under its own name with no check of its
type, a home-made XOR cipher or a broken cipher mode, an ordinary random generator making a
secret (or, in Python, a token hashed from the clock), and a Content-Security-Policy that lets
inline scripts run. Each rule is written from the
language's and the framework's own documentation; none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Call, Found, Source
from worker.jobs.code_patterns.own_text import close_of

# Tests, examples and demos: nobody's live settings.
_NOT_SHIPPED = re.compile(
    r"(?i)test|spec\.|/e2e/|example|sample|demo|fixture|mock|conftest"
    r"|(?:^|[/_.-])(?:dev|development|local)(?:[/_.-]|$)"
)
# A cookie that signs someone in or holds their session, by its name. A CSRF token's cookie is
# read by the page's own script on purpose.
_NOT_SIGN_IN = re.compile(r"(?i)csrf|xsrf")
_SIGN_IN = re.compile(
    r"(?i)^(?:.*[._-])?(?:session|sess|sid|sessionid|token|auth|jwt|remember|login"
    r"|access[_-]?token|refresh[_-]?token)(?:[._-].*)?$|^connect\.sid$"
)


def _sign_in(name: str | None) -> bool:
    return bool(name and _SIGN_IN.search(name) and not _NOT_SIGN_IN.search(name))


def _enclosing_call(src: Source, at: int) -> tuple[str, int] | None:
    """(name, opening bracket) of the call whose brackets hold the place, through any objects
    and arrays in between; None when it is in none."""
    depth = 0
    for i in range(at - 1, max(-1, at - 3000), -1):
        ch = src.bare[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1
            elif ch == "(":
                name = re.search(r"([\w$.]+)\s*$", src.bare[max(0, i - 80) : i])
                return (name.group(1) if name else "", i)
    return None


def _first_text(src: Source, open_at: int) -> str | None:
    """The text of a call's first argument when it is a string literal."""
    close = close_of(src.bare, open_at)
    if close < 0:
        return None
    m = re.match(r"\s*(['\"`])([^'\"`\n]*)\1\s*,", src.clean[open_at + 1 : close + 1])
    return m.group(2) if m else None


# --- the sign-in cookie --------------------------------------------------------------------------

_JS_OFF = re.compile(r"(?<![\w$])['\"]?(?:httpOnly|httponly|secure)['\"]?\s*:\s*false\b")
_JS_SESSION_CALL = re.compile(
    r"(?:^|\.)(?:session|expressSession|cookieSession|register|use|fastifySession|secureSession)$"
)
_JS_COOKIE_CALL = re.compile(r"(?:^|\.)(?:cookie|setCookie|set)$")


def _js_cookie(src: Source) -> Iterator[Found]:
    """httpOnly: false or secure: false in a session middleware's settings, or on a cookie set
    under a sign-in name."""
    for m in _JS_OFF.finditer(src.bare):
        call = _enclosing_call(src, m.start())
        if call is None:
            continue
        name, open_at = call
        if _JS_SESSION_CALL.search(name):
            first = src.bare[open_at + 1 : open_at + 200].lstrip()
            if name.endswith(("register", "use")) and not re.match(r"(?i)\w*session", first):
                continue
            yield src.found("own-js-cookie", m.start())
        elif _JS_COOKIE_CALL.search(name) and _sign_in(_first_text(src, open_at)):
            yield src.found("own-js-cookie", m.start())


_PY_SETTING_OFF = re.compile(
    r"(?m)^[ \t]*(?:[\w.]+\s*\[\s*['\"])?(?P<name>(?:SESSION|REMEMBER)_COOKIE_(?:HTTPONLY|SECURE))"
    r"(?:['\"]\s*\])?\s*=\s*False\b"
    r"|\b(?P<kw>(?:SESSION|REMEMBER)_COOKIE_(?:HTTPONLY|SECURE))\s*=\s*False\b"
)
_PY_SET_COOKIE = re.compile(r"\.\s*set_cookie\s*\(")


def _py_cookie(src: Source) -> Iterator[Found]:
    """Flask's and Django's session cookie settings switched off, and a sign-in cookie set
    without HttpOnly (both frameworks leave it off unless asked)."""
    for m in _PY_SETTING_OFF.finditer(src.clean):
        first = m.start() + len(m.group(0)) - len(m.group(0).lstrip())
        if src.is_code(first if m.group("name") else m.start("kw")):
            yield src.found("own-py-cookie", m.start())
    for call in src.calls(_PY_SET_COOKIE):
        name = src.literal(*call.args[0]) if call.args else None
        if not _sign_in(name):
            continue
        text = src.clean[call.open : call.close]
        emptied = len(call.args) > 1 and src.literal(*call.args[1]) == ""
        if emptied or re.search(r"\b(?:expires|max_age)\s*=\s*0\b", text):
            continue  # the cookie is being deleted
        if re.search(r"\bhttponly\s*=\s*False\b|\bsecure\s*=\s*False\b", text) or not re.search(
            r"\bhttponly\s*=", text
        ):
            yield src.found("own-py-cookie", call.start)


# --- a folder's contents listed ------------------------------------------------------------------

_SERVE_INDEX_USED = re.compile(r"""['"]serve-index['"]""")
_SERVE_INDEX_NAME = re.compile(
    r"(?:import\s+(\w+)\s+from|(\w+)\s*=\s*require)\s*\(?\s*['\"]serve-index['\"]"
)
_FASTIFY_STATIC = re.compile(r"""['"](?:@fastify/static|fastify-static)['"]""")
_LIST_ON = re.compile(r"(?<![\w$])list\s*:\s*(?:true|\{)")


def _js_listing(src: Source) -> Iterator[Found]:
    if _SERVE_INDEX_USED.search(src.clean):
        names = {n for pair in _SERVE_INDEX_NAME.findall(src.clean) for n in pair if n}
        names |= {"serveIndex", "serve_index"}
        rx = re.compile(rf"(?<![\w$.])(?:{'|'.join(sorted(map(re.escape, names)))})\s*\(")
        for call in src.calls(rx):
            yield src.found("own-js-listing", call.start)
    if _FASTIFY_STATIC.search(src.clean):
        for m in _LIST_ON.finditer(src.bare):
            yield src.found("own-js-listing", m.start())


_PY_LISTING = re.compile(r"['\"]?\bshow_indexes['\"]?\s*[=:]\s*True\b|\bSimpleHTTPRequestHandler\b")


def _py_listing(src: Source) -> Iterator[Found]:
    for m in _PY_LISTING.finditer(src.clean):
        if src.is_code(m.start()):
            yield src.found("own-py-listing", m.start())


# --- error details sent to the browser -----------------------------------------------------------

_ERRORHANDLER_USED = re.compile(r"""['"]errorhandler['"]""")
_JS_DEV_CHECK = re.compile(r"(?i)development|NODE_ENV|isDev|\bdev\b|!\s*production")
_JS_RESPONSE = re.compile(
    r"(?<![\w$])(?:res|response|reply)\s*(?:\.\s*status\s*\([^()]*\)\s*)?\.\s*(?:json|send|end"
    r"|write|jsonp)\s*\(|new\s+\w*Exception\s*\("
)
_JS_TOLD = re.compile(r"(?<![\w$])__(?:filename|dirname)\b|\.\s*stack\b")
# The value's own guard, read back to the property it fills: production gets nothing
# (IS_PRODUCTION ? undefined : err.stack, cal.com's webhooks) or only development gets it
# (isDev ? err.stack : undefined, NODE_ENV === "development" && { stack }).
_JS_PROD_HIDES = re.compile(
    r"(?i)prod\w*['\"]?\s*\)?\s*\?\s*(?:undefined|null|void\s+0|''|\"\"|\{\s*\}|\[\s*\])\s*:[^,;]*$"
)
_JS_DEV_SHOWS = re.compile(
    r"(?i)(?:(?:\b|is)dev\w*|development['\"]?|!\s*[\w.]*prod\w*)\s*\)?\s*(?:\?[^,:;]*|&&[^,;]*)$"
)


def _js_dev_only(src: Source, call: Call, at: int) -> bool:
    """Whether the stack or path at `at` is shown only outside production, by the guard
    written right where the value is chosen."""
    before = src.clean[max(call.open, at - 160) : at]  # bare blanks the "development" text
    return bool(_JS_PROD_HIDES.search(before.rsplit(",", 1)[-1]) or _JS_DEV_SHOWS.search(before))


def _js_errors(src: Source) -> Iterator[Found]:
    """The errorhandler middleware (stack traces for every visitor) used outside a check for
    development, and a stack or the code's own file path put into a response."""
    if _ERRORHANDLER_USED.search(src.clean):
        for m in re.finditer(r"(?<![\w$.])errorhandler\s*\(", src.bare):
            above = src.window(src.line(m.start()), 3, clean=True)
            if not _JS_DEV_CHECK.search(above):
                yield src.found("own-js-errors", m.start())
    for call in src.calls(_JS_RESPONSE):
        told = _JS_TOLD.search(src.bare, call.open, call.close)
        if told and not _js_dev_only(src, call, told.start()):
            yield src.found("own-js-errors", told.start())


_PY_TRACE = re.compile(r"\btraceback\s*\.\s*(?:format_exc|format_exception|format_tb)\s*\(")
_PY_ANSWER = re.compile(
    r"^\s*return\b|(?<![\w.])(?:jsonify|Response|HttpResponse|JsonResponse|make_response"
    r"|JSONResponse|HTMLResponse|PlainTextResponse)\s*\("
)
_DJANGO_SETTINGS = re.compile(r"(?:^|/)settings(?:/[^/]+)?\.py$|(?:^|/)settings\.py$")


def _py_errors(src: Source) -> Iterator[Found]:
    for m in _PY_TRACE.finditer(src.bare):
        start, _ = src.statement(m.start())
        if _PY_ANSWER.search(src.bare[start : m.start()]):
            yield src.found("own-py-errors", m.start())
    if _DJANGO_SETTINGS.search(src.rel):
        for m in re.finditer(r"(?m)^DEBUG\s*=\s*True\b", src.bare):
            yield src.found("own-py-errors", m.start())


_PHP_DISPLAY = re.compile(
    r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*(?:1|true|['\"](?:1|on|On|ON|stdout)['\"])\s*\)"
)
_PHP_TRACE_OUT = re.compile(
    r"(?<![\w$>:])(?:echo|print|print_r|var_dump|die|exit)\b[^;\n]*\$\w+\s*->\s*getTraceAsString\s*\("
    r"|(?<![\w$>:])(?:print_r|var_dump)\s*\(\s*\$(?:e|ex|exception|err|error)\b"
)


def _php_errors(src: Source) -> Iterator[Found]:
    for rx in (_PHP_DISPLAY, _PHP_TRACE_OUT):
        for m in rx.finditer(src.clean):
            if src.is_code(m.start()):
                yield src.found("own-php-errors", m.start())


# --- JSONP ---------------------------------------------------------------------------------------

_JSONP = re.compile(r"(?<![\w$])(?:res|response|reply)\s*\.\s*jsonp\s*\(")


def _js_jsonp(src: Source) -> Iterator[Found]:
    for call in src.calls(_JSONP):
        yield src.found("own-js-jsonp", call.start)


# --- uploads kept under their own name -----------------------------------------------------------

# A check of the file's extension (or a name the app makes): pathinfo, the text after the last
# dot, a pattern on the name, a list of allowed endings, a content check of the image.
_PHP_EXT_CHECK = re.compile(
    r"PATHINFO_EXTENSION|strrpos\s*\([^;\n]*['\"]\.['\"]|preg_match\s*\([^;\n]*\\\.|getimagesize"
    r"|finfo_|mime_content_type|exif_imagetype|in_array\s*\(\s*\$\w*ext"
)
_PHP_NAME = re.compile(r"\$_FILES\s*\[[^\]\n]*\]\s*\[\s*['\"]name['\"]\s*\]")
_PHP_MOVE = re.compile(r"(?<![\w$>:])move_uploaded_file\s*\(")


def _php_upload(src: Source) -> Iterator[Found]:
    """move_uploaded_file() to a path made of the name the browser sent, with no check of the
    file's extension or content: a .php file uploaded lands where it can be run."""
    for call in src.calls(_PHP_MOVE):
        if len(call.args) < 2:
            continue
        a, b = call.args[1]
        spans = [(a, b)]
        for _ in range(3):  # the path, and what its names were given above
            for x, y in list(spans):
                for n in re.findall(r"\$\w+", src.bare[x:y]):
                    spans += [(va, vb) for _, va, vb, _ in src.assignments(n, x)[:3]]
            spans = list(dict.fromkeys(spans))
        text = " ".join(src.clean[x:y] for x, y in spans)
        if not _PHP_NAME.search(text):
            continue
        before = src.window(src.line(call.start), 40, clean=True)
        if not _PHP_EXT_CHECK.search(before):
            yield src.found("own-php-upload", call.start)


_PY_SAVE = re.compile(r"\.\s*save\s*\(|(?<![\w.])open\s*\(")
_PY_EXT_CHECK = re.compile(
    r"allowed_file|ALLOWED_EXTENSIONS|ALLOWED_TYPES|splitext|rsplit\s*\(\s*['\"]\.['\"]"
    r"|\.endswith\s*\(\s*\(|imghdr|filetype\.|magic\.|Image\.open|secure_filename"
)


def _py_upload(src: Source) -> Iterator[Found]:
    """An upload saved under the name the browser sent (file.filename), with no check of its
    extension and no secure_filename()."""
    if ".filename" not in src.bare or _PY_EXT_CHECK.search(src.clean):
        return
    for call in src.calls(_PY_SAVE):
        if call.args and re.search(r"\b\w+\s*\.\s*filename\b", src.bare[slice(*call.args[0])]):
            yield src.found("own-py-upload", call.start)


_MULTER_NAME = re.compile(r"\bfilename\s*(?::|\()[^}]*?\boriginalname\b", re.S)
_JS_EXT_CHECK = re.compile(r"extname\s*\(|fileFilter|mimetype\s*(?:===|!==|\.match|\.startsWith)")


def _js_upload(src: Source) -> Iterator[Found]:
    """multer's diskStorage told to keep the name the browser sent, with no check of the type."""
    if "diskStorage" not in src.bare or _JS_EXT_CHECK.search(src.clean):
        return
    for m in _MULTER_NAME.finditer(src.bare):
        yield src.found("own-js-upload", m.start())


# --- home-made and broken ciphers ----------------------------------------------------------------

_PHP_XOR = re.compile(
    r"\$\w+\s*\[[^\]\n]+\]\s*\^\s*\$\w*(?:key|Key|KEY|secret|pass)\w*\s*\[[^\]\n]+\]"
    r"|chr\s*\(\s*ord\s*\([^()]*\)\s*\^\s*ord\s*\("
)
_PHP_WEAK_CIPHER = re.compile(
    r"(?i)openssl_(?:en|de)crypt\s*\([^;]*?['\"](?:[\w-]*-ecb|des(?:-[\w-]+)?|rc4(?:-[\w-]+)?"
    r"|bf(?:-[\w-]+)?)['\"]|\bmcrypt_\w+\s*\(|\bMCRYPT_(?:DES|MODE_ECB)\b"
)


def _php_crypto(src: Source) -> Iterator[Found]:
    for m in _PHP_XOR.finditer(src.bare):
        yield src.found("own-php-xor", m.start())
    for m in _PHP_WEAK_CIPHER.finditer(src.clean):
        if src.is_code(m.start()):
            yield src.found("own-php-weak-cipher", m.start())


# --- an ordinary random generator making a secret ------------------------------------------------

_SENSITIVE = (
    r"(?i:otp|token|password|passwd|pwd|secret|nonce|salt|session_?id|sid|reset|pin|csrf"
    r"|verif\w*|api_?key|auth_?code|\w+_(?:code|key))"
)
_PY_RANDOM = re.compile(
    r"(?<![\w.])random\s*\.\s*(?:random|randint|randrange|choice|choices|sample|getrandbits"
    r"|uniform)\s*\("
)
_PHP_RANDOM = re.compile(r"(?<![\w$>:])(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\(")
_ASSIGNED = re.compile(
    rf"(?:^|[\s(,{{.])(?:\$|self\.|this\.)?(?:\w*_)?{_SENSITIVE}(?:_\w*)?\s*(?:\.?=)(?![=>])"
)
_KEYED = re.compile(rf"""['"](?:\w*_)?{_SENSITIVE}(?:_\w*)?['"]\s*(?::|=>|\]\s*=)""")


def _random(rule: str, rx: re.Pattern[str]) -> "Check":
    def check(src: Source) -> Iterator[Found]:
        for m in rx.finditer(src.bare):
            start, _ = src.statement(m.start())
            head = src.clean[start : m.start()]
            if _ASSIGNED.search(head) or _KEYED.search(head):
                yield src.found(rule, m.start())

    return check


# A token made by hashing or encoding the clock (and what else the caller knows: an email, a user
# id): anyone who knows roughly when it was made can make it too. A hash hides nothing here.
_PY_CLOCK = re.compile(
    r"(?<![\w.])(?:(?:datetime|date|timezone)\s*\.\s*(?:now|utcnow|today)|time\s*\.\s*time(?:_ns)?"
    r"|(?:uuid\s*\.\s*)?uuid1)\s*\("
)
_PY_DIGEST = re.compile(
    r"(?<![\w])(?:hashlib\s*\.\s*\w+|md5|sha1|sha224|sha256|sha384|sha512|b64encode"
    r"|urlsafe_b64encode)\s*\("
)
# A real random source in the same statement: the clock is only mixed in.
_PY_STRONG = re.compile(r"\bsecrets\s*\.|\burandom\s*\(|\buuid4\s*\(|SystemRandom|\brandom\s*\.")


def _py_clock_token(src: Source) -> Iterator[Found]:
    for m in _PY_CLOCK.finditer(src.bare):
        start, end = src.statement(m.start())
        head, whole = src.clean[start : m.start()], src.bare[start:end]
        if not (_ASSIGNED.search(head) or _KEYED.search(head)):
            continue
        if _PY_DIGEST.search(whole) and not _PY_STRONG.search(whole):
            yield src.found("own-py-clock-token", m.start())


# --- a policy that lets inline scripts run -------------------------------------------------------

_CSP_TEXT = re.compile(r"script-src[^;'\"`]*(?:'[\w+/=-]+'[^;'\"`]*)*", re.I)
_FIXED_NONCE = re.compile(r"'nonce-[A-Za-z0-9+/=_-]{8,}'")
_HASHED = re.compile(r"'(?:nonce-|sha(?:256|384|512)-|strict-dynamic)")


def _csp(rule: str) -> "Check":
    def check(src: Source) -> Iterator[Found]:
        if "script-src" not in src.clean:
            return
        for m in re.finditer(r"script-src[^\n;]*", src.clean):
            if src.is_code(m.start()):
                continue  # the policy is text in a string, never code
            policy = m.group(0)
            loose = "'unsafe-inline'" in policy and not _HASHED.search(policy)
            if loose or _FIXED_NONCE.search(policy):
                yield src.found(rule, m.start())

    return check


Check = Callable[[Source], Iterator[Found]]


def _shipped(check: Check) -> Check:
    """The check, for files that ship: a test's, an example's or a local setting's choice is
    nobody's live one."""

    def run(src: Source) -> Iterator[Found]:
        if not _NOT_SHIPPED.search(src.rel):
            yield from check(src)

    return run


MODULE = Module(
    checks={
        "js": tuple(
            map(
                _shipped,
                (_js_cookie, _js_listing, _js_errors, _js_jsonp, _js_upload, _csp("own-js-csp")),
            )
        ),
        "python": tuple(
            map(
                _shipped,
                (
                    _py_cookie,
                    _py_listing,
                    _py_errors,
                    _py_upload,
                    _random("own-py-random", _PY_RANDOM),
                    _py_clock_token,
                    _csp("own-py-csp"),
                ),
            )
        ),
        "php": tuple(
            map(
                _shipped,
                (
                    _php_errors,
                    _php_upload,
                    _php_crypto,
                    _random("own-php-random", _PHP_RANDOM),
                    _csp("own-php-csp"),
                ),
            )
        ),
    },
    words={
        "js": r"httpOnly|httponly|secure|serve-index|fastify|errorhandler|__filename|__dirname"
        r"|\.stack\b|jsonp|diskStorage|script-src",
        "python": r"COOKIE_|set_cookie|show_indexes|SimpleHTTPRequestHandler|traceback|DEBUG"
        r"|filename|random|script-src|hashlib|hexdigest|b64encode|uuid1",
        "php": r"display_errors|getTraceAsString|print_r|var_dump|move_uploaded_file|\^|openssl_"
        r"|mcrypt|rand|uniqid|str_shuffle|script-src",
    },
)
