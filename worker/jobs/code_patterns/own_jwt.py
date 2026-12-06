"""SecFlash's own line rules for sign-in tokens (JWT) and the secrets that sign them: tokens read
without a signature check, with "none" allowed, checked with a key or an algorithm the token
itself names, or signed with a short secret written in the code; and the framework's own secret
(Flask's or Django's SECRET_KEY) written in the code, which signs the session cookie: filed as a
key in the code, unless a file of the repo signs tokens with it too (a second pass over the
repo); and a key or secret written into a Rails app's settings (config/initializers). Each rule
is written from the library's and the framework's own documentation; none comes from another
scanner's rule set.
Uses: re, .own (Module), .own_follow (Call, Found, Source).
Used by: worker.jobs.code_patterns.own, .own_config and .own_exposure (NOT_LIVE, SHORT_SECRET).
"""

import re
from collections.abc import Iterator
from dataclasses import replace

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Call, Found, Source

SHORT_SECRET = 32  # characters; a signing secret this short written in the code can be guessed

# --- sign-in tokens (JWT) ---------------------------------------------------------------------

_JS_JWT = re.compile(r"(?i)jsonwebtoken|\bjwt\b|jose")
_JS_NONE = re.compile(r"(?i)algorithms?\s*:\s*(?:\[[^\]]*)?['\"]none['\"]")
_JS_DECODE = re.compile(r"(?<![\w$])(?:jwt|jsonwebtoken|JWT)\s*\.\s*decode\s*\(")
_JS_SIGN = re.compile(r"(?<![\w$])(?:jwt|jsonwebtoken|JWT)\s*\.\s*(?:sign|verify)\s*\(")
_JS_SECRET_OPTION = re.compile(r"secretOrKey\s*:\s*(['\"])([^'\"\n]*)\1")
_PY_DECODE = re.compile(r"(?<![\w.])jwt\s*\.\s*decode\s*\(")
_PY_CODEC = re.compile(r"(?<![\w.])jwt\s*\.\s*(?:encode|decode)\s*\(")
_PY_OPTION_OFF = re.compile(r"['\"]verify_signature['\"]\s*:\s*False")
_PY_NO_VERIFY = re.compile(r"(?<![\w.])verify\s*=\s*False")
_PY_NONE = re.compile(r"(?i)algorithms?\s*=\s*\[?[^\]\n]*['\"]none['\"]")
_PY_KEY = re.compile(r"\s*key\s*=(?!=)\s*")
_PY_DEF = re.compile(r"(?m)^([ \t]*)(?:async\s+)?def\s")
_RB_DECODE = re.compile(r"(?<![\w:])JWT\s*\.\s*decode\s*\(")
_RB_CODEC = re.compile(r"(?<![\w:])JWT\s*\.\s*(?:encode|decode)\s*\(")
_PHP_CODEC = re.compile(r"(?<![\w$])JWT\s*::\s*(?:encode|decode)\s*\(")
_NONE_WORD = re.compile(r"(?i)['\"]none['\"]")


def _short(src: Source, a: int, b: int) -> bool:
    """A string literal (or a name given one in this file) too short to be a signing secret."""
    value = src.literal(a, b)
    return value is not None and len(value) < SHORT_SECRET


# A token whose header says "none" let through: the branch hands something back instead of
# refusing.
_JS_ALG_IS_NONE = re.compile(r"(?i)\.\s*alg\s*={2,3}\s*['\"]none['\"]")
_JS_REFUSES = re.compile(
    r"(?i)\bthrow\b|reject|\b40[013]\b|unauthor|forbidden|invalid|denied"
    r"|return\s+(?:false|null|undefined)\b|return\s*;"
)
# jwt-simple: decode(token, key, noVerify, algorithm).
_JS_SIMPLE = re.compile(r"['\"]jwt-simple['\"]")
_JS_SIMPLE_DECODE = re.compile(r"(?<![\w$])(?:[\w$]+\s*\.\s*)?decode\s*\(")
# The key, the place to fetch it from, or the algorithm, read from the token's own header.
_JS_HEADER = r"[\w$]*[Hh]eader[\w$]*\s*\??\.\s*"
_JS_HEADER_KEY = re.compile(
    rf"(?:=|\(|,)\s*(?:await\s+)?{_JS_HEADER}(?:jku|x5u|x5c|jwk)\s*(?=[;,)\n]|$)"
)
_JS_HEADER_ALG = re.compile(rf"{_JS_HEADER}alg\b")
_JS_CHECKS_TOKEN = re.compile(r"(?<![\w$])(?:[\w$]+\s*\.\s*)?(?:decode|verify|jwtVerify)\s*\(")
_JS_LISTED = re.compile(r"(?i)allow|whitelist|trusted|known|startsWith|includes\s*\(")
_JS_EXPRESS_JWT = re.compile(
    r"(?:import\s+(?P<a>[\w$]+)\s+from\s+|import\s*\{[^}]*?(?P<b>[\w$]+)\s*\}\s*from\s+"
    r"|(?:const|let|var)\s+(?:(?P<c>[\w$]+)|\{[^}]*?(?P<d>[\w$]+)\s*\})\s*=\s*require\s*\(\s*)"
    r"['\"]express-jwt['\"]"
)


def _js_jwt_header(src: Source) -> Iterator[Found]:
    """Tokens that vouch for themselves: "none" let through, the key or the algorithm taken
    from the token's header, express-jwt left to believe the header's algorithm."""
    for m in _JS_ALG_IS_NONE.finditer(src.clean):
        line = src.line(m.start())
        if src.is_code(m.start()) and not _JS_REFUSES.search(src.window(line, 0, 3, clean=True)):
            yield src.found("own-js-jwt-none", m.start())
    for m in _JS_HEADER_KEY.finditer(src.bare):
        if not _JS_LISTED.search(src.window(src.line(m.start()), 0, 6)):
            yield src.found("own-js-jwt-header", m.start() + 1)
    for call in src.calls(_JS_CHECKS_TOKEN):
        if any(_JS_HEADER_ALG.search(src.bare[a:b]) for a, b in call.args[1:]):
            yield src.found("own-js-jwt-header", call.start)
    if _JS_SIMPLE.search(src.clean):
        for call in src.calls(_JS_SIMPLE_DECODE):
            if len(call.args) >= 3 and src.bare[slice(*call.args[2])].strip() == "true":
                yield src.found("own-js-jwt-noverify", call.start)
    names = {name for m in _JS_EXPRESS_JWT.finditer(src.clean) for name in m.groups() if name}
    for name in sorted(names):
        for call in src.calls(re.compile(rf"(?<![\w$.]){re.escape(name)}\s*\(")):
            options = src.bare[call.open : call.close]
            if "Math.random" in options:
                continue  # a secret nobody knows: the guard that refuses every token
            if re.search(r"\bsecret\b", options) and "algorithms" not in options:
                yield src.found("own-js-jwt-header", call.start)


def _js_jwt(src: Source) -> Iterator[Found]:
    if not _JS_JWT.search(src.clean):
        return
    yield from _js_jwt_header(src)
    for m in _JS_NONE.finditer(src.clean):
        if src.is_code(m.start()):
            yield src.found("own-js-jwt-none", m.start())
    if not re.search(r"\.\s*verify\s*\(|jwtVerify\s*\(", src.bare):
        # The file reads tokens and never checks one: what decode returns is anyone's claim.
        for call in src.calls(_JS_DECODE):
            if call.args and (origin := src.dirty(*call.args[0])):
                yield src.found("own-js-jwt-noverify", call.start, origin)
    for call in src.calls(_JS_SIGN):
        if len(call.args) >= 2 and _short(src, *call.args[1]):
            yield src.found("own-js-jwt-secret", call.start)
    for m in _JS_SECRET_OPTION.finditer(src.clean):
        if src.is_code(m.start()) and len(m.group(2)) < SHORT_SECRET:
            yield src.found("own-js-jwt-secret", m.start())


# The secret a framework signs sessions and tokens with, set to a short text in the code:
# app.config["SECRET_KEY"] = "...", SECRET_KEY = "..." in a settings file, JWT_SECRET_KEY.
_PY_SECRET_SET = re.compile(
    r"(?m)^[ \t]*(?:[\w.]+\s*\[\s*['\"](?:JWT_)?SECRET(?:_KEY)?['\"]\s*\]"
    r"|(?:JWT_)?SECRET_KEY|JWT_SECRET|\w+\.secret_key)\s*(?::\s*str\s*)?=\s*"
    # ... or the fallback of a value read from the environment: getenv("X", "..."), or "..."
    r"(?:os\s*\.\s*(?:getenv|environ\s*\.\s*get)\s*\(\s*['\"][^'\"\n]*['\"]\s*(?:,|\)\s*or\s)\s*)?"
    r"(['\"])([^'\"\n]*)\1\s*\)?[ \t]*$"
)
NOT_LIVE = re.compile(r"(?i)test|local|dev|example|sample|demo|fixture|conftest")
# The framework's own secret (Flask's SECRET_KEY, the same as app.secret_key; Django's
# SECRET_KEY) signs the session cookie: a key for cookies, unless a token is signed with it too.
# One named for tokens (JWT_SECRET_KEY) is the token's.
_PY_FRAMEWORK_SECRET = re.compile(r"(?i)(?<![\w])(secret_key|secret)(?![\w])")
_PY_COOKIE_KEY, _PY_TOKEN_KEY = "own-py-cookie-key", "own-py-jwt-key-used?"  # the second: a note


def _secret_name(text: str) -> str:
    """The framework secret a piece of code names, as one word ("secret_key", "secret"); ""
    when it names none or one made for tokens."""
    if "jwt" in text.lower():
        return ""
    m = _PY_FRAMEWORK_SECRET.search(text)
    return m.group(1).lower() if m else ""


def _py_secret(src: Source) -> Iterator[Found]:
    if NOT_LIVE.search(src.rel):
        return
    for m in _PY_SECRET_SET.finditer(src.clean):
        above = src.window(src.line(m.start()), 15)
        if (
            src.is_code(m.start(1))
            and len(m.group(2)) < SHORT_SECRET
            and not re.search(r"(?i)class\s+\w*(?:test|dev|local)|def\s+\w*test", above)
        ):
            name = _secret_name(src.clean[m.start() : m.start(1)])
            if name:
                yield src.found(_PY_COOKIE_KEY, m.start(), tag=name)
            else:
                yield src.found("own-py-jwt-secret", m.start())


def _py_secret_in_tokens(src: Source, call: Call) -> Iterator[Found]:
    """A note for the second pass: this token call signs or checks with the framework's own
    secret, so a short one written in the code is a token's secret too (_py_settle)."""
    for a, b in call.args[1:]:
        if name := _secret_name(src.clean[a:b]):
            yield src.found(_PY_TOKEN_KEY, call.start, tag=name)


def _py_unchecked(src: Source, call: Call) -> bool:
    text = src.clean[call.open : call.close]
    return bool(_PY_NO_VERIFY.search(text) or _PY_OPTION_OFF.search(text))


# What a yes-or-no function hands back: True, False, None or a comparison.
_YES_NO = re.compile(r"\s*(?:True|False|None|not\b.*|bool\(.*|.*(?:==|!=|\bin\b|\bis\b).*)?\s*")


def _py_peek(src: Source, call: Call, checked_too: bool) -> bool:
    """An unchecked read kept in a name that is only looked into (payload.get("owner")), never
    handed back or passed on whole: a look at the issuer or key id to pick how to check the
    token. It counts when the same file checks tokens with a key, or when the function only
    answers yes or no (Saleor's is_saleor_token): neither hands a claim on as the user. Returning
    the payload, passing it on or returning one of its claims is a real read."""
    start = src.bare.rfind("\n", 0, call.start) + 1
    head = re.fullmatch(r"[ \t]*(\w+)\s*=\s*", src.bare[start : call.start])
    if not head:
        return False
    name = re.escape(head.group(1))
    defs = list(_PY_DEF.finditer(src.bare, max(0, start - 6000), start))
    if not defs:
        return False
    floor = len(defs[-1].group(1))  # the rest of the function, past a try: or an if:
    block: list[str] = []
    for line in src.bare[call.close :].split("\n")[1:60]:
        if line.strip() and len(line) - len(line.lstrip()) <= floor:
            break
        block.append(line)
    body = "\n".join(block)
    handed = rf"\breturn\s+{name}\b|[(,=]\s*{name}\s*[,)\n]|\*\*{name}\b"
    if not re.search(rf"\b{name}\s*[.\[]", body) or re.search(handed, body):
        return False
    whole = src.bare[defs[-1].start() : call.start] + body
    answers = re.findall(r"\breturn\b([^\n]*)", whole)
    yes_no = bool(answers) and all(_YES_NO.fullmatch(x) for x in answers)
    return checked_too or yes_no


def _py_jwt(src: Source) -> Iterator[Found]:
    yield from _py_secret(src)
    if not re.search(r"\bjwt\b", src.clean):
        return
    calls = list(src.calls(_PY_CODEC))
    decodes = [c for c in calls if _PY_DECODE.match(src.bare, c.start)]
    # The file also checks tokens with a key: an unchecked peek only picks the way to check.
    checked_too = any(len(c.args) >= 2 and not _py_unchecked(src, c) for c in decodes)
    peeks = [c for c in decodes if _py_unchecked(src, c) and _py_peek(src, c, checked_too)]
    for m in _PY_OPTION_OFF.finditer(src.clean):
        if src.is_code(m.start()) and not any(c.open <= m.start() < c.close for c in peeks):
            yield src.found("own-py-jwt-noverify", m.start())
    for call in calls:
        text = src.clean[call.open : call.close]
        if call in decodes and _PY_NO_VERIFY.search(text) and call not in peeks:
            yield src.found("own-py-jwt-noverify", call.start)
        if _PY_NONE.search(text):
            yield src.found("own-py-jwt-none", call.start)
        named = [(k.end(), b) for a, b in call.args if (k := _PY_KEY.match(src.bare, a, b))]
        key = named[0] if named else call.args[1] if len(call.args) >= 2 else None
        if key and _short(src, *key):
            yield src.found("own-py-jwt-secret", call.start)
        yield from _py_secret_in_tokens(src, call)


def _py_settle(by_file: dict[str, list[Found]]) -> None:
    """A framework secret written in the code is a key for cookies, unless some file of the repo
    signs or checks tokens with it (VAmPI's config.py sets SECRET_KEY, its models sign tokens
    with it): then it is the token's secret as well, and stays there. The notes go."""
    for_tokens = {f.tag for found in by_file.values() for f in found if f.rule == _PY_TOKEN_KEY}
    for found in by_file.values():
        found[:] = [
            replace(f, rule="own-py-jwt-secret" if f.tag in for_tokens else f.rule, tag="")
            if f.rule == _PY_COOKIE_KEY
            else f
            for f in found
            if f.rule != _PY_TOKEN_KEY
        ]


def _rb_jwt(src: Source) -> Iterator[Found]:
    if "JWT" not in src.bare:
        return
    calls = list(src.calls(_RB_CODEC))

    def unchecked(call: Call) -> bool:
        return (
            bool(_RB_DECODE.match(src.bare, call.start))
            and len(call.args) >= 3
            and src.bare[slice(*call.args[2])].strip() == "false"
        )

    # A token read unchecked only to pick its key (by issuer or key id) is checked by the
    # other decode call in the same file.
    checked_too = any(
        _RB_DECODE.match(src.bare, c.start) and len(c.args) >= 2 and not unchecked(c) for c in calls
    )
    for call in calls:
        if unchecked(call) and not checked_too:
            yield src.found("own-rb-jwt-noverify", call.start)
        if any(_NONE_WORD.search(src.clean[a:b]) for a, b in call.args[2:]):
            yield src.found("own-rb-jwt-none", call.start)
        if len(call.args) >= 2 and _short(src, *call.args[1]):
            yield src.found("own-rb-jwt-secret", call.start)


# Rails: a key written into the app's settings (config/initializers, application.rb, an
# environment file), a constant named for a key or a secret, or the cookie secret itself.
_RB_SETTINGS = re.compile(
    r"(?:^|/)config/(?:initializers/[^/]+|application|environments/[^/]+)\.rb$"
)
_RB_KEY_SET = re.compile(
    r"(?m)^[ \t]*(?:(?P<const>[A-Z][A-Z0-9_]*)|(?:[\w.:]+\.)?(?P<cfg>secret_key_base|secret_token))"
    # A key's look: one long word with a digit in it, not a name like "_shop_session".
    r"\s*=\s*(?P<q>['\"])(?P<value>(?=[^'\"\s#]*\d)[^'\"\s#]{16,})(?P=q)"
)
_RB_KEY_NAME = re.compile(r"(?:^|_)(?:KEY|SECRET|TOKEN|PASSPHRASE)$")


def _rb_key(src: Source) -> Iterator[Found]:
    if not _RB_SETTINGS.search(src.rel) or NOT_LIVE.search(src.rel.rsplit("/", 1)[-1]):
        return
    for m in _RB_KEY_SET.finditer(src.clean):
        const = m.group("const")
        if src.is_code(m.start("q")) and (m.group("cfg") or _RB_KEY_NAME.search(const or "")):
            yield src.found("own-rb-key", m.start("q"))


def _php_jwt(src: Source) -> Iterator[Found]:
    for call in src.calls(_PHP_CODEC):
        if any(_NONE_WORD.search(src.clean[a:b]) for a, b in call.args[2:]):
            yield src.found("own-php-jwt-none", call.start)
        if len(call.args) >= 2 and _short(src, *call.args[1]):
            yield src.found("own-php-jwt-secret", call.start)


MODULE = Module(
    checks={
        "python": (_py_jwt,),
        "js": (_js_jwt,),
        "ruby": (_rb_jwt, _rb_key),
        "php": (_php_jwt,),
    },
    words={
        "python": r"jwt|SECRET|secret_key",
        "js": r"[Jj][Ww][Tt]|jsonwebtoken|secretOrKey",
        "ruby": r"JWT|KEY|SECRET|TOKEN|secret_key_base|secret_token",
        "php": r"JWT",
    },
    after=_py_settle,
)
