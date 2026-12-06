"""SecFlash's own line rules for Lua on the web (OpenResty, Lapis, Kong plugins): a redirect to an
address from the request written as a table field (Lapis's redirect_to, the Location header of
Kong's kong.response.exit), which Opengrep does not follow; certificate checks switched off
(lua-resty-http's ssl_verify, a cosocket's sslhandshake, LuaSec's verify = "none");
math.random making a token or a password; MD5 or SHA-1 on a password. Opengrep follows the
other request data (sf-lua-*). Tests, specs and installed rocks are left alone. Written from
lua-nginx-module's README and the Lapis, Kong, lua-resty-http and LuaSec docs (links beside each
rule); none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found).
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100
LOOK_BACK = 30  # lines above a redirect in which the value's local is looked for

_SKIPPED = re.compile(
    r"(?:^|/)(?:spec|specs|t|test|tests|lua_modules|\.luarocks|rocks|deps|vendor)/|_spec\.lua$"
    r"|_test\.lua$"
)
# Where request data comes in, as the Opengrep rules have it (infra/code-patterns/opengrep).
_SOURCE = re.compile(
    r"\bself\s*\.\s*(?:params|req\s*\.\s*params_(?:get|post)|req\s*\.\s*headers|cookies)\b"
    r"|\bngx\s*\.\s*req\s*\.\s*(?:get_uri_args|get_post_args|get_headers|get_body_data)\s*\("
    r"|\bngx\s*\.\s*var\s*\.\s*(?:arg_\w+|args|query_string|request_uri|uri|http_\w+|cookie_\w+)"
    r"|\bkong\s*\.\s*request\s*\.\s*get_\w+\s*\(|\bcore\s*\.\s*request\s*\.\s*\w+\s*\("
)


# --- a redirect to an address from the request, written as a table field -------------------------
# https://leafo.net/lapis/reference/actions.html (return { redirect_to = url }) and
# https://docs.konghq.com/gateway/latest/plugin-development/pdk/kong.response/ (exit's headers).

_REDIRECT_TO = re.compile(r"\bredirect_to\s*=\s*")
_KONG_EXIT = re.compile(r"\bkong\s*\.\s*response\s*\.\s*exit\s*\(")
_LOCATION = re.compile(r"(?:\bLocation|\[\s*[\"'][Ll]ocation[\"']\s*\])\s*=\s*")
_VALUE = re.compile(r"[\w.:\[\]\"'()]+")
_SAFE_CHECK = re.compile(r":\s*(?:match|find|sub)\s*\(|^\s*if\b.*==\s*[\"']/")


def _origin(src: Source, value: str, at: int) -> int:
    """The line request data comes in on, for a value at an offset: the value itself is a read
    of the request, or a local given one in the lines above. 0 when neither."""
    if _SOURCE.match(value):
        return src.line(at)
    name = re.fullmatch(r"[A-Za-z_]\w*", value)
    if name is None:
        return 0
    line = src.line(at)
    above = src.window(line, LOOK_BACK, 0)
    given = None
    for m in re.finditer(rf"(?:\blocal\s+)?\b{re.escape(value)}\s*=\s*(?!=)([^\n]*)", above):
        given = m
    if given is None or not _SOURCE.search(given.group(1)):
        return 0
    checked = re.search(rf"\bif\b[^\n]*\b{re.escape(value)}\b", above[given.end() :])
    if checked and _SAFE_CHECK.search(checked.group(0)):
        return 0
    return line - above[given.start() :].count("\n")


def _redirect(src: Source) -> Iterator[Found]:
    places = [m.end() for m in _REDIRECT_TO.finditer(src.bare)]
    for call in src.calls(_KONG_EXIT):
        inner = src.clean[call.open : call.close]  # a ["Location"] key is a string
        places += [
            call.open + m.end()
            for m in _LOCATION.finditer(inner)
            if src.is_code(call.open + m.start()) or inner[m.start()] == "["
        ]
    for at in places:
        value = _VALUE.match(src.bare, at)
        if value is None:
            continue
        origin = _origin(src, value.group(0), at)
        if origin:
            yield src.found("own-lua-redirect", at, origin)


# --- certificate checks switched off -------------------------------------------------------------
# https://github.com/ledgetech/lua-resty-http (ssl_verify, default true), lua-nginx-module's
# tcpsock:sslhandshake(reused_session?, server_name?, ssl_verify?) and LuaSec's verify option
# ("none" checks nothing); lua-resty-openidc's ssl_verify = "no".

_TLS_OFF = re.compile(
    r"\bssl_verify\s*=\s*(?:false\b|[\"']no[\"'])|\bverify\s*=\s*[\"']none[\"']"
    r"|:\s*sslhandshake\s*\([^(),]*,[^(),]*,\s*false\s*\)"
)


# `if conf.tls.verify == false then` / `if not conf.ssl_verify then`: the setting the operator
# chose is passed on; the check is off only when they turned it off.
_OPTION_IF = re.compile(r"^\s*(?:if|elseif)\b.*\b(?:\w*verify\w*|insecure)\b.*\bthen\s*$")


def _behind_option(src: Source, at: int) -> bool:
    line = src.line(at)
    own = src.window(line, 0, 0)
    indent = len(own) - len(own.lstrip())
    for n in range(line - 1, max(0, line - 4), -1):
        text = src.window(n, 0, 0, clean=True)
        if not text.strip():
            continue
        if len(text) - len(text.lstrip()) >= indent:
            continue  # a statement of the same block
        return bool(_OPTION_IF.match(text))
    return False


def _tls(src: Source) -> Iterator[Found]:
    for m in _TLS_OFF.finditer(src.clean):
        if src.is_code(m.start()):
            rule = "own-lua-tls-off-option" if _behind_option(src, m.start()) else "own-lua-tls-off"
            yield src.found(rule, m.start())


# --- MD5 or SHA-1 on a password ------------------------------------------------------------------
# lua-nginx-module: ngx.md5, ngx.md5_bin, ngx.sha1_bin; lua-resty-string: resty.md5, resty.sha1.

_WEAK_HASH = re.compile(
    r"\bngx\s*\.\s*(?:md5|md5_bin|sha1_bin)\s*\(|\b(?:md5|sha1)\s*:\s*update\s*\("
)
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")


def _crypto(src: Source) -> Iterator[Found]:
    for m in _WEAK_HASH.finditer(src.bare):
        near = src.window(src.line(m.start()), 2, 0)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found("own-lua-pwhash", m.start())


# --- a guessable generator for a secret ----------------------------------------------------------
# https://www.lua.org/manual/5.4/manual.html#pdf-math.random ("not suitable for cryptographic
# purposes"); lua-resty-string's resty.random.bytes(n, true) is strong.

_RANDOM = re.compile(r"\bmath\s*\.\s*random\s*\(")
_SECRET = re.compile(
    r"(?i)token|secret|passw|passphrase|api_?key|session_?id|csrf|(?<![a-z])(?:nonce|salt|otp)"
    r"(?![a-z])|(?:reset|verif\w*|confirm\w*|invite|activation|auth\w*|access|recovery|login"
    r"|one_?time)_?(?:code|key|pin)|(?:signing|encryption|private|secret)_?key"
)
_NOT_SECRET = re.compile(r"(?i)\w*cancel\w*token\w*|tokeni[sz]\w*|tokens?_?count|token_?type")


def _random(src: Source) -> Iterator[Found]:
    for m in _RANDOM.finditer(src.bare):
        where = src.window(src.line(m.start()), 3, 0)
        if _SECRET.search(_NOT_SECRET.sub("", where)):
            yield src.found("own-lua-random", m.start())


_CHECKS: tuple[Check, ...] = (_redirect, _tls, _crypto, _random)


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if _SKIPPED.search(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = r"redirect_to|kong|ssl_verify|verify|sslhandshake|md5|sha1|md5_bin|sha1_bin|random"
MODULE = Module(
    checks={"lua": tuple(_read(c) for c in _CHECKS)},
    words={"lua": _WORDS},
)
