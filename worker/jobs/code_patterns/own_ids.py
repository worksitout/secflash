"""SecFlash's own line rule for a PHP session cookie whose value can be guessed: a cookie named
for a session or a sign-in token (or PHP's own session id) set to the time, a counter, rand()
or uniqid(), also through md5(). The next visitor's value can then be worked out from one's
own. Written from PHP's own documentation of setcookie(), session_id() and random_bytes().
Uses: re, .own (Module), .own_follow (Source, Found). Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source

_PHP_SETCOOKIE = re.compile(r"(?<![\w$>:])(?:setcookie|setrawcookie|session_id)\s*\(")
_SESSION_COOKIE = re.compile(r"(?i)sess|token|auth|remember|login|(?<![a-z])sid(?![a-z])")
_GUESSABLE = re.compile(
    r"(?<![\w$>:])(?:time|microtime|rand|mt_rand|uniqid|lcg_value|getmypid)\s*\("
)
_RANDOM = re.compile(
    r"random_bytes|random_int|openssl_random_pseudo_bytes|session_create_id|hash_hmac"
    r"|password_hash|Str::random|wp_generate_password"
)
_PHP_VALUE = re.compile(r"\$\w+(?:\s*\[[^\]\n]*\])?")


def _php_weak_id(src: Source) -> Iterator[Found]:
    """A cookie named for a session or a token (or PHP's own session id) set to the time, a
    counter or rand(): the next visitor's value can be worked out from one's own."""
    for call in src.calls(_PHP_SETCOOKIE):
        own_id = src.bare[call.start : call.open].strip() == "session_id"
        if len(call.args) < (1 if own_id else 2):
            continue
        if not own_id:
            name = src.literal(*call.args[0])
            if name is None or not _SESSION_COOKIE.search(name):
                continue
        spans = [call.args[0 if own_id else 1]]
        for _ in range(2):  # the value, and what its names were given above
            for a, b in list(spans):
                for m in re.finditer(r"\$\w+", src.bare[a:b]):
                    spans += [(x, y) for _, x, y, _ in src.assignments(m.group(0), a)[:1]]
        spans = list(dict.fromkeys(spans))
        text = " ".join(src.clean[a:b] for a, b in spans)
        if _RANDOM.search(text):
            continue
        counted = any(
            re.search(rf"{re.escape(n)}\s*(?:\+\+|\+=\s*1\b)|\+\+\s*{re.escape(n)}", src.clean)
            for n in set(_PHP_VALUE.findall(text))
        )
        if _GUESSABLE.search(text) or counted:
            yield src.found("own-php-weak-id", call.start)


MODULE = Module(
    checks={"php": (_php_weak_id,)},
    words={"php": r"setcookie|setrawcookie|session_id"},
)
