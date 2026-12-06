"""SecFlash's own line rules for Rust server code: switches that turn a protection off
(certificate and host name checks, sign-in token checks, cookie flags, CORS for any site with
sign-in), MD5 or SHA-1 on a password, a fast guessable random generator making a token or a key,
and secret keys for sign-in tokens or cookies written into the code. Tests, benchmarks,
examples, build scripts and code only a test or a debug build compiles are left alone. Written
from the crates' docs on docs.rs (links beside each rule); none comes from another scanner's
rule set. Uses: re, .own (Module), .own_follow (Source, Found), .own_rust_read.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_rust_read import (
    behind_setting,
    body_of_function,
    function,
    given_text,
    quiet,
    skipped,
)

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100  # places one rule reports in one file; a finding lists twenty lines
SHORT_SECRET = 32  # bytes: shorter than the hash a signing secret is used with


def _near(src: Source, at: int, before: int, after: int, clean: bool = False) -> str:
    """The lines around a place, inside the function it is in, with the function's name and
    parameters: what the code there is about. clean: with the inside of strings kept."""
    line = src.line(at)
    a, b = src.lines.span(line - before, line + after)
    start, end = body_of_function(src, at)
    if end > start:
        a, b = max(a, start), min(b, end)
    name, signature = function(src, at)
    return f"{name} {signature} {(src.clean if clean else src.bare)[a:b]}"


# --- certificate and host name checks switched off -----------------------------------------------
# https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html (danger_accept_invalid_certs,
# danger_accept_invalid_hostnames; tls_danger_... in 0.13), https://docs.rs/native-tls
# (TlsConnectorBuilder, the same two), https://docs.rs/openssl/latest/openssl/ssl/struct
# .SslVerifyMode.html (NONE) and https://docs.rs/rustls/latest/rustls/client/danger/trait
# .ServerCertVerifier.html (verify_server_cert returns ServerCertVerified::assertion() to accept).

_DANGER = re.compile(
    r"\.\s*(?:tls_)?danger_accept_invalid_(?:certs|hostnames)\s*\(\s*(?P<arg>[^()]*?)\s*\)"
)
_VERIFY_NONE = re.compile(
    r"\bset_verify(?:_callback)?\s*\(\s*(?:[\w:]*::)?SslVerifyMode\s*::\s*NONE\b"
)
_CLIENT_SIDE = re.compile(r"SslConnector|connector")
_SERVER_SIDE = re.compile(r"(?i)\w*acceptor\b")
_VERIFIER = re.compile(r"\bfn\s+verify_server_cert\s*(?:<[^<>]*>)?\s*\(")
_ACCEPTS_ALL = re.compile(
    r"\s*(?:return\s+)?Ok\s*\(\s*(?:[\w:]*::)?ServerCertVerified\s*::\s*assertion\s*\(\s*\)\s*\)"
    r"\s*;?\s*"
)
_PLUGGED_IN = re.compile(r"\.\s*with_custom_certificate_verifier\s*\(")
_SETTING_ARG = re.compile(
    r"(?i)insecure|skip|ignore|allow|accept|invalid|danger|trust|verif|self_?signed|tls|ssl|cert"
)


def _tls(src: Source) -> Iterator[Found]:
    for m in _DANGER.finditer(src.bare):
        if quiet(src, m.start()):
            continue
        arg = m.group("arg")
        if arg == "true":
            option = behind_setting(src, m.start())
            yield src.found("own-rs-tls-off-option" if option else "own-rs-tls-off", m.start() + 1)
        elif arg != "false" and _SETTING_ARG.search(arg):
            yield src.found("own-rs-tls-off-option", m.start() + 1)
    for m in _VERIFY_NONE.finditer(src.bare):
        near = src.window(src.line(m.start()), 15, 2)
        if (
            _CLIENT_SIDE.search(near)
            and not _SERVER_SIDE.search(near)
            and not quiet(src, m.start())
        ):
            option = behind_setting(src, m.start())
            yield src.found("own-rs-tls-off-option" if option else "own-rs-tls-off", m.start())
    # A verifier that accepts every certificate: medium where this file plugs it in unguarded,
    # lower where it is plugged in behind a setting or somewhere else.
    used = [u.start() for u in _PLUGGED_IN.finditer(src.bare) if not quiet(src, u.start())]
    unguarded = any(not behind_setting(src, at) for at in used)
    for m in _VERIFIER.finditer(src.bare):
        opening = src.bare.find("{", m.end())
        a, b = body_of_function(src, opening + 1) if opening > 0 else (0, 0)
        if b > a and _ACCEPTS_ALL.fullmatch(src.bare, a + 1, b) and not quiet(src, m.start()):
            yield src.found("own-rs-tls-off" if unguarded else "own-rs-tls-off-option", m.start())


# --- sign-in tokens ------------------------------------------------------------------------------
# https://docs.rs/jsonwebtoken : Validation::insecure_disable_signature_validation (deprecated
# in 10.1, gone in 11), dangerous::insecure_decode (10 and later), dangerous_insecure_decode
# (7.x), Validation.validate_exp (default true), EncodingKey/DecodingKey::from_secret.

_NO_SIGNATURE = re.compile(r"\.\s*insecure_disable_signature_validation\s*\(\s*\)")
_INSECURE_DECODE = re.compile(
    r"(?<![\w])(?:dangerous_insecure_decode(?:_with_validation)?|dangerous_unsafe_decode"
    r"|(?:dangerous\s*::\s*)?insecure_decode(?:_claims)?)\s*(?:::\s*<[^()]*>)?\s*\("
)
_CHECKED_DECODE = re.compile(r"(?<![\w])decode\s*(?:::\s*<[^()]*>)?\s*\(")
_JWT_FILE = re.compile(r"(?i)jsonwebtoken|jwt|claims")
# Read unchecked only to learn who issued the token or which key signed it, so that the key can
# be looked up and the token checked with it: that is how a token from several issuers is read.
_PICKS_KEY = re.compile(r"(?i)\b(?:iss|kid|issuer|jwks|key_?set|key_id)\b")
_NO_EXPIRY = re.compile(r"(?:\.\s*validate_exp\s*=|\bvalidate_exp\s*:)\s*false\b")
# Reading an expired token to hand out a new one against a refresh token is how that is done.
_REFRESH = re.compile(r"(?i)expired|refresh")
_FROM_SECRET = re.compile(r"(?<![\w])(?:EncodingKey|DecodingKey)\s*::\s*from_secret\s*\(")
_LITERAL_ARG = re.compile(r"\s*&?\s*b?\"([^\"\n]*)\"\s*(?:\.\s*(?:as_bytes|as_ref)\s*\(\s*\)\s*)?")
_NAMED_ARG = re.compile(r"\s*&?\s*([A-Za-z_]\w*)\s*(?:\.\s*(?:as_bytes|as_ref)\s*\(\s*\)\s*)?")


def _secret_text(src: Source, a: int, b: int) -> str | None:
    """The literal handed over at [a, b), written there or given to a name in this file."""
    if text := _LITERAL_ARG.fullmatch(src.clean, a, b):
        return text.group(1)
    if name := _NAMED_ARG.fullmatch(src.bare, a, b):
        return given_text(src, name.group(1))
    return None


def _jwt(src: Source) -> Iterator[Found]:
    picks_key = bool(_PICKS_KEY.search(src.bare))
    for m in _NO_SIGNATURE.finditer(src.bare):
        if not quiet(src, m.start()) and not picks_key:
            yield src.found("own-rs-jwt-noverify", m.start() + 1)
    if _JWT_FILE.search(src.bare) and not picks_key:
        for m in _INSECURE_DECODE.finditer(src.bare):
            a, b = body_of_function(src, m.start())
            # Read unchecked, then checked in the same function: the first read picks the key.
            checked = _CHECKED_DECODE.search(src.bare, a, b) if b > a else None
            if not checked and not quiet(src, m.start()):
                yield src.found("own-rs-jwt-noverify", m.start())
    for m in _NO_EXPIRY.finditer(src.bare):
        near = _near(src, m.start(), 12, 2)
        if not quiet(src, m.start()) and not _REFRESH.search(near):
            yield src.found("own-rs-jwt-lifetime", m.start() + 1)
    for call in src.calls(_FROM_SECRET):
        if len(call.args) != 1 or quiet(src, call.start):
            continue
        value = _secret_text(src, *call.args[0])
        if value and len(value.encode()) < SHORT_SECRET:
            yield src.found("own-rs-jwt-secret", call.start)


# --- keys for signed and private cookies ---------------------------------------------------------
# https://docs.rs/cookie/latest/cookie/struct.Key.html : Key::from(&[u8]) takes the master key
# (at least 64 bytes); Key::generate() makes one. axum-extra and actix-web use this Key.

_COOKIE_KEY = re.compile(r"(?<![\w])Key\s*::\s*(?:from|try_from|derive_from)\s*\(")
_FIXED_BYTES = re.compile(r"\s*&?\s*\[\s*\d+(?:u8)?\s*;\s*\d+\s*\]\s*")
_COOKIE_FILE = re.compile(r"(?i)cookie")


def _cookie_key(src: Source) -> Iterator[Found]:
    if not _COOKIE_FILE.search(src.bare):
        return
    for call in src.calls(_COOKIE_KEY):
        if len(call.args) != 1 or quiet(src, call.start):
            continue
        a, b = call.args[0]
        if _FIXED_BYTES.fullmatch(src.bare, a, b) or _secret_text(src, a, b):
            yield src.found("own-rs-cookie-key", call.start)


# --- MD5 and SHA-1 -------------------------------------------------------------------------------
# https://docs.rs/md5 (md5::compute), https://docs.rs/md-5 (md5::Md5), https://docs.rs/sha1
# ("Cryptographically Broken!") and https://docs.rs/sha1_smol.

_WEAK_HASH = re.compile(
    r"(?<![\w])(?:md5\s*::\s*compute|(?:md5\s*::\s*)?Md5\s*::\s*(?:new|digest|default"
    r"|new_with_prefix)|(?:sha1(?:_smol)?\s*::\s*)?Sha1\s*::\s*(?:new|digest|default|from"
    r"|new_with_prefix))\s*\("
)
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")
# What MD5 and SHA-1 are still fine for: telling files and cached pages apart.
_NOT_FOR_SAFETY = re.compile(
    r"(?i)e_?tag|cache|checksum|gravatar|fingerprint|dedup|content_?(?:hash|md5)|file|chunk"
    r"|blob|object|s3|integrity"
)


def _crypto(src: Source) -> Iterator[Found]:
    for m in _WEAK_HASH.finditer(src.bare):
        if quiet(src, m.start()):
            continue
        near = _near(src, m.start(), 3, 4)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found("own-rs-pwhash", m.start())
        elif not _NOT_FOR_SAFETY.search(near):
            yield src.found("own-rs-weak-hash", m.start())


# --- a guessable generator for a secret ----------------------------------------------------------
# https://docs.rs/rand : SmallRng is "insecure", seed_from_u64 "is not suitable for
# cryptography"; thread_rng / rng(), StdRng from the OS and OsRng are secure. https://docs.rs
# /fastrand ("not cryptographically secure") and https://docs.rs/oorandom.

_WEAK_RNG = re.compile(
    r"(?<![\w])(?:SmallRng\s*::\s*\w+|fastrand\s*::\s*(?:\w+\s*::\s*)?\w+"
    r"|oorandom\s*::\s*Rand(?:32|64)\s*::\s*new|(?:\w+\s*::\s*)?seed_from_u64)\s*\("
)
_SECRET = re.compile(
    r"(?i)token|secret|passw|passphrase|api_?key|session_?id|csrf|(?<![a-z])(?:nonce|salt|otp)"
    r"(?![a-z])|(?:reset|verif\w*|confirm\w*|invite|activation|auth\w*|access|recovery|login"
    r"|one_?time)_?(?:code|key|pin)|(?:signing|encryption|private|secret)_?key"
)
_NOT_SECRET = re.compile(r"(?i)\w*cancellation_?token\w*|tokeni[sz]\w*|tokens?_?count")


def _random(src: Source) -> Iterator[Found]:
    for m in _WEAK_RNG.finditer(src.bare):
        if quiet(src, m.start()):
            continue
        a, b = src.statement(m.start())
        name, signature = function(src, m.start())
        where = f"{src.bare[a:b]} {name} {signature}"
        if _SECRET.search(_NOT_SECRET.sub("", where)):
            yield src.found("own-rs-random", m.start())


# --- CORS for any site, with sign-in -------------------------------------------------------------
# https://docs.rs/tower-http/latest/tower_http/cors/struct.CorsLayer.html : very_permissive()
# allows credentials and sends any origin back; Any with credentials is refused when the layer
# is built (so it is not reported). https://docs.rs/actix-cors : permissive() supports
# credentials for every origin ("not recommended for production use"); allow_any_origin()
# echoes the visitor's Origin back.

_WIDE_OPEN = re.compile(r"\b(?:CorsLayer\s*::\s*very_permissive|Cors\s*::\s*permissive)\s*\(")
_CREDENTIALS = re.compile(
    r"\.\s*(?:allow_credentials\s*\(\s*true\s*\)|supports_credentials\s*\(\s*\))"
)
_ANY_ORIGIN = re.compile(
    r"\.\s*allow_any_origin\s*\(\s*\)|AllowOrigin\s*::\s*mirror_request\s*\("
    r"|AllowOrigin\s*::\s*predicate\s*\(\s*\|[^|]*\|\s*(?:\{\s*)?true\b"
)


def _cors(src: Source) -> Iterator[Found]:
    for m in _WIDE_OPEN.finditer(src.bare):
        if not quiet(src, m.start()) and not behind_setting(src, m.start()):
            yield src.found("own-rs-cors", m.start())
    for m in _CREDENTIALS.finditer(src.bare):
        a, b = src.statement(m.start())
        opened = _ANY_ORIGIN.search(src.bare, a, b)
        if opened and not quiet(src, m.start()) and not behind_setting(src, m.start()):
            yield src.found("own-rs-cors", opened.start() + 1)


# --- cookie flags --------------------------------------------------------------------------------
# https://docs.rs/cookie/latest/cookie/struct.CookieBuilder.html (secure, http_only) and
# .../struct.Cookie.html (set_secure, set_http_only).

_FLAG_OFF = re.compile(r"\.\s*(?:set_)?(?:secure|http_only)\s*\(\s*false\s*\)")
_COOKIE_NAME = re.compile(
    r"(?:Cookie\s*::\s*(?:build|new)|CookieBuilder\s*::\s*new)\s*\(\s*\(?\s*"
    r"(?:\"([^\"\n]*)\"|([A-Za-z_][\w:]*))"
)
_SIGN_IN_COOKIE = re.compile(r"(?i)token|sess|auth|jwt|sid|login|identity|refresh|remember|user")


def _cookies(src: Source) -> Iterator[Found]:
    for m in _FLAG_OFF.finditer(src.bare):
        near = _near(src, m.start(), 6, 2, clean=True)
        if "Cookie" not in near or quiet(src, m.start()) or behind_setting(src, m.start()):
            continue
        names = [text or name for text, name in _COOKIE_NAME.findall(near)]
        if any(_SIGN_IN_COOKIE.search(n) for n in names):
            yield src.found("own-rs-cookie", m.start() + 1)


_CHECKS: tuple[Check, ...] = (_tls, _jwt, _cookie_key, _crypto, _random, _cors, _cookies)


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if skipped(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"danger_accept_invalid|SslVerifyMode|verify_server_cert|insecure_disable_signature"
    r"|insecure_decode|unsafe_decode|validate_exp|from_secret|Key|md5|Md5|Sha1|SmallRng"
    r"|fastrand|oorandom|seed_from_u64|permissive|credentials|secure|http_only"
)
MODULE = Module(
    checks={"rust": tuple(_read(c) for c in _CHECKS)},
    words={"rust": _WORDS},
)
