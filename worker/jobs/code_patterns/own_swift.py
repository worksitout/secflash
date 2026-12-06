"""SecFlash's own line rules for server-side Swift (Vapor, Hummingbird, SwiftNIO) and Swift
command-line tools: a value written into SQL text as it is (SQLKit's \\(unsafeRaw:), Fluent's
.sql(unsafeRaw:), GRDB's sql: text, the SQLite C calls), request data followed into it; a command
line with a value in it run through a shell (Process with sh -c, system, popen); certificate checks
switched off; MD5 or SHA-1 on a password; CORS that lets every site call with the visitor's
sign-in; a token signing key written in the code. Opengrep follows request data (sf-swift-*).
An iOS app's own Swift is the mobile check's: these rules read only files that import a server
framework, except the shell rule (iOS has no Process). Tests and packages checked out into the
repo are left alone. Written from the Vapor, Hummingbird, SwiftNIO, GRDB and Apple docs (links
beside each rule); none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found). Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100

_SKIPPED = re.compile(
    r"(?:^|/)(?:Tests|tests|test|\w+Tests|\.build|Packages|Pods|Carthage|DerivedData|vendor"
    r"|third[-_]?party|Examples?)/|Tests?\.swift$|(?:^|/)Package\.swift$"
)
_SERVER = re.compile(
    r"(?m)^\s*(?:@testable\s+)?import\s+(?:Vapor|Hummingbird\w*|NIO\w*|AsyncHTTPClient|SQLKit"
    r"|Fluent\w*|PostgresNIO|PostgresKit|MySQLNIO|MySQLKit|SQLiteNIO|SQLiteKit|Kitura\w*"
    r"|PerfectHTTP\w*|AWSLambdaRuntime\w*|JWT|JWTKit)\b"
)


def _server(src: Source) -> bool:
    return bool(_SERVER.search(src.clean))


# A value that is plainly the app's own: text, a number, a constant, a table or column name.
_OWN_VALUE = re.compile(
    r'\s*(?:"[^"\\\n]*"|\d+(?:\.\d+)?|[A-Z][A-Z0-9_]*|\w*(?:[Tt]able|[Cc]olumn|[Ss]chema'
    r"|placeholders?|[Mm]arks)\w*|\w+\.(?:count|rawValue|schema))\s*"
)


_NUMBER_GIVEN = re.compile(
    r"\s*(?:try\s+)?(?:(?:Int|Int64|Int32|UInt|Double|Float|Bool|UUID)\s*\(|-?\d|\w+\.count\b"
    r"|[\w.]+\.(?:get|first)\s*\([^()\n]*\bas\s*:\s*(?:Int|Int64|Double|Float|Bool|UUID)\w*\.self)"
)
_WRAPPED = re.compile(r"\s*(?:String\s*\(\s*(?:describing\s*:\s*)?)?([A-Za-z_]\w*)\s*\)?\s*")


def _own(src: Source, a: int, b: int) -> bool:
    """A pasted value that is the app's own: text, a number, a constant, a table or column name,
    a name given a number above (String(id) of it too) or checked against the app's own list
    (guard columns.contains(sort) else ...)."""
    value = src.bare[a:b]
    if _OWN_VALUE.fullmatch(value) or not value.strip():
        return True
    name = _WRAPPED.fullmatch(value)
    if name is None:
        return False
    n = name.group(1)
    above = src.bare[max(0, a - 4000) : a]
    if re.search(rf"\.contains\s*\(\s*{re.escape(n)}\s*\)", above):
        return True
    for _, va, vb, _ in src.assignments(n, a)[:1]:
        return bool(_NUMBER_GIVEN.match(src.bare, va, vb))
    return False


def _hole_values(src: Source, a: int, b: int) -> list[tuple[int, int]]:
    """The spans of what the string literals in bare[a:b] paste in with \\(...)."""
    out = []
    for m in re.finditer(r"\\\(", src.bare[a:b]):
        start = a + m.end() - 1
        depth = 0
        for i in range(start, b):
            ch = src.bare[i]
            depth += (ch == "(") - (ch == ")")
            if depth == 0:
                out.append((start + 1, i))
                break
    return out


def _built(src: Source, a: int, b: int) -> bool:
    """Whether the text at [a, b) has a value pasted in: \\(x) or + x, x not the app's own."""
    for ha, hb in _hole_values(src, a, b):
        label = re.match(r"\s*\w+\s*:", src.bare[ha:hb])  # \(raw: x): the value is x
        if not _own(src, ha + (label.end() if label else 0), hb):
            return True
    for m in re.finditer(r"\+\s*([A-Za-z_][\w.]*)|([A-Za-z_][\w.]*)\s*\+", src.bare[a:b]):
        group = 1 if m.group(1) else 2
        if not _own(src, a + m.start(group), a + m.end(group)):
            return True
    return False


# --- a value written into SQL text as it is ------------------------------------------------------
# SQLKit: https://api.vapor.codes/sqlkit/documentation/sqlkit/sqlquerystring (\(unsafeRaw:) is
# "raw SQL", \(bind:) a bound value); Fluent's .sql(unsafeRaw:); GRDB's execute(sql:) and
# fetchAll(_:sql:) (https://swiftpackageindex.com/groue/grdb.swift/documentation/grdb/sqlinterpolation:
# arguments: and literal: bind); PostgresNIO's PostgresQuery(unsafeSQL:); the SQLite C API.

_RAW_HOLE = re.compile(r"\\\(\s*(?:unsafeRaw|raw)\s*:")
_SQL_CALL = re.compile(
    r"(?<![\w.])(?:[\w.]+\s*[?!]?\.\s*)?(?:execute|fetchAll|fetchOne|fetchCursor|fetchSet"
    r"|simpleQuery|makeStatement|cachedStatement)\s*\("
    r"|(?<![\w.])(?:sqlite3_exec|sqlite3_prepare_v2|sqlite3_prepare_v3|PostgresQuery|SQLRaw)\s*\("
    r"|\.\s*sql\s*\("
)
_SQL_ARG = re.compile(r"\s*(sql|unsafeSQL|unsafeRaw|raw)\s*:\s*")
_NAME = re.compile(r"\s*([A-Za-z_]\w*)\s*")


def _text_built(src: Source, a: int, b: int) -> bool:
    """SQL text at [a, b) with a value pasted in, or a name given such text above."""
    if _built(src, a, b):
        return True
    name = _NAME.fullmatch(src.bare, a, b)
    if name is None:
        return False
    for _, va, vb, _ in src.assignments(name.group(1), a)[:1]:
        return _built(src, va, vb)
    return False


def _sql(src: Source) -> Iterator[Found]:
    if not _server(src):
        return
    for m in _RAW_HOLE.finditer(src.bare):
        holes = [h for h in _hole_values(src, m.start(), m.end() + 400) if h[0] == m.start() + 2]
        if not holes:
            continue
        ha, hb = holes[0]
        start = ha + src.bare[ha:hb].index(":") + 1
        if _own(src, start, hb):
            continue
        if origin := src.dirty(start, hb):
            yield src.found("own-swift-sql", m.start(), origin)
        else:
            yield src.found("own-swift-sql-built", m.start())
    for call in src.calls(_SQL_CALL):
        name = src.bare[call.start : call.open]
        for a, b in call.args:
            named = _SQL_ARG.match(src.bare, a, b)
            positional = not named and (
                ("sqlite3_" in name and (a, b) == call.args[min(1, len(call.args) - 1)])
                or ("simpleQuery" in name and (a, b) == call.args[0])
                or ("SQLRaw" in name and (a, b) == call.args[0])
            )
            if not (named or positional):
                continue
            va = named.end() if named else a
            if _RAW_HOLE.search(src.bare, va, b):
                continue  # read above
            # .sql(unsafeRaw: x) and SQLRaw(x) take the value itself as SQL; sql: takes text.
            direct = (named and named.group(1) in ("unsafeRaw", "raw")) or "SQLRaw" in name
            value = src.bare[va:b]
            if direct and value.strip().startswith('"'):
                direct = False  # a literal: read like text
            if direct and _own(src, va, b):
                continue
            if not direct and not _text_built(src, va, b):
                continue
            if origin := src.dirty(va, b):
                yield src.found("own-swift-sql", call.start, origin)
            else:
                yield src.found("own-swift-sql-built", call.start)
            break


# --- a command line run through a shell ----------------------------------------------------------
# https://developer.apple.com/documentation/foundation/process : the program and its arguments;
# with /bin/sh (or bash, zsh) and -c the next argument is shell code. system(3) and popen(3) hand
# their text to /bin/sh.

_SHELL_PROGRAM = re.compile(
    r"(?:executableURL\s*=\s*URL\s*\(\s*fileURLWithPath\s*:|launchPath\s*[=:])\s*"
    r'"(?:(?:/usr)?/bin/)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh)"'
)
_ARGS = re.compile(r"\barguments\s*[=:]\s*\[")
_C_SHELL = re.compile(r"(?<![\w.])(?:system|popen)\s*\(")


def _shell(src: Source) -> Iterator[Found]:
    programs = [m.start() for m in _SHELL_PROGRAM.finditer(src.clean)]
    for m in _ARGS.finditer(src.bare):
        if not any(0 <= m.start() - p < 1500 for p in programs):
            continue
        end = src.bare.find("]", m.end())
        if end < 0 or not re.match(r'\s*"-c"\s*,', src.clean[m.end() : end]):
            continue
        a = src.bare.index(",", m.end()) + 1
        if not _built(src, a, end):
            continue
        origin = src.dirty(a, end)
        yield src.found("own-swift-shell", m.start(), origin)
    for call in src.calls(_C_SHELL):
        if call.args and _built(src, *call.args[0]):
            yield src.found("own-swift-shell", call.start, src.dirty(*call.args[0]))


# --- certificate checks switched off -------------------------------------------------------------
# SwiftNIO SSL and AsyncHTTPClient: TLSConfiguration.certificateVerification = .none
# (https://swiftpackageindex.com/apple/swift-nio-ssl/documentation/niossl/certificateverification);
# a URLSession delegate that answers a server-trust challenge with .useCredential and a credential
# for whatever trust it was given, never calling SecTrustEvaluateWithError.

_NO_VERIFY = re.compile(r"\bcertificateVerification\s*[=:]\s*\.none\b")
_TRUST_ALL = re.compile(
    r"completionHandler\s*\(\s*\.useCredential\s*,\s*URLCredential\s*\(\s*trust\s*:"
)
_DEBUG = re.compile(r"#if\s+DEBUG\b")


def _tls(src: Source) -> Iterator[Found]:
    if not _server(src):
        return
    for m in _NO_VERIFY.finditer(src.bare):
        above = src.window(src.line(m.start()), 6, 0, clean=True)
        if not _DEBUG.search(above) and not re.search(r"(?i)localhost|127\.0\.0\.1", above):
            yield src.found("own-swift-tls-off", m.start())
    for m in _TRUST_ALL.finditer(src.bare):
        around = src.window(src.line(m.start()), 25, 5)
        if "SecTrustEvaluate" not in around and "evaluate(" not in around:
            yield src.found("own-swift-tls-off", m.start())


# --- MD5 or SHA-1 on a password ------------------------------------------------------------------
# CryptoKit's Insecure.MD5 and Insecure.SHA1 (https://developer.apple.com/documentation/cryptokit
# /insecure); Vapor's own Bcrypt is the tool for passwords.

_WEAK_HASH = re.compile(r"\bInsecure\s*\.\s*(?:MD5|SHA1)\s*\.\s*hash\s*\(")
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")


def _crypto(src: Source) -> Iterator[Found]:
    if not _server(src):
        return
    for m in _WEAK_HASH.finditer(src.bare):
        near = src.window(src.line(m.start()), 2, 1)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found("own-swift-pwhash", m.start())


# --- CORS for every site, with the visitor's sign-in ---------------------------------------------
# Vapor's CORSMiddleware.Configuration (https://docs.vapor.codes/advanced/middleware/#cors):
# allowedOrigin .all answers *, .originBased echoes whatever site asks; with allowCredentials
# true any site can read answers made with the visitor's cookies.

_CORS = re.compile(r"\bCORSMiddleware\s*\.\s*Configuration\s*\(")


def _cors(src: Source) -> Iterator[Found]:
    if not _server(src):
        return
    for call in src.calls(_CORS):
        args = src.clean[call.open : call.close]
        if re.search(r"allowedOrigin\s*:\s*\.(?:all|originBased)\b", args) and re.search(
            r"allowCredentials\s*:\s*true\b", args
        ):
            yield src.found("own-swift-cors", call.start)


# --- a token signing key written in the code -----------------------------------------------------
# JWTKit / Vapor JWT (https://docs.vapor.codes/security/jwt/): app.jwt.signers.use(.hs256(key:))
# in JWT 4, app.jwt.keys.add(hmac:digestAlgorithm:) in JWT 5. The key belongs in the environment.

_JWT_KEY = re.compile(
    r"\.\s*hs(?:256|384|512)\s*\(\s*key\s*:\s*(?P<v1>\"[^\"\n]*\")"
    r"|\badd\s*\(\s*hmac\s*:\s*(?P<v2>\"[^\"\n]*\")"
)


def _jwt(src: Source) -> Iterator[Found]:
    if not _server(src):
        return
    for m in _JWT_KEY.finditer(src.clean):
        value = (m.group("v1") or m.group("v2") or "").strip('"')
        if src.is_code(m.start()) and len(value) >= 4 and "$" not in value:
            yield src.found("own-swift-jwt-secret", m.start())


_CHECKS: tuple[Check, ...] = (_sql, _shell, _tls, _crypto, _cors, _jwt)


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if _SKIPPED.search(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"unsafeRaw|raw:|execute|fetch|simpleQuery|sqlite3_|PostgresQuery|SQLRaw|arguments|system"
    r"|popen|certificateVerification|useCredential|Insecure|CORSMiddleware|hs256|hs384|hs512"
    r"|hmac"
)
MODULE = Module(checks={"swift": tuple(_read(c) for c in _CHECKS)}, words={"swift": _WORDS})
