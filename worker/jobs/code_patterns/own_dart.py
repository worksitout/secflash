"""SecFlash's own line rules for Dart (Flutter apps and Dart servers): SQL text with a value
pasted in and sent to sqflite, sqlite3, drift, postgres or mysql_client; a command line built
from a value and run through a shell (cmd /c with a value handed in too); a certificate check
that accepts every certificate; MD5 or SHA-1 on a password; dart:math's Random() or the clock
making a token or a password; an encryption key or IV written into the code, ECB, a zero IV; a
sign-in compared with a password in the code; a password or token sent to the log; an archive
entry written, or a link made, where the archive's own names say (zip slip). Opengrep follows
request data (sf-dart-*); these need no request. Tests, examples, generated files and code only a
debug build runs are left alone. Written from the packages' docs on pub.dev and api.dart.dev
(links beside each rule); none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_more_read, .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_more_read import blocks, items, pasted
from worker.jobs.code_patterns.own_text import close_of

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100

_SKIPPED = re.compile(
    r"(?:^|/)(?:test|tests|integration_test|test_driver|example|benchmark|tool|\.dart_tool"
    r"|build)/|_tests?\.dart$"
)
_DEBUG = re.compile(r"\b(?:kDebugMode|kProfileMode|assert)\b|!\s*kReleaseMode")
_SETTING = re.compile(
    r"(?i)insecure|allow|accept|ignore|skip|trust|self_?signed|dev|debug|verif|config|option"
    r"|setting|bypass"
)


def _quiet(src: Source, at: int) -> bool:
    """Inside an if on kDebugMode (or another debug-only switch), or an assert."""
    line = src.window(src.line(at), 0, 0)
    return bool(_DEBUG.search(line)) or any(_DEBUG.search(head) for head in blocks(src, at))


# --- SQL text with a value pasted in -------------------------------------------------------------
# https://pub.dev/documentation/sqflite_common/latest/sqlite_api/DatabaseExecutor-class.html
# (rawQuery, rawInsert, rawUpdate, rawDelete, execute, query's where), https://pub.dev/packages
# /sqlite3 (execute, select, prepare), https://drift.simonbinder.eu/sql_api/custom_queries/
# (customSelect, customStatement), https://pub.dev/packages/postgres (execute, Sql.named) and
# https://pub.dev/packages/mysql_client (execute). Values belong in the arguments: ? or @name.

_RAW_SQL = re.compile(
    r"(?<![\w$])(?:[\w$.]+\s*[?!]?\.\s*)?(?:rawQuery|rawInsert|rawUpdate|rawDelete"
    r"|customSelect|customStatement|customUpdate|customInsert|mappedResultsQuery)\s*\("
    r"|(?<![\w$.])Sql\s*\.\s*named\s*\("
)
_DB_SQL = re.compile(
    r"(?i)(?<![\w$])[\w$.]*(?:db|database|conn|connection|pool|session|tx|txn|transaction"
    r"|executor|batch|sqlite3?|pg|postgres|mysql)\s*[?!]?\.\s*(?:execute|select|prepare|query)\s*\("
)
_HELPER = re.compile(r"(?<![\w$])[\w$.]+\s*[?!]?\.\s*(?:query|update|delete)\s*\(")
_WHERE = re.compile(r"\s*(?:where|orderBy|groupBy|having)\s*:\s*")


_VERSION_PRAGMA = re.compile(r"(?i)\s*['\"]\s*PRAGMA\s+(?:user_version|schema_version)\s*=")


def _sql(src: Source) -> Iterator[Found]:
    for rx in (_RAW_SQL, _DB_SQL):
        for call in src.calls(rx):
            if call.args and _VERSION_PRAGMA.match(src.clean, call.args[0][0]):
                continue  # PRAGMA user_version = 3: SQLite takes only a number there
            if call.args and pasted(src, *call.args[0]):
                yield src.found("own-dart-sql", call.start)
    for call in src.calls(_HELPER):
        for a, b in call.args:
            named = _WHERE.match(src.bare, a, b)
            if named and pasted(src, named.end(), b):
                yield src.found("own-dart-sql", call.start)
                break


# --- a command line run through a shell ----------------------------------------------------------
# https://api.dart.dev/dart-io/Process/run.html : runInShell runs the command through the
# system's shell (/bin/sh -c, cmd.exe /c), so the whole line is shell text.

_PROCESS = re.compile(
    r"(?<![\w$.])(?:io\s*\.\s*)?Process\s*\.\s*(?:run|runSync|start)\s*\("  # dart:io as io too
)
_SHELL = re.compile(
    r"\s*['\"](?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)['\"]\s*"
)
_IN_SHELL = re.compile(r"\s*runInShell\s*:\s*true\b")


def _shell(src: Source) -> Iterator[Found]:
    for call in src.calls(_PROCESS):
        if len(call.args) < 2:
            continue
        in_shell = any(_IN_SHELL.match(src.bare, a, b) for a, b in call.args[2:])
        through_shell = in_shell or bool(_SHELL.fullmatch(src.clean, *call.args[0]))
        if not through_shell:
            continue
        parts = call.args[:2] if in_shell else call.args[1:2]
        listed = [item for a, b in parts for item in items(src, a, b)]
        if any(pasted(src, *item) for item in listed) or (
            _CMD.fullmatch(src.clean, *call.args[0]) and any(_handed(src, *i) for i in listed)
        ):
            yield src.found("own-dart-shell", call.start)


# cmd.exe /c joins every argument after it into one line and reads & | < > in it.
_CMD = re.compile(r"\s*['\"]cmd(?:\.exe)?['\"]\s*")


def _handed(src: Source, a: int, b: int) -> bool:
    """A bare name the function was handed (or any variable not holding fixed text)."""
    name = src.bare[a:b].strip()
    return bool(re.fullmatch(r"[A-Za-z_]\w*", name)) and _text_of(src, a, b) is None


# --- certificate checks that accept everything ---------------------------------------------------
# https://api.dart.dev/dart-io/HttpClient/badCertificateCallback.html : returning true accepts a
# certificate that failed the check. SecureSocket.connect's onBadCertificate works the same way;
# dio's IOHttpClientAdapter hands over the HttpClient it builds.

_BAD_CERT = re.compile(
    r"\b(?:badCertificateCallback\s*=|badCertificateCallback\s*:|onBadCertificate\s*:)\s*"
    r"\(?\s*\([^()]*\)\s*(?:=>\s*(?P<arrow>[\w.!]+)\s*[;,)}\n]"  # ((cert, host, port) {...}) too
    r"|\{\s*return\s+(?P<block>[\w.!]+)\s*;\s*\})"
)


# The callback named, defined in the same file: `client.badCertificateCallback = acceptAny;`
# with `static bool acceptAny(X509Certificate c, String h, int p) => true;`.
_BAD_CERT_NAMED = re.compile(
    r"\b(?:badCertificateCallback\s*=|badCertificateCallback\s*:|onBadCertificate\s*:)\s*"
    r"(?P<fn>[A-Za-z_]\w*)\s*[;,)}\n]"
)


def _returns_true(src: Source, name: str) -> bool:
    n = re.escape(name)
    return bool(
        re.search(
            rf"\bbool\s+{n}\s*\([^()]*\)\s*(?:=>\s*true\s*;|\{{\s*return\s+true\s*;\s*\}})",
            src.bare,
        )
    )


_LOOPBACK = re.compile(
    r"""['"](?:127\.0\.0\.1|localhost|::1)['"]|InternetAddress\s*\.\s*loopback"""
)


def _own_device(src: Source, at: int) -> bool:
    """The client talks to this device itself (127.0.0.1): its own self-signed certificate."""
    return bool(_LOOPBACK.search(src.window(src.line(at), 4, 12, clean=True)))


def _tls(src: Source) -> Iterator[Found]:
    for m in _BAD_CERT_NAMED.finditer(src.bare):
        fn = m.group("fn")
        if fn in ("null", "true", "false") or not _returns_true(src, fn):
            continue
        if not _quiet(src, m.start()) and not _own_device(src, m.start()):
            yield src.found("own-dart-tls-off", m.start())
    for m in _BAD_CERT.finditer(src.bare):
        value = m.group("arrow") or m.group("block") or ""
        if value == "false" or _quiet(src, m.start()) or _own_device(src, m.start()):
            continue
        guarded = any(
            re.search(r"\bif\b", head) and _SETTING.search(head) for head in blocks(src, m.start())
        )
        if value == "true":
            rule = "own-dart-tls-off-option" if guarded else "own-dart-tls-off"
            yield src.found(rule, m.start())
        elif _SETTING.search(value):  # => allowSelfSigned: the app's own setting decides
            yield src.found("own-dart-tls-off-option", m.start())


# --- MD5 or SHA-1 on a password ------------------------------------------------------------------
# https://pub.dev/packages/crypto : md5 and sha1 are Hash objects; convert() hashes bytes.

_WEAK_HASH = re.compile(r"(?<![\w$.])(?:md5|sha1)\s*\.\s*convert\s*\(")
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field|controller")


def _crypto(src: Source) -> Iterator[Found]:
    for rx, rule in ((_WEAK_HASH, "own-dart-pwhash"), (_FAST_HASH, "own-dart-pwfast")):
        for call in src.calls(rx):
            near = src.window(src.line(call.start), 2, 1)
            if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
                yield src.found(rule, call.start)


# One round of SHA-2 over a password (salted or not) is fast to guess; bcrypt, scrypt, Argon2 or
# PBKDF2 with many rounds are made for passwords. Hmac(sha256, ...) is a MAC, not this.
_FAST_HASH = re.compile(r"(?<![\w$.(,])(?:sha224|sha256|sha384|sha512)\s*\.\s*convert\s*\(")


# --- a guessable generator for a secret ----------------------------------------------------------
# https://api.dart.dev/dart-math/Random/Random.html : "The default implementation ... is not
# suitable for cryptographic purposes"; Random.secure() is.

_RANDOM = re.compile(r"(?<![\w$.])Random\s*\((?:[^()]|\([^()]*\))*\)")  # Random(seed) too
_KEPT = re.compile(r"([A-Za-z_]\w*)\s*=\s*$")
_SECRET = re.compile(
    r"(?i)token|secret|passw|passphrase|api_?key|session_?id|csrf|(?<![a-z])(?:nonce|salt|otp)"
    r"(?![a-z])|(?:reset|verif\w*|confirm\w*|invite|activation|auth\w*|access|recovery|login"
    r"|one_?time)_?(?:code|key|pin)|(?:signing|encryption|private|secret)_?key"
)
_NOT_SECRET = re.compile(r"(?i)\w*cancel\w*token\w*|tokeni[sz]\w*|tokens?_?count|token_?type")


def _random(src: Source) -> Iterator[Found]:
    for m in _RANDOM.finditer(src.bare):
        line = src.line(m.start())
        where = [src.window(line, 2, 0)]
        kept = _KEPT.search(src.bare[max(0, m.start() - 120) : m.start()])
        if kept:  # a generator kept in a variable: the lines that use it say what for
            for use in re.finditer(rf"(?<![\w$]){re.escape(kept.group(1))}\s*\.\s*next", src.bare):
                where.append(src.window(src.line(use.start()), 3, 0))
        if any(_SECRET.search(_NOT_SECRET.sub("", w)) for w in where):
            yield src.found("own-dart-random", m.start())
    # The clock as the secret: `int token = DateTime.now().millisecondsSinceEpoch % 999999;`, or
    # returned from a function named for one (generateToken). An expiry time is left alone.
    for m in _CLOCK.finditer(src.bare):
        a, _b = src.statement(m.start())
        target = _TARGET.match(src.bare, a)
        name = target.group(1) if target else _function_above(src, m.start())
        name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)  # generateToken -> generate_Token
        if _SECRET.search(_NOT_SECRET.sub("", name)) and not _A_TIME.search(name):
            yield src.found("own-dart-random", m.start())


_CLOCK = re.compile(r"\bDateTime\s*\.\s*now\s*\(\s*\)\s*\.\s*(?:milli|micro)secondsSinceEpoch\b")
_TARGET = re.compile(r"\s*(?:(?:final|var|const|int|String|late)\s+)*([A-Za-z_]\w*)\s*=(?!=)")
_A_TIME = re.compile(r"(?i)expir|time|stamp|ttl|age|issued|until|since|at$|_at_|date|refresh_?at")


def _function_above(src: Source, at: int) -> str:
    """The name of the nearest function header above the offset ('' when none)."""
    heads = list(
        re.finditer(r"([A-Za-z_]\w*)\s*\([^()]*\)\s*(?:async\s*)?(?:\{|=>)", src.bare[:at])
    )
    return heads[-1].group(1) if heads else ""


# --- keys and IVs written into the code, ECB ----------------------------------------------------
# https://pub.dev/packages/encrypt : Key.fromUtf8 / fromBase64 / fromBase16 and IV.from... build
# a key or IV from the text given; IV.fromLength(n) is n zero bytes; AESMode.ecb encrypts equal
# blocks to equal ciphertext.

_PKG = r"(?<![\w$.])(?:[a-z]\w*\s*\.\s*)?"  # enc.Key, enc.AESMode: the import's prefix
_FIXED_KEY = re.compile(_PKG + r"Key\s*\.\s*from(?:Utf8|Base64|Base16)\s*\(")
_FIXED_IV = re.compile(_PKG + r"IV\s*\.\s*from(?:Utf8|Base64|Base16)\s*\(")
_ZERO_IV = re.compile(_PKG + r"IV\s*\.\s*fromLength\s*\(")
_ECB = re.compile(_PKG + r"AESMode\s*\.\s*ecb\b")


def _text_of(src: Source, a: int, b: int) -> str | None:
    """The text of a string literal at [a, b), or of the constant a name there holds."""
    arg = src.clean[a:b].strip()
    quoted = re.fullmatch(r"(['\"])([^'\"\n$]*)\1", arg)
    if quoted:
        return quoted.group(2)
    if re.fullmatch(r"[A-Za-z_]\w*", arg):
        held = re.search(rf"\b{arg}\s*=\s*(['\"])([^'\"\n$]*)\1\s*;", src.clean)
        return held.group(2) if held else None
    return None


def _cipher(src: Source) -> Iterator[Found]:
    for rx, rule in ((_FIXED_KEY, "own-dart-key"), (_FIXED_IV, "own-dart-cipher")):
        for call in src.calls(rx):
            literal = _text_of(src, *call.args[0]) if call.args else None
            if literal is not None and len(literal) >= 8:
                yield src.found(rule, call.start)
    for rx in (_ZERO_IV, _ECB):
        for m in rx.finditer(src.bare):
            yield src.found("own-dart-cipher", m.start())


# --- a sign-in that compares with a password written in the code ---------------------------------

_COMPARED = re.compile(
    r"(?i)(?<![\w$.])(?P<var>[\w$]*(?:password|passwd|pwd|passcode|pin)\w*)\s*==\s*"
    r"(?:(?P<q>['\"])(?P<lit>[^'\"\n$]{6,})(?P=q)|(?P<const>[A-Za-z_]\w*))(?!\s*[.(\[])"
)
_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|your\w*|todo|placeholder|example\w*)$")


def _hard_login(src: Source) -> Iterator[Found]:
    for m in _COMPARED.finditer(src.clean):
        if not src.is_code(m.start()) or re.search(r"(?i)hint|label|length|field|confirm", m[1]):
            continue
        value = m["lit"]
        if m["const"]:
            held = re.search(
                rf"\b(?:const|final|static)\b[^;=\n]*\b{re.escape(m['const'])}\s*=\s*"
                r"(['\"])(?P<v>[^'\"\n$]{6,})\1\s*;",
                src.clean,
            )
            value = held["v"] if held else None
        if value and not _PLACEHOLDER.search(value) and not _quiet(src, m.start()):
            yield src.found("own-dart-hard-login", m.start())


# --- a password or token written to the log ------------------------------------------------------
# print and debugPrint go to the device log in release builds too (logcat, the Console app);
# dart:developer's log and package:logging's records end up there as well.

_LOG_CALL = re.compile(
    r"(?<![\w$.])(?:print|debugPrint|log|developer\s*\.\s*log)\s*\("
    r"|(?<![\w$])(?:_?logger|_?log|Logger\s*\([^()]*\))\s*\.\s*(?:[a-z]\w*)\s*\("
)
_LOGGED = re.compile(
    r"(?i)(?<![\w.])(?:\w*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token"
    # a bare `token` is as often a parser's or a transfer's as a sign-in's: left out
    r"|refresh_?token|id_?token|bearer|private_?key)\w*|jwt)(?!\w)"
)
_NOT_LOGGED = re.compile(
    r"(?i)hint|url|link|length|label|field|reset|type|count|expir|policy|fcm|push|device"
    r"|notification|apns|cancel|controller|visible|obscure|error|valid|forgot|is_?|has_?"
)


# A part of the secret's object that is not the secret: token.url, password.length, key.id.
_PART = re.compile(
    r"\s*[?!]?\.\s*(?:url|uri|length|isEmpty|isNotEmpty|id|name|type|expir\w*|host|runtimeType"
    r"|hashCode|scopes?|createdAt|issuedAt)\b"
)


_BUILT_TEXT = re.compile(r"['\"]|\b\w*(?:password|passwd|secret|token)\w*\s*:\s*\w")


def _logged(src: Source) -> Iterator[Found]:
    for call in src.calls(_LOG_CALL):
        text = src.bare[call.open + 1 : call.close]  # string text is blank, $x holes are kept
        names = set(re.findall(r"(?<![\w.'\"])\$?\{?([A-Za-z_]\w*)(?![\w(])", text))
        # A line of text the function built just above: `final line = 'user=$u pw=$password'`
        # or `format(password: password)`; a value fetched or parsed above is not text.
        above = src.bare[max(0, call.start - 1500) : call.start]
        for name in list(names):
            held = list(re.finditer(rf"\b{re.escape(name)}\s*=(?!=)([^;]*);", above))
            if held and _BUILT_TEXT.search(held[-1].group(1)):
                text += " " + held[-1].group(1)
        hit = [
            m.group(0)
            for m in _LOGGED.finditer(text)
            if not _NOT_LOGGED.search(m.group(0)) and not _PART.match(text, m.end())
        ]
        if hit and not _quiet(src, call.start):
            yield src.found("own-dart-log-secret", call.start)


# --- archive entries written where their names say -----------------------------------------------
# https://pub.dev/packages/archive : an ArchiveFile's name is the path stored in the archive,
# "../" included; nothing checks it unless the code does (path.isWithin).

_UNPACKED = re.compile(r"(?<![\w$])for\s*\(\s*(?:final|var|[A-Za-z_]\w*)\s+(\w+)\s+in\s+([^)]*)\)")
# package:tar and the archive's tar reader: `final entry = reader.current;` inside a moveNext loop.
_READ_ENTRY = re.compile(r"(?<![\w$])(?:final|var)\s+(\w+)\s*=\s*\w*reader\w*\s*\.\s*current\b")
_ARCHIVE = re.compile(r"(?i)archive|ZipDecoder|TarDecoder|\.files\b")
# A check that the path stays inside the folder, or a helper named for one (isWithinOutputPath).
_CONTAINED = re.compile(
    r"(?i)\b\w*(?:isWithin|within|inside|contained|confine|safe_?path|sanitiz)\w*\s*\("
    r"|\.\s*startsWith\s*\(|['\"]\.\.['\"]|canonicalize\s*\("
)
_WRITE = re.compile(r"(?<![\w$.])(?:File|Directory|Link)\s*\(|\.\s*(?:join|joinAll)\s*\(")
_LINK_TARGET = re.compile(
    r"\.\s*(?:create|createSync|update|updateSync)\s*\([^;]*?nameOfLinkedFile"
)


def _block_end(bare: str, at: int) -> int:
    """The end of the innermost {...} block the offset sits in."""
    depth = 0
    for i in range(at, len(bare)):
        if bare[i] == "{":
            depth += 1
        elif bare[i] == "}":
            depth -= 1
            if depth < 0:
                return i
    return len(bare)


def _zip(src: Source) -> Iterator[Found]:
    if not re.search(
        r"ZipDecoder|TarDecoder|TarReader|ArchiveFile|package:(?:archive|tar)", src.clean
    ):
        return
    regions: list[tuple[str, int, int]] = []
    for loop in _UNPACKED.finditer(src.bare):
        if _ARCHIVE.search(loop.group(2)):
            body_at = src.bare.find("{", loop.end())
            end = close_of(src.bare, body_at, len(src.bare)) if body_at >= 0 else -1
            if end > 0:
                regions.append((loop.group(1), body_at, end))
    for m in _READ_ENTRY.finditer(src.bare):
        regions.append((m.group(1), m.end(), _block_end(src.bare, m.end())))
    for entry, a, b in regions:
        if _CONTAINED.search(src.bare, a, b):
            continue  # the path is checked to stay inside the folder
        used = re.search(rf"(?<![\w$]){entry}\s*\.\s*name\b", src.bare[a:b])
        if used and (_WRITE.search(src.bare, a, b) or "writeAs" in src.bare[a:b]):
            yield src.found("own-dart-zip", a + used.start())
    # A symbolic link made to point where the archive says: "../../etc", outside the folder.
    for m in _LINK_TARGET.finditer(src.bare):
        around = src.window(src.line(m.start()), 6, 0)
        if not re.search(r"isWithin[^;]*nameOfLinkedFile|nameOfLinkedFile[^;]*isWithin", around):
            yield src.found("own-dart-zip", m.start())


_CHECKS: tuple[Check, ...] = (
    _sql, _shell, _tls, _crypto, _random, _cipher, _hard_login, _logged, _zip,
)  # fmt: skip


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if _SKIPPED.search(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"rawQuery|rawInsert|rawUpdate|rawDelete|customSelect|customStatement|customUpdate"
    r"|customInsert|mappedResultsQuery|Sql|execute|select|prepare|query|update|delete|Process"
    r"|badCertificateCallback|onBadCertificate|md5|sha1|Random|Key|IV|AESMode|password|passwd"
    r"|pwd|passcode|pin|print|debugPrint|log|logger|ZipDecoder|TarDecoder|ArchiveFile"
)
MODULE = Module(
    checks={"dart": tuple(_read(c) for c in _CHECKS)},
    words={"dart": _WORDS},
)
