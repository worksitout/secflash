"""SecFlash's own line rules for Scala server code: SQL text with a value pasted in (Anorm's
SQL(s"..."), Slick's and Quill's #$, Doobie's Fragment.const, JDBC), a command line built from a
value (a shell's -c text, or one text run by scala.sys.process), a certificate or host name
check that accepts everything, MD5 or SHA-1 on a password, scala.util.Random making a token
or a password, a sign-in cookie made with httpOnly or secure false, and the JVM parser rules
(own_jvm_parsers: XML entities, Jackson typing, XPath text, zip slip, YAML). Opengrep follows
request data (sf-scala-*); these need no request. Tests, the sbt build and build output are left
alone.
Written from the libraries' own docs (links beside each rule); none comes from another
scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_more_read, .own_jvm_parsers.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns import own_jvm_parsers as parsers
from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_more_read import given, own_part, pasted

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100

_SKIPPED = re.compile(
    r"(?:^|/)(?:test|tests|it|project|target|benchmarks?)/|(?:Spec|Test|Tests|Suite)\.scala$"
)


# --- SQL text with a value pasted in -------------------------------------------------------------
# https://playframework.github.io/anorm/ (SQL("...") takes the text as it is; SQL"..." binds),
# https://scala-slick.org/doc/stable/sql.html ("#$" splices a literal value into the text),
# https://typelevel.org/doobie/docs/08-Fragments.html (Fragment.const pastes), and JDBC.

_SQL_CALL = re.compile(
    r"(?<![\w$.])(?:anorm\s*\.\s*)?SQL\s*\(|\bSQLSyntax\s*\.\s*createUnsafely\s*\("
    r"|\bFragment\s*\.\s*const0?\s*\(|\.\s*(?:executeQuery|executeUpdate|executeLargeUpdate"
    r"|prepareStatement|addBatch)\s*\(|(?i:\w*(?:stmt|statement))\s*\.\s*execute\s*\("
    # Ebean (https://ebean.io/docs/query/rawsql) and JPA take the SQL text as the first argument
    r"|\bRawSqlBuilder\s*\.\s*(?:parse|unparsed)\s*\(|\.\s*(?:createSqlQuery|createSqlUpdate"
    r"|createNativeQuery)\s*\("
)
_RAW = re.compile(r"(?:SQLSyntax\s*\.\s*createUnsafely|Fragment\s*\.\s*const0?)\s*\(")
_LITERAL = re.compile(r"\s*\"[^\"\n]*\"\s*")
_SPLICED = re.compile(
    r"(?<![\w$])(?:sql|sqlu|tsql|infix)(?:\"\"\"(?P<long>.*?)\"\"\"|\"(?P<short>(?:\\.|[^\"\\\n])*)\")",
    re.S,
)
_SPLICE = re.compile(r"#\$\{?([A-Za-z_][\w.]*)")


_JOINED = re.compile(
    r"(?:\+\s*([A-Za-z_]\w*)\b(?!\s*[.(])|\b([A-Za-z_]\w*)\s*\+)|\$\{?([A-Za-z_]\w*)"
)
_DECLARED = r"(?<![\w$.]){n}\s*:\s*(?P<type>[\w\[\]]+)"


def _text_param(src: Source, a: int, b: int, depth: int = 0) -> bool:
    """Whether the text at [a, b) (or the text a name there was given) joins in a name whose
    nearest declaration above is a String: own_part reads a name declared a number anywhere in
    the file as a number, and two handlers often share a parameter name (id: Long, id: String)."""
    code = src.bare[a:b]
    names = {n for m in _JOINED.finditer(code) for n in m.groups() if n}
    for name in names:
        decls = list(re.finditer(_DECLARED.format(n=re.escape(name)), src.bare[:a]))
        if decls and re.fullmatch(r"String|Option\[String\]", decls[-1].group("type")):
            return True
    single = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", code)
    if single and depth < 2 and (span := given(src, single.group(1), a)) is not None:
        return _text_param(src, *span, depth=depth + 1)
    return False


def _sql(src: Source) -> Iterator[Found]:
    for call in src.calls(_SQL_CALL):
        if not call.args:
            continue
        a, b = call.args[0]
        # Fragment.const and createUnsafely take raw SQL: any name that is not the app's own.
        raw = _RAW.match(src.bare, call.start) and not _LITERAL.fullmatch(src.clean, a, b)
        if (
            pasted(src, a, b)
            or (raw and not own_part(src, src.bare[a:b]))
            or _text_param(src, a, b)
        ):
            yield src.found("own-scala-sql", call.start)
    for m in _SPLICED.finditer(src.clean):
        body = m.group("long") if m.group("long") is not None else m.group("short") or ""
        if src.is_code(m.start()) and any(not own_part(src, n) for n in _SPLICE.findall(body)):
            yield src.found("own-scala-sql", m.start())


# --- a command line built from a value -----------------------------------------------------------
# https://www.scala-lang.org/api/current/scala/sys/process.html : a String is split on spaces
# into the program and its arguments; Seq("sh", "-c", text) hands the text to a shell.

_LIST = re.compile(r"(?<![\w$.])(?:Seq|List|Array)\s*\(")
_SHELL = re.compile(
    r"\s*\"(?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)\"\s*"
)
_FLAG = re.compile(r"\s*\"(?:-c|/c|/C|-Command)\"\s*")
_RUN = re.compile(r"\.\s*(?:!!?|lazyLines|lineStream)(?![=\w])")
_EXEC = re.compile(r"\bRuntime\s*\.\s*getRuntime(?:\s*\(\s*\))?\s*\.\s*exec\s*\(")


def _receiver(src: Source, dot: int) -> tuple[int, int] | None:
    """The span of what .! is called on: a string literal (with its interpolator) or a bracket."""
    j = dot - 1
    while j >= 0 and src.bare[j].isspace():
        j -= 1
    if j < 0:
        return None
    if src.bare[j] == '"':
        start = src.bare.rfind('"', 0, j)
        while start > 0 and (src.bare[start - 1].isalnum() or src.bare[start - 1] == "_"):
            start -= 1
        return (start, j + 1) if start >= 0 else None
    if src.bare[j] == ")":
        depth = 0
        for i in range(j, max(-1, j - 2000), -1):
            depth += (src.bare[i] == ")") - (src.bare[i] == "(")
            if depth == 0:
                return i, j + 1
    return None


def _shell(src: Source) -> Iterator[Found]:
    for call in src.calls(_LIST):
        args = call.args
        if (
            len(args) >= 3
            and _SHELL.fullmatch(src.clean, *args[0])
            and _FLAG.fullmatch(src.clean, *args[1])
            and pasted(src, *args[2])
        ):
            yield src.found("own-scala-shell", call.start)
    for m in _RUN.finditer(src.bare):
        span = _receiver(src, m.start())
        if span is None or re.match(
            r"\s*(?:Seq|List|Array|Process\s*\(\s*(?:Seq|List))\b", src.bare[span[0] : span[1]]
        ):
            continue
        if pasted(src, *span):
            yield src.found("own-scala-shell", span[0])
    for call in src.calls(_EXEC):
        if call.args and pasted(src, *call.args[0]):
            yield src.found("own-scala-shell", call.start)


# --- certificate and host name checks that accept everything -------------------------------------
# https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/net/ssl/X509TrustManager.html
# (checkServerTrusted throws to refuse) and .../HostnameVerifier.html (verify returns true to
# accept).

_TRUST_ALL = re.compile(
    r"\bdef\s+checkServerTrusted\s*\([^()]*\)\s*(?::\s*Unit\s*)?"
    r"(?:=\s*(?:\(\s*\)|\{\s*\}|\{\s*\(\s*\)\s*\})|\{\s*\})"
)
_ANY_HOST = re.compile(
    r"\bdef\s+verify\s*\([^()]*\)\s*(?::\s*Boolean\s*)?=\s*true\b"
    r"|\bset(?:Default)?HostnameVerifier\s*\(\s*\([^()]*\)\s*=>\s*true\b"
)


def _tls(src: Source) -> Iterator[Found]:
    for m in _TRUST_ALL.finditer(src.bare):
        yield src.found("own-scala-tls-off", m.start())
    for m in _ANY_HOST.finditer(src.bare):
        near = src.window(src.line(m.start()), 6, 1)
        if "HostnameVerifier" in near:
            yield src.found("own-scala-tls-off", m.start())


# --- MD5 or SHA-1 on a password ------------------------------------------------------------------
# https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/security/MessageDigest.html

# (Single quotes too: Groovy reads these rules through own_groovy.)
_WEAK_HASH = re.compile(r"\bMessageDigest\s*\.\s*getInstance\s*\(\s*['\"](?:MD5|MD2|SHA-?1)['\"]")
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")


def weak_password_hash(src: Source) -> Iterator[Found]:
    for m in _WEAK_HASH.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        # The line after too: md.digest(password.getBytes) usually follows the getInstance.
        near = src.window(src.line(m.start()), 2, 1)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found("own-scala-pwhash", m.start())


# --- a guessable generator for a secret ----------------------------------------------------------
# https://www.scala-lang.org/api/current/scala/util/Random.html wraps java.util.Random, which
# is not for secrets; java.security.SecureRandom is.

_RANDOM = re.compile(
    r"(?<![\w$.])(?:scala\s*\.\s*util\s*\.\s*)?Random\s*\.\s*(?:alphanumeric|nextString"
    r"|nextInt|nextLong|nextBytes|nextPrintableChar)\b"
    r"|\bnew\s+(?:scala\s*\.\s*util\s*\.\s*|java\s*\.\s*util\s*\.\s*)?Random\s*\("
)
_SECRET = re.compile(
    r"(?i)token|secret|passw|passphrase|api_?key|session_?id|csrf|(?<![a-z])(?:nonce|salt|otp)"
    r"(?![a-z])|(?:reset|verif\w*|confirm\w*|invite|activation|auth\w*|access|recovery|login"
    r"|one_?time)_?(?:code|key|pin)|(?:signing|encryption|private|secret)_?key"
)
_NOT_SECRET = re.compile(r"(?i)\w*cancel\w*token\w*|tokeni[sz]\w*|tokens?_?count|token_?type")


def guessable_secret(src: Source) -> Iterator[Found]:
    for m in _RANDOM.finditer(src.bare):
        where = src.window(src.line(m.start()), 2, 0)
        if _SECRET.search(_NOT_SECRET.sub("", where)):
            yield src.found("own-scala-random", m.start())


# --- a sign-in cookie made with its protections off ----------------------------------------------
# https://www.playframework.com/documentation/latest/api/scala/play/api/mvc/Cookie.html and Akka
# HTTP's HttpCookie: httpOnly and secure are named arguments; false is written on purpose.

_COOKIE = re.compile(r"(?<![\w$.])(?:new\s+)?(?:Cookie|HttpCookie|DiscardingCookie)\s*\(")
_FLAG_OFF = re.compile(r"\b(?:httpOnly|secure)\s*=\s*false\b")
_SIGN_IN = re.compile(r"(?i)sess|auth|token|login|remember|jwt|sid\b|user|account|admin")


def _cookie(src: Source) -> Iterator[Found]:
    for call in src.calls(_COOKIE):
        if not call.args or not _FLAG_OFF.search(src.bare, call.open, call.close):
            continue
        name = src.clean[call.args[0][0] : call.args[0][1]]
        if _SIGN_IN.search(name):
            yield src.found("own-scala-cookie", call.start)


def _parsers(src: Source) -> Iterator[Found]:
    yield from parsers.all_rules(src, "scala")


_CHECKS: tuple[Check, ...] = (
    _sql,
    _shell,
    _tls,
    weak_password_hash,
    guessable_secret,
    _cookie,
    _parsers,
)


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if _SKIPPED.search(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"SQL|Fragment|execute\w*|prepareStatement|addBatch|sql|sqlu|tsql|infix|Seq|List|Array"
    r"|RawSqlBuilder|createSqlQuery|createSqlUpdate|createNativeQuery"
    r"|!|lazyLines|lineStream|Runtime|checkServerTrusted|verify|HostnameVerifier"
    r"|MessageDigest|Random|Cookie|" + parsers.WORDS
)
MODULE = Module(
    checks={"scala": tuple(_read(c) for c in _CHECKS)},
    words={"scala": _WORDS},
)
