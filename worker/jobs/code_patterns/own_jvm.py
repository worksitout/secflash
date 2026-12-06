"""SecFlash's own line rules for Java and Kotlin server code (servlets, Spring, JAX-RS), which no
other tool here reads: SQL text joined with a value and run (JDBC, JdbcTemplate, JPA), request
data in a command, a file path, an outgoing address, a redirect, the response body or an object
loader (ObjectInputStream, XStream), archive entries written under their own names, sign-in
tokens read with jjwt's parse() or signed with a short secret, MD5 or SHA-1 on a password, and
Spring Security's CSRF check switched off in an app that signs people in with a session.
Written from the JDK's, Spring's and jjwt's own documentation; none comes from another
scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found, Span), .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Call, Found, Source, Span
from worker.jobs.code_patterns.own_text import calls_of

# A class by its name, with or without `new` and its package (java.io.File).
_CLASS = r"(?<![\w.])(?:[a-z_][a-z0-9_]*\.)*"
_NEW = r"(?<![\w.])(?:new\s+)?(?:[a-z_][a-z0-9_]*\.)*"

# --- SQL text joined with a value --------------------------------------------------------------

# Calls that only ever take SQL, and calls that take SQL among other things (the text must
# then read as SQL).
_SQL_ONLY = (
    r"executeQuery|executeUpdate|executeLargeUpdate|prepareStatement|prepareCall|addBatch"
    r"|createNativeQuery|createSQLQuery|createQuery|queryForObject|queryForList|queryForMap"
    r"|queryForRowSet"
)
_RUNS_SQL = re.compile(rf"\.\s*(?:{_SQL_ONLY}|execute|query|update|batchUpdate)\s*\(")
_SQL_ONLY_CALL = re.compile(rf"\.\s*(?:{_SQL_ONLY})\s*\(")
_SQL = re.compile(
    r"(?is)\bselect\b.+\bfrom\b|\binsert\s+into\b|\bupdate\b.+\bset\b|\bdelete\s+from\b"
)
# Where a value goes in SQL: after a comparison, or inside VALUES(...) or IN (...).
_VALUE_PLACE = re.compile(r"(?is)(?:[=<>]|\blike|\bin\s*\([^)]*|\bvalues\s*\([^)]*)\s*['\"%]*$")
_TEXT = re.compile(r'"((?:\\.|[^"\\\n])*)"')
_JOINED = re.compile(r"\s*\+\s*(?:String\s*\.\s*valueOf\s*\(\s*)?([a-z_]\w*)(?!\w*\s*\()")
_KOTLIN_HOLE = re.compile(r"\$\{?\s*([a-z_]\w*)")
_FORMAT = re.compile(r"String\s*\.\s*format\s*\(|\"\s*\.\s*format(?:ted)?\s*\(")
_PERCENT = re.compile(r"%s")
_NAME = re.compile(r"(?<![\w.\"])[a-z_]\w*(?!\w*\s*\()")
_SIMPLE = re.compile(r"\s*([A-Za-z_]\w*)\s*")
_FIXED_TEXT = re.compile(r"\s*(?:\"[^\"\n]*\"|[A-Z][A-Z0-9_]*|\d+)\s*;?\s*")
_NUMBER_TYPE = (
    r"(?:int|long|short|double|float|boolean|Integer|Long|Short|Double|Float|Boolean|BigDecimal"
    r"|BigInteger|UUID)"
)


def _harmless(src: Source, name: str, at: int) -> bool:
    """Whether the name can't carry a visitor's text: the file declares it as a number, a
    yes/no or a UUID, or the line that last gave it a value gave it fixed text."""
    n = re.escape(name)
    if re.search(
        rf"(?<![\w.]){_NUMBER_TYPE}\s+{n}\b|(?<![\w.]){n}\s*:\s*{_NUMBER_TYPE}\b", src.bare
    ):
        return True
    for _, a, b, appended in src.assignments(name, at)[:1]:
        return not appended and bool(_FIXED_TEXT.fullmatch(src.bare, a, b))
    return False


def _put_in(src: Source, span: Span) -> str | None:
    """The first name placed where a value goes in the SQL text at the span."""
    a, b = span
    sofar = ""
    for m in _TEXT.finditer(src.clean, a, b):
        if not src.is_code(m.start()):
            continue
        if src.lang == "kotlin":
            for hole in _KOTLIN_HOLE.finditer(m.group(1)):
                before = sofar + m.group(1)[: hole.start()]
                if _SQL.search(before) and _VALUE_PLACE.search(before):
                    return hole.group(1)
        sofar += m.group(1)
        joined = _JOINED.match(src.bare, m.end(), b)
        if joined and _SQL.search(sofar) and _VALUE_PLACE.search(sofar):
            return joined.group(1)
    if _FORMAT.search(src.bare, a, b) and _SQL.search(sofar):
        marks = [m for m in _PERCENT.finditer(sofar) if _VALUE_PLACE.search(sofar[: m.start()])]
        names = _NAME.findall(src.bare[a:b])
        if marks and names:
            return str(names[-1])
    return None


def _texts(src: Source, span: Span) -> list[Span]:
    """The expression at the span, and what its name was given in the lines above."""
    out = [span]
    name = _SIMPLE.fullmatch(src.bare[span[0] : span[1]])
    if name:
        for _, a, b, _appended in src.assignments(name.group(1), span[0], 40)[:3]:
            out.append((a, b))
    return out


def _sql(src: Source) -> Iterator[Found]:
    for call in src.calls(_RUNS_SQL):
        if not call.args:
            continue
        first = call.args[0]
        sure = bool(_SQL_ONLY_CALL.match(src.bare, call.start))
        for span in _texts(src, first):
            name = _put_in(src, span)
            if name and not _harmless(src, name, span[0]):
                yield src.found("own-java-sql", call.start, src.dirty(*span))
                break
        else:
            # The whole text comes from the request.
            reads_as_sql = any(_SQL.search(src.clean[a:b]) for a, b in _texts(src, first))
            if (sure or reads_as_sql) and (origin := src.dirty(*first)):
                yield src.found("own-java-sql", call.start, origin)


# --- request data in a dangerous call ----------------------------------------------------------

_EXEC = re.compile(r"\.\s*exec\s*\(|" + _NEW + r"ProcessBuilder\s*\(")
_LOADS = re.compile(_NEW + r"ObjectInputStream\s*\(|\.\s*fromXML\s*\(")
_FETCH = re.compile(
    _NEW + r"URL\s*\(|\.\s*(?:getForObject|getForEntity|postForObject|postForEntity)"
    r"\s*\(|" + _CLASS + r"Jsoup\s*\.\s*connect\s*\(|" + _CLASS + r"URI\s*\.\s*create\s*\("
)
_FETCHED = re.compile(
    r"openStream|openConnection|HttpRequest|HttpClient|getForObject|Jsoup|send\s*\("
)
_REDIRECT = re.compile(r"\.\s*sendRedirect\s*\(|" + _NEW + r"RedirectView\s*\(")
_REDIRECT_TEXT = re.compile(r'"redirect:"\s*\+')
_WRITES = re.compile(
    r"\.\s*getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|append|printf)\s*\("
    r"|\.\s*getOutputStream\s*\(\s*\)\s*\.\s*(?:print|println)\s*\("
)
_FILE = re.compile(
    _NEW + r"(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter"
    r"|RandomAccessFile)\s*\(|" + _CLASS + r"(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\("
    r"|\.\s*resolve\s*\("
)
_ESCAPES = calls_of(
    r"[\w.]*escapeHtml\w*|[\w.]*htmlEscape|[\w.]*encodeForHTML\w*|[\w.]*forHtml\w*"
    r"|URLEncoder\s*\.\s*encode|[\w.]*sanitize\w*"
)
_FILE_NAME_ONLY = calls_of(
    r"FilenameUtils\s*\.\s*(?:getName|getBaseName)|[\w.]*cleanPath|UUID\s*\.\s*\w+"
)
_URL_CLEAN = calls_of(r"URLEncoder\s*\.\s*encode|UriUtils\s*\.\s*encode\w*")
# A check on the value near the call: an allowed list, an exact comparison, a path kept inside
# its folder.
_CHECKED = re.compile(
    r"\.\s*(?:equals|equalsIgnoreCase|matches|startsWith|contains|containsKey)\s*\("
    r"|(?i:allow|whitelist|permitted|trusted)|getCanonical|toRealPath|normalize\s*\("
)


def _checked(src: Source, call: Call, span: Span) -> bool:
    """Whether a line near the call checks one of the names the expression uses."""
    names = set(re.findall(r"(?<![\w.])[a-z_]\w*", src.bare[span[0] : span[1]])) - {
        "request", "req", "new", "response",
    }  # fmt: skip
    line = src.line(call.start)
    for text in src.window(line, 12, 4).splitlines():
        if _CHECKED.search(text) and any(
            re.search(rf"(?<![\w$]){re.escape(n)}(?![\w$])", text) for n in names
        ):
            return True
    return False


def _flows(src: Source) -> Iterator[Found]:
    """Request data followed into a call, one rule per kind of call."""
    for call in src.calls(_EXEC):
        origin = next((o for a, b in call.args if (o := src.dirty(a, b))), 0)
        if origin and not _checked(src, call, (call.open, call.close)):
            yield src.found("own-java-shell", call.start, origin)
    xstream = "XStream" in src.bare
    for call in src.calls(_LOADS):
        if not call.args or (src.bare[call.start] == "." and not xstream):
            continue
        if origin := src.dirty(*call.args[0]):
            yield src.found("own-java-deserialize", call.start, origin)
    for call in src.calls(_FETCH):
        if not call.args:
            continue
        a, b = src.statement(call.start)
        if not _FETCHED.search(src.bare, a, b):
            continue  # an address that is only parsed or compared
        first = call.args[0]
        if (origin := src.dirty(*first, _URL_CLEAN)) and not _checked(src, call, first):
            yield src.found("own-java-ssrf", call.start, origin)
    for call in src.calls(_REDIRECT):
        if not call.args:
            continue
        first = call.args[0]
        if src.clean[first[0] : first[1]].lstrip().startswith('"/'):
            continue  # one of the app's own paths, with a part filled in
        if (origin := src.dirty(*first, _URL_CLEAN)) and not _checked(src, call, first):
            yield src.found("own-java-redirect", call.start, origin)
    for m in _REDIRECT_TEXT.finditer(src.clean):
        if not src.is_code(m.end() - 1):
            continue
        span = (m.end(), src.statement(m.end())[1])
        call = Call(m.start(), m.start(), m.end(), ())
        if (origin := src.dirty(*span, _URL_CLEAN)) and not _checked(src, call, span):
            yield src.found("own-java-redirect", m.start(), origin)
    for call in src.calls(_WRITES):
        if call.args and (origin := src.dirty(call.open + 1, call.close, _ESCAPES)):
            yield src.found("own-java-xss", call.start, origin)
    for call in src.calls(_FILE):
        span = (call.open + 1, call.close)
        if (origin := src.dirty(*span, _FILE_NAME_ONLY)) and not _checked(src, call, span):
            yield src.found("own-java-path", call.start, origin)


# --- archive entries written under their own names ---------------------------------------------

_ARCHIVE = re.compile(r"ZipEntry|ZipInputStream|ZipFile|ArchiveEntry|JarEntry")
_ENTRY_PATH = re.compile(_NEW + r"File\s*\(|\.\s*resolve\s*\(")
_ENTRY_NAME = re.compile(r"\s*\w+\s*\.\s*(?:getName\s*\(\s*\)|name)\s*")
_INSIDE_CHECK = re.compile(
    r"startsWith|getCanonical|toRealPath|normalize\s*\(|\.\.|(?i:traversal|zip_?slip|isInside"
    r"|isChild|isSub|ensureInside|check\w*path|valid\w*path)"
)


def _zipslip(src: Source) -> Iterator[Found]:
    if not _ARCHIVE.search(src.bare):
        return
    for call in src.calls(_ENTRY_PATH):
        if not call.args or not _ENTRY_NAME.fullmatch(src.bare, *call.args[-1]):
            continue
        line = src.line(call.start)
        if not _INSIDE_CHECK.search(src.window(line, 6, 10, clean=True)):
            at = call.start + (src.bare[call.start] == ".")
            yield src.found("own-java-zipslip", at)


# --- Spring Security's CSRF check switched off -------------------------------------------------

_CSRF_OFF = re.compile(
    r"\.\s*csrf\s*\(\s*\)\s*\.\s*disable\s*\(|\.\s*csrf\s*\(\s*\w+\s*->\s*\w+\s*\.\s*disable\s*\("
    r"|\.\s*csrf\s*\(\s*\w+\s*::\s*disable\s*\)|(?<![\w.])csrf\s*\{\s*disable\s*\(\s*\)\s*\}"
)
# Sign-in kept in a session cookie, which is what a forged request rides on. An API that
# takes a token with every request (STATELESS) has nothing to forge.
_SESSION_LOGIN = re.compile(r"formLogin|rememberMe|oauth2Login")
_STATELESS = re.compile(r"STATELESS")


def _csrf(src: Source) -> Iterator[Found]:
    if _STATELESS.search(src.bare) or not _SESSION_LOGIN.search(src.bare):
        return
    for m in _CSRF_OFF.finditer(src.bare):
        yield src.found("own-java-csrf-off", m.start() + (src.bare[m.start()] == "."))


# --- sign-in tokens and password hashing -------------------------------------------------------

_JWT_PARSER = re.compile(_CLASS + r"Jwts\s*\.\s*parser(?:Builder)?\s*\(")
# parse() takes a token with no signature as well; the parse...Jws calls refuse one.
_JWT_OPEN = re.compile(r"\.\s*(?:parse|parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims)\s*\(")
_JWT_KEY = re.compile(r"\.\s*(?:setSigningKey|signWith|verifyWith)\s*\(")
_HMAC = re.compile(_CLASS + r"Algorithm\s*\.\s*HMAC\d+\s*\(")
SHORT_SECRET = 32
_WEAK_HASH = re.compile(
    r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"|DigestUtils\s*\.\s*(?:md5|sha1)\w*"
    r"\s*\(|Hashing\s*\.\s*(?:md5|sha1)\s*\("
)
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")


def _jwt(src: Source) -> Iterator[Found]:
    for m in _JWT_PARSER.finditer(src.bare):
        a, b = m.start(), src.statement(m.start())[1]
        if opened := _JWT_OPEN.search(src.bare, a, b):
            yield src.found("own-java-jwt-noverify", opened.start() + 1)
    for call in [*src.calls(_JWT_KEY), *src.calls(_HMAC)]:
        for a, b in call.args:
            value = src.literal(a, b)
            if value is not None and len(value) < SHORT_SECRET:
                yield src.found("own-java-jwt-secret", call.start)
                break


def _pwhash(src: Source) -> Iterator[Found]:
    for m in _WEAK_HASH.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        line = src.line(m.start())
        names = _PASSWORD.findall(src.window(line, 1, 4))
        if any(not _NOT_A_PASSWORD.search(n) for n in names):
            yield src.found("own-java-pwhash", m.start())


_CHECKS = (_sql, _flows, _zipslip, _jwt, _pwhash, _csrf)
_WORDS = (
    r"execute|prepare|create\w*Query|queryFor|\.query\(|\.update\(|exec\(|ProcessBuilder"
    r"|ObjectInputStream|fromXML|URL\(|getFor|postFor|Jsoup|sendRedirect|redirect:|RedirectView"
    r"|getWriter|getOutputStream|File|Paths|Path\.of|ZipEntry|ArchiveEntry|Jwts|HMAC|MessageDigest"
    r"|DigestUtils|Hashing|csrf|resolve"
)
MODULE = Module(
    checks={"java": _CHECKS, "kotlin": _CHECKS},
    words={"java": _WORDS, "kotlin": _WORDS},
)
