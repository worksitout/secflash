"""SecFlash's own line rules for Groovy: Grails apps (request data followed into a shell command,
code run from text, SQL or HQL, a file path, a redirect, a page sent back as HTML, an outgoing
request's address), Jenkins pipelines and shared libraries (a build parameter or a pull
request's value pasted into a shell step by Groovy, text run as code, a secret from
withCredentials pasted into a shell step) and SQL or HQL text joined from pieces. Passwords,
tokens and keys written into a pipeline or script; GSP codecs set to none; the JVM parser rules
(own_jvm_parsers). A GString handed straight to groovy.sql.Sql is bound, not pasted, and so is
one handed to HQL from GORM 6 on; in a Grails 2 / GORM 5 app it is pasted (own-groovy-hql-gstring).
A GString given to JDBC or JdbcTemplate (Java APIs) is pasted. Tests (Spock specs, src/test) are
left alone. Written from the Groovy, Grails and Jenkins docs (links beside each rule); none comes
from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_lang_words (PIPELINE),
.own_jvm_parsers, worker.jobs.secret_triage. Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from itertools import islice

from worker.jobs.code_patterns import own_jvm_parsers as parsers
from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_jvm_parsers import build_text
from worker.jobs.code_patterns.own_lang_words import PIPELINE
from worker.jobs.code_patterns.own_more_read import pasted
from worker.jobs.secret_triage import is_placeholder

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100

_SKIPPED = re.compile(
    r"(?:^|/)(?:src/test|src/integration-test|src/integrationTest|test|tests|spec|build|\.gradle"
    r"|examples?)/|(?:Spec|Test|Tests|IT)\.groovy$"
)
# What whoever starts a build controls: its parameters and what a pull request sets.
_BUILD_INPUT = re.compile(
    r"(?<![\w.$])params\s*(?:\.\s*[A-Za-z_]\w*|\[)"
    r"|(?<![\w.$])env\s*\.\s*(?:CHANGE_\w+|BRANCH_NAME|TAG_NAME|GIT_BRANCH|gitlab\w+|ghprb\w+)\b"
    r"|\$\{?\s*(?:CHANGE_(?:TITLE|BRANCH|AUTHOR\w*|URL|TARGET|FORK)|BRANCH_NAME|TAG_NAME"
    r"|GIT_BRANCH)\b"
)


def _pipeline(src: Source) -> bool:
    return bool(PIPELINE.search(src.rel))


def _string_end(bare: str, q: int) -> int:
    """The offset just past the string literal that starts at q (one or three quotes)."""
    quote = bare[q]
    if bare[q : q + 3] == quote * 3:
        end = bare.find(quote * 3, q + 3)
        return end + 3 if end >= 0 else -1
    end = bare.find(quote, q + 1)
    return end + 1 if end >= 0 else -1


# --- pipeline shell steps -------------------------------------------------------------------------
# https://www.jenkins.io/doc/book/pipeline/jenkinsfile/#string-interpolation : "Groovy string
# interpolation should never be used with credentials" and a parameter pasted in by Groovy is
# shell text; hand it over as an environment variable in a single-quoted step instead.

_STEP = re.compile(r"(?<![\w.$])(?:sh|bat|powershell|pwsh)\s*(?:\(\s*)?(?:script\s*:\s*)?(?=\"|')")


def _steps(src: Source) -> Iterator[tuple[int, int, int]]:
    """(step start, string start, string end) of each shell step given a double-quoted GString."""
    for m in _STEP.finditer(src.bare):
        q = m.end()
        if src.bare[q] != '"':
            continue
        end = _string_end(src.bare, q)
        if end > 0:
            yield m.start(), q, end


def _pipeline_shell(src: Source) -> Iterator[Found]:
    if not _pipeline(src):
        return
    for at, a, b in _steps(src):
        if src.dirty(a, b, sources=_BUILD_INPUT):
            yield src.found("own-groovy-pipeline-shell", at)


_CREDENTIALS = re.compile(r"(?<![\w.$])withCredentials\s*\(\s*\[")
_CRED_NAME = re.compile(
    r"\b(?:variable|usernameVariable|passwordVariable|keyFileVariable|passphraseVariable"
    r"|tokenVariable)\s*:\s*['\"](\w+)['\"]"
)


def _secret_gstring(src: Source) -> Iterator[Found]:
    for m in _CREDENTIALS.finditer(src.bare):
        bracket = src.bare.find("]", m.end())
        names = _CRED_NAME.findall(src.clean, m.end(), bracket) if bracket > 0 else []
        block = src.bare.find("{", bracket)
        if not names or block < 0:
            continue
        depth, end = 0, len(src.bare)
        for i in range(block, len(src.bare)):
            depth += (src.bare[i] == "{") - (src.bare[i] == "}")
            if depth == 0:
                end = i
                break
        used = re.compile(rf"\$\{{?\s*(?:env\s*\.\s*)?(?:{'|'.join(names)})\b")
        for at, a, b in _steps(src):
            if block < at < end and used.search(src.bare, a, b):
                yield src.found("own-groovy-secret-gstring", at)


# --- shell commands from request data -------------------------------------------------------------
# https://docs.groovy-lang.org/latest/html/groovy-jdk/java/lang/String.html#execute() and
# List.execute(): a list's first entries pick the program, so ["sh", "-c", x] runs x as shell code;
# Runtime.exec and ProcessBuilder as in Java.

_LIST_SHELL = re.compile(
    r"\[\s*['\"](?:(?:/usr)?/bin/)?(?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)['\"]\s*,"
    r"\s*['\"](?:-c|/c|-Command)['\"]\s*,(?P<rest>[^\]]*)\]\s*\.\s*execute\s*\("
)
_EXEC = re.compile(
    r"(?<![\w.])(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|new\s+ProcessBuilder)\s*\("
)
_STRING_EXECUTE = re.compile(r"\.\s*execute\s*\(\s*\)")
# What a Groovy script is handed when it starts (its arguments, the environment, a line typed in):
# reported like the request but with no path, as a shell script's own arguments are.
_SCRIPT_INPUT = re.compile(
    r"(?<![\w.$])args\b(?!\s*\.\s*(?:size|length)\b)|\bSystem\s*\.\s*getenv\s*\("
    r"|\bSystem\s*\.\s*env\b"
    r"|\.\s*(?:nextLine|readLine)\s*\("
)


def _traced(src: Source, a: int, b: int, sources: re.Pattern[str] | None) -> int | None:
    """The request line the value at [a, b) came from; 0 when it came from the script's own
    input (a finding with no path); None when neither."""
    if origin := src.dirty(a, b, sources=sources):
        return origin
    if sources is None and src.dirty(a, b, sources=_SCRIPT_INPUT):
        return 0
    return None


def _shell(src: Source) -> Iterator[Found]:
    pipeline = _pipeline(src)
    sources = _BUILD_INPUT if pipeline else None
    rule = "own-groovy-pipeline-shell" if pipeline else "own-groovy-shell"
    for m in _LIST_SHELL.finditer(src.clean):  # the program's name is text: read with strings
        if not src.is_code(m.start()):
            continue
        if origin := src.dirty(*m.span("rest"), sources=sources):
            yield src.found(rule, m.start(), 0 if pipeline else origin)
    for call in src.calls(_EXEC):
        for a, b in call.args:
            if (origin := _traced(src, a, b, sources)) is not None:
                yield src.found(rule, call.start, 0 if pipeline else origin)
                break
    for m in _STRING_EXECUTE.finditer(src.bare):
        # The receiver: a GString or a name right before .execute().
        head = src.bare[max(0, m.start() - 300) : m.start()].rstrip()
        if head.endswith('"'):
            q = head.rfind('"', 0, len(head) - 1)
            a = max(0, m.start() - 300) + q
        else:
            name = re.search(r"[A-Za-z_]\w*$", head)
            if name is None:
                continue
            a = max(0, m.start() - 300) + name.start()
        if (origin := _traced(src, a, m.start(), sources)) is not None:
            yield src.found(rule, a, 0 if pipeline else origin)
        elif not pipeline and _shell_text(src, a, m.start()):
            yield src.found(rule, a)  # a shell's -c text with a value pasted in: no path


_SHELL_C = re.compile(r"\s*\"(?:(?:/usr)?/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?)\s+[-/][cC]\s")


def _shell_text(src: Source, a: int, b: int) -> bool:
    """The text at [a, b) (or the GString a name there was given) is a shell's -c command with a
    value pasted in that is not plainly the app's own, as own-scala-shell reads Scala."""
    span: tuple[int, int] | None = (a, b)
    if not _SHELL_C.match(src.clean, a):
        span = _gstring_of(src, a, b)
    return bool(span and _SHELL_C.match(src.clean, span[0]) and pasted(src, *span))


# --- text run as Groovy code ----------------------------------------------------------------------
# https://docs.groovy-lang.org/latest/html/api/groovy/lang/GroovyShell.html (evaluate, parse,
# run), groovy.util.Eval (me, x, xy, xyz), GroovyClassLoader.parseClass; a Jenkinsfile's evaluate.

_EVAL = re.compile(
    r"(?<![\w.$])(?:evaluate|Eval\s*\.\s*(?:me|x|xy|xyz))\s*\("
    r"|\b(?:GroovyShell|GroovyClassLoader)\s*\([^()]*\)\s*\.\s*(?:evaluate|parse|run|parseClass)\s*\("
    r"|(?<![\w.$])(?:shell|groovyShell|loader|classLoader)\s*\.\s*(?:evaluate|parse|parseClass)\s*\("
)


def _eval(src: Source) -> Iterator[Found]:
    pipeline = _pipeline(src)
    for call in src.calls(_EVAL):
        if not call.args:
            continue
        name = src.bare[call.start : call.open]
        a, b = call.args[-1] if "Eval" in name else call.args[0]
        if pipeline:
            if src.dirty(a, b, sources=_BUILD_INPUT):
                yield src.found("own-groovy-eval", call.start)
        elif (origin := _traced(src, a, b, None)) is not None:
            yield src.found("own-groovy-eval", call.start, origin)


# --- SQL and HQL text joined from pieces ----------------------------------------------------------
# http://docs.groovy-lang.org/latest/html/api/groovy/sql/Sql.html : a GString given to execute,
# rows, firstRow, eachRow... becomes a prepared statement with its values bound; a String does not
# (one joined with +, a GString turned into a String, Sql.expand). Grails/GORM executeQuery, find,
# findAll and Hibernate's createQuery take HQL text the same way.

_SQL_CALL = re.compile(
    r"(?i)(?<![\w.$])(?:\w*(?:sql|db|conn|connection|database|datasource))\s*\.\s*"
    r"(?:execute|executeUpdate|executeInsert|rows|firstRow|eachRow|query|call)\s*\("
)
_HQL_CALL = re.compile(
    r"(?<![\w.$])(?:[A-Z]\w*\s*\.\s*(?:executeQuery|executeUpdate|find|findAll)"
    r"|(?:\w+\s*\.\s*)?(?:createQuery|createSQLQuery|createNativeQuery))\s*\("
)
_TO_STRING = re.compile(r"\.\s*toString\s*\(\s*\)|\bas\s+String\b|\bSql\s*\.\s*expand\s*\(")
_TYPED = r"(?:String|def|final\s+String)"


def _pieces(src: Source, a: int, b: int) -> bool:
    """Text at [a, b) joined from pieces with a value in it: a + of something that is not plain
    text, or a GString made into a String."""
    # A + inside a GString's ${...} builds one bound value, not the text.
    code = re.sub(r"\$\{[^{}]*\}", lambda m: " " * len(m.group(0)), src.bare[a:b])
    if "+" in code and re.search(r"\+\s*[A-Za-z_(]|[\w)\]]\s*\+", code):
        return True
    return bool(_TO_STRING.search(code) and "$" in src.bare[a:b])


def _text_of(src: Source, a: int, b: int) -> tuple[int, int] | None:
    """The span of the text given at [a, b): itself, or what a name there was given above when it
    was made a String (String q = "...$x", or joined with +)."""
    if _pieces(src, a, b):
        return a, b
    name = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", src.bare[a:b])
    if name is None:
        return None
    for start, va, vb, _ in src.assignments(name.group(1), a)[:1]:
        typed = re.search(rf"\b{_TYPED}\s+$", src.bare[max(0, start - 30) : start])
        string_typed = typed and "String" in typed.group(0)
        if _pieces(src, va, vb) or (string_typed and "$" in src.bare[va:vb]):
            return va, vb
    return None


# JDBC and Spring's JdbcTemplate are Java APIs: they take a String, so a GString handed to them
# is turned into one with its values pasted in.
# https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/Statement.html,
# https://docs.spring.io/spring-framework/reference/data-access/jdbc/core.html
_JAVA_SQL_CALL = re.compile(
    r"(?i)(?<![\w.$])(?:\w*(?:stmt|statement)\s*\.\s*(?:executeQuery|executeUpdate|execute"
    r"|addBatch)|(?:\w*template|jdbc)\s*\.\s*(?:query\w*|update|execute|batchUpdate)"
    r"|\w*(?:conn|connection)\s*\.\s*prepareStatement)\s*\("
)
_GRAILS_VERSION = re.compile(r"(?m)^\s*(?:app\.grails\.version|grailsVersion)\s*=\s*(\d+)\.(\d+)")
_GORM_VERSION = re.compile(r"(?m)^\s*gormVersion\s*=\s*(\d+)\.")


def _gstring_of(src: Source, a: int, b: int) -> tuple[int, int] | None:
    """The span of a GString with a value in it at [a, b), or of the one a name there was given
    above (def q = "...$x"): what a Java API would get pasted."""
    if "$" in src.bare[a:b] and '"' in src.clean[a:b]:
        return a, b
    name = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", src.bare[a:b])
    if name is None:
        return None
    for _, va, vb, _ in src.assignments(name.group(1), a)[:1]:
        if "$" in src.bare[va:vb] and '"' in src.clean[va:vb]:
            return va, vb
    return None


_PARAM_READ = re.compile(r"(?<![\w.$])params\s*(?:\??\.\s*(\w+)|\[\s*['\"](\w+)['\"]\s*\])")
_NUMBER_TEST = r"(?:\??\.\s*(?:isInteger|isLong|isNumber|isBigInteger)\s*\(\s*\)|\s*==~\s*/\\d)"


def _number_checked(src: Source, at: int, a: int, b: int) -> bool:
    """Whether every request parameter the text at [a, b) reads is tested to be a number by an
    if on the lines just above the call at `at` (if (params.id?.isInteger()) ...)."""
    keys = {k or j for j, k in _PARAM_READ.findall(src.clean, a, b)}
    if not keys:
        return False
    above = src.window(src.line(at), 6, 0)
    return all(
        re.search(rf"\bif\s*\([^\n]*params\s*\??\.\s*{re.escape(k)}{_NUMBER_TEST}", above)
        for k in keys
    )


def _old_gorm(src: Source) -> bool:
    """Whether the Grails app this file is in is Grails 2 / GORM 5 or older, which hand a GString
    to find, findAll and executeQuery as plain text (GORM 6, with Grails 3.2, binds its values):
    application.properties' app.grails.version, gradle.properties' grailsVersion or gormVersion,
    or a Grails 2 BuildConfig.groovy. Unknown is not old."""
    text = build_text(
        src, ("application.properties", "gradle.properties", "conf/BuildConfig.groovy")
    )
    if gorm := _GORM_VERSION.search(text):
        return int(gorm.group(1)) < 6
    if grails := _GRAILS_VERSION.search(text):
        major, minor = int(grails.group(1)), int(grails.group(2))
        return major < 3 or (major == 3 and minor < 2)
    return "grails.project" in text or "grails.servlet.version" in text


def _sql(src: Source) -> Iterator[Found]:
    pipeline = _pipeline(src)
    old_gorm: bool | None = None
    for rx in (_SQL_CALL, _HQL_CALL, _JAVA_SQL_CALL):
        for call in src.calls(rx):
            if not call.args:
                continue
            span = _text_of(src, *call.args[0])
            if span is None and rx is _JAVA_SQL_CALL:
                span = _gstring_of(src, *call.args[0])
            if span is None and rx is _HQL_CALL and not pipeline:
                # A GString straight into HQL: bound by GORM 6+, pasted by older GORM.
                gstring = _gstring_of(src, *call.args[0])
                if gstring is not None:
                    old_gorm = _old_gorm(src) if old_gorm is None else old_gorm
                    origin = src.dirty(*gstring) if old_gorm else 0
                    if origin and not _number_checked(src, call.start, *gstring):
                        yield src.found("own-groovy-hql-gstring", call.start, origin)
                    elif old_gorm and _pasted(src, *gstring):
                        yield src.found("own-groovy-sql-built", call.start)
                continue
            if span is None:
                continue
            origin = 0 if pipeline else _traced(src, *span, None)
            if origin:
                yield src.found("own-groovy-sql", call.start, origin)
            elif origin == 0 and not pipeline:
                yield src.found("own-groovy-sql", call.start)  # the script's own input
            elif _pasted(src, *span):
                yield src.found("own-groovy-sql-built", call.start)


_OWN_PART = re.compile(r"(?i)table|column|cols?|fields?|order|sort|limit|offset|page|size|count")


def _pasted(src: Source, a: int, b: int) -> bool:
    """A value in the text that is not plainly the app's own (a table or column name, a number)."""
    code = src.bare[a:b]
    parts = re.findall(r"\$\{([^{}]*)\}|\$([A-Za-z_][\w.]*)|\+\s*([A-Za-z_][\w.]*)", code)
    values = [p for group in parts for p in group if p]
    return any(not _OWN_PART.search(v) and not v.isupper() for v in values)


# --- file paths, redirects and pages from request data (Grails) -----------------------------------
# https://docs.grails.org/latest/ref/Controllers/render.html (render text, file:),
# https://docs.grails.org/latest/ref/Controllers/redirect.html (url:, uri:).

_FILE = re.compile(
    r"(?<![\w.$])(?:new\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)"
    r"|Paths\s*\.\s*get|Path\s*\.\s*of)\s*\("
)
_FILE_ARG = re.compile(r"\s*file\s*:")
_RENDER = re.compile(r"(?<![\w.$])render\b\s*\(?")
_REDIRECT = re.compile(
    # redirect(url: x) and the call written without brackets: redirect url: x
    r"(?<![\w.$])redirect\s*(?:\(\s*|[ \t]+)(?:url|uri)\s*:"
    r"|(?<![\w.$])response\s*\.\s*sendRedirect\s*\("
)
_NAME_ONLY = re.compile(r"(?<![\w$.])FilenameUtils\s*\.\s*getName\s*\(")
_ESCAPED = re.compile(r"encodeAsHTML|encodeAsHtml|escapeHtml\w*|htmlEscape|StringEscapeUtils")
_NOT_HTML = re.compile(
    r"\b(?:view|template|model|status|json|xml)\s*:|\bas\s+(?:grails\s*\.\s*converters\s*\.\s*)?"
    r"(?:JSON|XML)\b"
    r"|contentType\s*:\s*['\"](?!text/html)"
)


def _web(src: Source) -> Iterator[Found]:
    if _pipeline(src):
        return
    for call in src.calls(_FILE):
        if call.args and (origin := src.dirty(*call.args[0], clean=_NAME_ONLY)):
            yield src.found("own-groovy-path", call.start, origin)
    for m in _REDIRECT.finditer(src.bare):
        a = m.end()
        b = src.statement(a)[1]
        if origin := src.dirty(a, b):
            yield src.found("own-groovy-redirect", m.start(), origin)
    for m in _RENDER.finditer(src.bare):
        a = m.end()
        b = src.statement(a)[1]
        code = src.clean[a:b]
        if _NOT_HTML.search(code) or _ESCAPED.search(code):
            continue
        if _FILE_ARG.match(src.bare, a):
            if origin := src.dirty(a, b, clean=_NAME_ONLY):
                yield src.found("own-groovy-path", m.start(), origin)
            continue
        if origin := src.dirty(a, b):
            yield src.found("own-groovy-xss", m.start(), origin)


# --- outgoing requests to an address from input ---------------------------------------------------
# https://docs.groovy-lang.org/latest/html/groovy-jdk/java/net/URL.html (getText, newInputStream,
# withReader...), String.toURL(), java.net.URL.openConnection, and the HTTP builders
# (HTTPBuilder, RESTClient, http-builder-ng's HttpBuilder.configure { request.uri = ... }).

_URL = re.compile(
    r"(?<![\w.$])new\s+(?:java\s*\.\s*net\s*\.\s*)?(?:URL|HTTPBuilder|RESTClient|AsyncHTTPBuilder)"
    r"\s*\(|(?<![\w.$])URI\s*\.\s*create\s*\("
)
_TO_URL = re.compile(r"\.\s*toURL\s*\(\s*\)")
_FETCH = re.compile(
    r"\.\s*(?:text|getText|openConnection|openStream|newInputStream|newReader|withInputStream"
    r"|withReader|eachLine|getBytes|bytes|get|post|request|send)\b"
)
_FIXED_HOST = re.compile(
    r"\s*['\"](?:\w+://[^/'\"$]+/|\$\{\s*(?:grailsApplication\s*\.\s*|Holders\s*\.\s*)?config\.)"
)
# An address that starts with the app's own setting (grailsApplication.config.serviceUrl + ...).
_CONFIG_BASE = re.compile(
    r"\s*(?:grailsApplication\s*\.\s*config|Holders\s*\.\s*config|config|configuration)\s*\."
    r"[\w.]*\s*(?:\+|\?)"
)


def _fixed_host(src: Source, a: int, b: int) -> bool:
    """The address at [a, b), or the one a name there was given above, starts with a written-in
    scheme and host."""
    if _FIXED_HOST.match(src.clean, a) or _CONFIG_BASE.match(src.bare, a):
        return True
    name = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", src.bare[a:b])
    for _, va, vb, appended in src.assignments(name.group(1), a)[:6] if name else []:
        if appended or re.match(rf"\s*{name.group(1)}\b", src.bare[va:vb]):
            continue  # url += "/x", url = url.replace(...): the start is the earlier value's
        return bool(_FIXED_HOST.match(src.clean, va) or _CONFIG_BASE.match(src.bare, va))
    return False


def _ssrf(src: Source) -> Iterator[Found]:
    if _pipeline(src) or not _FETCH.search(src.bare):
        return
    spans: list[tuple[int, int, int]] = []
    for call in src.calls(_URL):
        if call.args:
            spans.append((call.start, *call.args[0]))
    for m in _TO_URL.finditer(src.bare):
        head = src.bare[max(0, m.start() - 300) : m.start()].rstrip()
        if head.endswith('"'):
            a = max(0, m.start() - 300) + head.rfind('"', 0, len(head) - 1)
        elif name := re.search(r"[A-Za-z_][\w.]*$", head):
            a = max(0, m.start() - 300) + name.start()
        else:
            continue
        spans.append((a, a, m.start()))
    for at, a, b in spans:
        if _fixed_host(src, a, b):
            continue  # the host is written in; the value only fills the path or query
        origin = _traced(src, a, b, None)
        if origin:
            yield src.found("own-groovy-ssrf", at, origin)
        elif origin == 0:
            yield src.found("own-groovy-ssrf-input", at)


# --- a Grails app that prints values unescaped ----------------------------------------------------
# https://docs.grails.org/latest/guide/security.html#xssPrevention : grails.views.default.codec
# (Grails 2.0 to 2.2) and grails.views.gsp.codecs' expression and scriptlet (2.3 and later)
# set to none print ${} and <%= %> as they are.

_CONF = re.compile(r"(?:^|/)grails-app/conf/[^/]*\.groovy$")
_DEFAULT_CODEC = re.compile(
    r"\bgrails\s*\.\s*views\s*\.\s*default\s*\.\s*codec\s*=\s*['\"]none['\"]"
)
_GSP_CODEC = re.compile(r"\b(?:expression|scriptlet)\s*=\s*['\"]none['\"]")
_GSP_CODEC_SET = re.compile(r"\bexpression\s*=\s*['\"]\w+['\"]")


def _codec(src: Source) -> Iterator[Found]:
    if not _CONF.search("/" + src.rel):
        return
    for m in _GSP_CODEC.finditer(src.clean):
        if src.is_code(m.start()):
            yield src.found("own-groovy-codec-off", m.start())
    if not _GSP_CODEC_SET.search(src.clean):
        for m in _DEFAULT_CODEC.finditer(src.clean):
            if src.is_code(m.start()):
                yield src.found("own-groovy-codec-off", m.start())


def _parsers(src: Source) -> Iterator[Found]:
    yield from parsers.all_rules(src, "groovy")


# --- text compiled as a Groovy template -----------------------------------------------------------
# https://docs.groovy-lang.org/latest/html/documentation/template-engines.html : a template is
# Groovy code (${...}, <% %>); Grails' GroovyPagesTemplateEngine compiles GSP text the same way.
# Template text that is not one of the app's own files (an uploaded document, a database field, a
# parameter) runs whatever code it holds: request data into any engine, and any text that is not
# a file of the app's own into Grails' GSP engine.

_TEMPLATE = re.compile(
    r"(?<![\w$])(?:\w*[Tt]emplateEngine|engine)\s*(?:\(\s*\))?\s*\.\s*createTemplate\s*\("
)
# Grails renders its views itself; its GSP engine handed text at run time is the unusual case.
_GSP_ENGINE = re.compile(r"(?i)\w*(?:groovyPages|gsp)\w*TemplateEngine\b")
_OWN_TEMPLATE = re.compile(
    r"\bnew\s+File\s*\(|getResource|\.\s*text\b|\bFile\b|\bURL\b|Resource|template[A-Z]?\w*Path"
)


def _template(src: Source) -> Iterator[Found]:
    if _pipeline(src):
        return
    for call in src.calls(_TEMPLATE):
        if not call.args:
            continue
        a, b = call.args[0]
        if re.fullmatch(r"\s*['\"].*['\"]\s*", src.clean[a:b], re.S):
            continue  # template text written here
        if origin := src.dirty(a, b):
            yield src.found("own-groovy-template", call.start, origin)
            continue
        if not _GSP_ENGINE.match(src.bare, call.start):
            continue  # Groovy's own engines usually read the app's templates: only traced
        given = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", src.bare[a:b])
        found = src.assignments(given.group(1), a)[:1] if given else []
        values = [src.clean[va:vb] for _, va, vb, _ in found]
        if not _OWN_TEMPLATE.search(src.clean[a:b] + " ".join(values)):
            yield src.found("own-groovy-template", call.start)


def _crypto(src: Source) -> Iterator[Found]:
    """MD5 or SHA-1 on a password and java.util.Random making a token: the Scala rules read the
    same JVM calls (own_scala), filed under Groovy's own rule ids."""
    from worker.jobs.code_patterns import own_scala

    for found in (*own_scala.weak_password_hash(src), *own_scala.guessable_secret(src)):
        yield replace(found, rule=found.rule.replace("own-scala-", "own-groovy-"))


# --- passwords, tokens and keys written in --------------------------------------------------------
# The Jenkins credentials binding (credentials('id'), withCredentials) is the way; a literal value
# in a pipeline's environment block or a script's variable is in the repository for anyone.

_SECRET_SET = re.compile(
    r"(?m)^[ \t]*(?:(?:def|String|final|static|private)\s+)*(?P<name>(?:[A-Za-z_]\w*?)?"
    r"(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|Password|Secret|Token"
    r"|ApiKey|password|secret|token|apiKey)\w*)\s*=\s*(?P<v>'[^'\n]*'|\"[^\"\n$]*\")"
)
_NOT_A_SECRET = re.compile(
    r"(?i)(?:_?FILE|_?PATH|_?DIR|_?URL|_?URI|_?NAME|_?ID|_?HEADER|_?LENGTH|_?TYPE|_?FIELD"
    r"|_?PROMPT|_?PARAM|_?VAR|_?CREDENTIALS?_?ID|_?KEY_?ID|_?COUNT)$|^(?:no|is|has|use)[A-Z_]"
    r"|^(?:placeholder|dummy|fake|example|sample|mock)_?"  # PLACEHOLDER_API_KEY = 'nxf-no-...'
)


def _secrets(src: Source) -> Iterator[Found]:
    for m in _SECRET_SET.finditer(src.clean):
        value = m.group("v")[1:-1]
        if _NOT_A_SECRET.search(m.group("name")) or not src.is_code(m.start("name")):
            continue
        if len(value) < 6 or " " in value or is_placeholder(value) or value.startswith(("$", "{")):
            continue
        yield src.found("own-groovy-secret", m.start("name"))


_CHECKS: tuple[Check, ...] = (
    _pipeline_shell,
    _secret_gstring,
    _shell,
    _eval,
    _sql,
    _web,
    _secrets,
    _ssrf,
    _codec,
    _parsers,
    _crypto,
    _template,
)


def _read(check: Check) -> Check:
    def run(src: Source) -> Iterable[Found]:
        return () if _SKIPPED.search(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"(?i)\bsh\b|\bbat\b|powershell|pwsh|evaluate|eval|groovyshell|classloader|execute|exec"
    r"|processbuilder|rows|firstrow|eachrow|query|find|file|paths|redirect|render|pass|secret"
    r"|token|key|withcredentials|statement|template|url|uri|httpbuilder|restclient|codec"
    r"|xmlparser|xmlslurper|factory|typing|xpath|messagedigest|random|createtemplate|"
    + parsers.WORDS
)
MODULE = Module(checks={"groovy": tuple(_read(c) for c in _CHECKS)}, words={"groovy": _WORDS})
