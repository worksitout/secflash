"""SecFlash's C# line rules for text that is built and then run: SQL joined with a value and
handed to EF Core's raw calls, an ADO.NET command or Dapper; a command line for a shell, or for
any program when the value comes from the request; and System.Random making a token, a password
or a key. Each is judged on the statement and the lines just above it, nothing further.
Written from Microsoft Learn (EF Core "SQL Queries", Process.Start, ProcessStartInfo,
System.Random) and Dapper's readme; none comes from another scanner's rule set.
Uses: re, .own_follow (Source, Found, Span), .own_dotnet_read.
Used by: worker.jobs.code_patterns.own_dotnet.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own_dotnet_read import from_request, guard, method
from worker.jobs.code_patterns.own_follow import Found, Source, Span

# --- SQL text joined with a value ----------------------------------------------------------------
# https://learn.microsoft.com/en-us/ef/core/querying/sql-queries : FromSql, FromSqlInterpolated,
# ExecuteSql and SqlQuery turn the {holes} of a $"..." string into parameters; the ...Raw calls
# take the text as it is (EF6's SqlQuery, ExecuteSqlCommand and ExecuteStoreCommand, and
# NHibernate's CreateQuery, likewise). https://learn.microsoft.com/en-us/dotnet/api/system.data.sqlclient
# .sqlcommand.-ctor : the first argument is the query text.

_GENERIC = r"\s*(?:<[^<>()]*>)?\s*\("
_RUNS_SQL = re.compile(
    r"\.\s*(?:FromSqlRaw|SqlQueryRaw|ExecuteSqlRaw(?:Async)?|FromSql|SqlQuery|ExecuteSql(?:Async)?"
    r"|ExecuteSqlCommand(?:Async)?|ExecuteStoreCommand(?:Async)?|ExecuteStoreQuery(?:Async)?"
    r"|CreateQuery|CreateSQLQuery|Query(?:Async|First\w*|Single\w*|Multiple\w*)?"
    r"|Execute(?:Async|Scalar\w*|Reader\w*)?)"
    + _GENERIC
    + r"|(?<![\w.])new\s+(?:[\w.]*\.)?\w*(?:Command|DataAdapter)\s*\("
)
# These take a $"..." string apart themselves: written straight into the call it is safe.
_HOLES_ARE_PARAMS = re.compile(
    r"\.\s*(?:FromSql|SqlQuery|ExecuteSql(?:Async)?|ExecuteSqlCommand(?:Async)?)" + _GENERIC
)
_COMMAND_TEXT = re.compile(r"(?<![\w])CommandText\s*=(?!=)\s*")
_SQL = re.compile(
    r"(?is)\bselect\b.+\bfrom\b|\binsert\s+into\b|\bupdate\b.+\bset\b|\bdelete\s+from\b"
    r"|\bexec(?:ute)?\s+\w|\bfrom\s+\w+\s+where\b"
)
# Where a value goes in SQL: after a comparison, or inside VALUES(...) or IN (...).
_VALUE_PLACE = re.compile(r"(?is)(?:[=<>]|\blike|\bin\s*\([^)]*|\bvalues\s*\([^)]*)\s*['\"%]*$")
_TEXT = re.compile(r'(?P<p>\$@|@\$|\$|@)?"(?P<t>(?:\\.|""|[^"\\])*)"')
_HOLE = re.compile(r"(?<!\{)\{\s*([A-Za-z_][\w.]*)(\s*\()?")
_JOINED = re.compile(r"\s*\+\s*(?:\(\s*)?([A-Za-z_][\w.]*)(\s*\()?")
# Text read from outside on the spot.
_INPUT = re.compile(
    r"(?:System\.)?Console\.Read|Request\b|HttpContext\b|(?:System\.)?Environment\.GetCommandLine"
)
_FORMAT = re.compile(r"(?<![\w.])[Ss]tring\s*\.\s*Format\s*\(")
_NUMBERED = re.compile(r"\{\d+\}")
_NAME = re.compile(r"(?<![\w.\"])[a-z_]\w*(?!\w*\s*\()")
_SIMPLE = re.compile(r"\s*([A-Za-z_]\w*)\s*")
_FIXED = re.compile(r"\s*(?:@?\"(?:\"\"|[^\"])*\"|[A-Z][A-Z0-9_]*|\d+|nameof\s*\([^()]*\))\s*;?\s*")
_NUMBER_TYPE = (
    r"(?:int|long|short|uint|ulong|byte|decimal|double|float|bool|Guid|DateTime|DateTimeOffset"
    r"|Int32|Int64|Boolean)"
)
# A value read out of a text as a number, a yes/no, a date or a GUID: int.Parse(...),
# Guid.Parse(...), Convert.ToInt32(...).
_PARSED = re.compile(
    rf"\s*(?:System\s*\.\s*)?(?:{_NUMBER_TYPE}\s*\.\s*Parse(?:Exact)?"
    r"|Convert\s*\.\s*To(?:U?Int(?:16|32|64)|Byte|Decimal|Double|Single|Boolean|DateTime))"
    r"\s*\([^+]*"
)
_BRANCH = re.compile(r"(?<![\w.])(?:if\s*\(|else\b)")
_WORDS = {"new", "await", "this", "null", "true", "false", "nameof", "string", "typeof"}


def _harmless(src: Source, name: str, at: int) -> bool:
    """Whether the name can't carry a visitor's text: a constant by its spelling, declared as
    a number, a yes/no, a date or a GUID, or last given fixed text or a parsed number."""
    if name in _WORDS or name[:1].isupper():
        return name != "Request"  # a constant or a member of the class, not a variable
    n = re.escape(name)
    if re.search(rf"(?<![\w.]){_NUMBER_TYPE}\??\s+{n}\b", src.bare):
        return True
    for start, a, b, appended in src.assignments(name, at)[:3]:
        fixed = _FIXED.fullmatch(src.clean, a, b) or _PARSED.fullmatch(src.bare, a, b)
        if appended or not fixed:
            return False
        if not _BRANCH.search(src.bare, src.statement(start)[0], start):
            return True  # fixed text on every path; `if (x == null) x = "none";` is not
    return False


def _carries(src: Source, chain: str, called: bool, at: int) -> bool:
    """Whether what is joined into a text can be someone's input: text read from outside on
    the spot, or a variable that is not known to be harmless. What a function of the app's own
    hands back is its own."""
    chain = chain.replace(" ", "")
    if _INPUT.match(chain):
        return True
    if called and "." not in chain:
        return False
    return not _harmless(src, chain.split(".")[0], at)


def _put_in(src: Source, span: Span) -> bool:
    """Whether a value that can be input is placed where a value goes in the SQL text at
    the span."""
    a, b = span
    sofar = ""
    for m in _TEXT.finditer(src.clean, a, b):
        if not src.is_code(m.start("t") - 1):
            continue
        text = m.group("t")
        if "$" in (m.group("p") or ""):
            for hole in _HOLE.finditer(text):
                before = sofar + text[: hole.start()]
                if _SQL.search(before) and _VALUE_PLACE.search(before):
                    return _carries(src, hole.group(1), bool(hole.group(2)), a)
        sofar += text
        joined = _JOINED.match(src.bare, m.end(), b)
        if joined and _SQL.search(sofar) and _VALUE_PLACE.search(sofar):
            return _carries(src, joined.group(1), bool(joined.group(2)), a)
    if _FORMAT.search(src.bare, a, b) and _SQL.search(sofar):
        marks = [m for m in _NUMBERED.finditer(sofar) if _VALUE_PLACE.search(sofar[: m.start()])]
        names = _NAME.findall(src.bare[a:b])
        return bool(marks and names) and not _harmless(src, str(names[-1]), a)
    return False


def _texts(src: Source, span: Span) -> list[Span]:
    """The expression at the span, and what its name was given in the lines above."""
    out = [span]
    name = _SIMPLE.fullmatch(src.bare[span[0] : span[1]])
    if name:
        for start, a, b, _appended in src.assignments(name.group(1), span[0], 40)[:3]:
            if "FormattableString" not in src.bare[max(0, start - 40) : start]:
                out.append((a, b))
    return out


def _sql_at(src: Source, at: int, first: Span) -> Iterator[Found]:
    if any(_put_in(src, span) for span in _texts(src, first)):
        yield src.found("own-cs-sql", at)


def sql(src: Source) -> Iterator[Found]:
    for call in src.calls(_RUNS_SQL):
        if not call.args:
            continue
        whole = src.bare[call.args[0][0] : call.args[0][1]].lstrip()
        if _HOLES_ARE_PARAMS.match(src.bare, call.start) and whole.startswith("$"):
            continue
        at = call.start + (src.bare[call.start] == ".")
        for arg in call.args[:2]:  # EF6 takes a transaction setting before the text
            if found := list(_sql_at(src, at, arg)):
                yield from found
                break
    for m in _COMMAND_TEXT.finditer(src.bare):
        yield from _sql_at(src, m.start(), (m.end(), src.statement(m.end())[1]))


# --- a command line built from a value -----------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.start and
# .../system.diagnostics.processstartinfo : Start(fileName, arguments), ProcessStartInfo(fileName,
# arguments), the FileName and Arguments properties; both pages say to hand them trusted data only.

_STARTS = re.compile(
    r"(?<![\w])Process\s*\.\s*Start\s*\(|(?<![\w.])new\s+(?:[\w.]*\.)?ProcessStartInfo\s*\("
)
_ARGUMENTS = re.compile(r"(?<![\w])(?P<what>Arguments|FileName)\s*=(?!=)\s*")
_PROGRAM = re.compile(
    r"(?:FileName\s*=\s*|ProcessStartInfo\s*\(\s*|Process\s*\.\s*Start\s*\(\s*)@?\"([^\"\n]*)\""
)
_SHELL = re.compile(r"(?i)(?:^|[/\\])(?:cmd|powershell|pwsh|bash|sh|zsh|ksh|dash)(?:\.exe)?$")
_BUILT = re.compile(
    r"\"\s*\+\s*(?:\(\s*)?(?P<a>[A-Za-z_][\w.]*)(?P<a_call>\s*\()?"
    r"|(?<![\w.])(?P<b>[a-z_]\w*)[\w.\[\]()]*\s*\+\s*@?\""
    r"|\{\s*(?P<c>[A-Za-z_][\w.]*)(?P<c_call>\s*\()?[^{}]*\}"
)


def _value_end(src: Source, start: int) -> int:
    """Where the value written at start ends: the comma or the bracket that closes the
    initializer it is in, or the end of its statement."""
    depth = 0
    for i in range(start, min(len(src.bare), start + 2000)):
        ch = src.bare[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return i
        elif ch in ",;" and depth == 0:
            return i
    return start


def _built(src: Source, span: Span, depth: int = 0) -> bool:
    """Whether the text at the span is put together from a variable: joined with +, a hole
    of a $"..." string, string.Format, or a name given such text just above."""
    a, b = span
    for m in _BUILT.finditer(src.bare, a, b):
        chain = m.group("a") or m.group("b") or m.group("c")
        if _carries(src, chain, bool(m.group("a_call") or m.group("c_call")), a):
            return True
    if _FORMAT.search(src.bare, a, b) and _NAME.search(src.bare[a:b]):
        return True
    name = _SIMPLE.fullmatch(src.bare[a:b])
    if name and depth < 2:
        return any(
            _built(src, (va, vb), depth + 1)
            for _, va, vb, _ in src.assignments(name.group(1), a, 40)[:2]
        )
    return False


def _started_info(src: Source, span: Span) -> bool:
    """Whether the one thing handed to Process.Start is a ProcessStartInfo made above."""
    name = _SIMPLE.fullmatch(src.bare[span[0] : span[1]])
    if name is None:
        return "ProcessStartInfo" in src.bare[span[0] : span[1]]
    n = re.escape(name.group(1))
    made = rf"ProcessStartInfo\s+{n}\b|(?<![\w.]){n}\s*=\s*new\s+[\w.]*ProcessStartInfo"
    return bool(re.search(made, src.bare))


def shell(src: Source) -> Iterator[Found]:
    places: list[tuple[int, str, list[Span]]] = []  # where, the program if written out, texts
    for call in src.calls(_STARTS):
        if not call.args:
            continue
        named = _PROGRAM.match(src.clean, call.start)
        if len(call.args) == 1 and _started_info(src, call.args[0]):
            continue  # Process.Start(info): the info's own lines are read where it is made
        places.append((call.start, named.group(1) if named else "", list(call.args[:2])))
    for m in _ARGUMENTS.finditer(src.bare):
        line = src.line(m.start())
        near = src.window(line, 8, 8, clean=True)
        named = _PROGRAM.search(near)
        places.append(
            (m.start(), named.group(1) if named else "", [(m.end(), _value_end(src, m.end()))])
        )
    for at, program, spans in places:
        built = [s for s in spans if _built(src, s)]
        # A shell reads its text as commands; any other program only when a visitor wrote it.
        found = bool(built and _SHELL.search(program.split(" ")[0]))
        if not found and (built or not program):
            found = any(from_request(src, *s) for s in spans)
        if found and guard(src, at) != "dev":
            yield src.found("own-cs-shell", at)


# --- System.Random for a secret ------------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/system.random : "To generate a cryptographically
# secure random number, such as one that's suitable for creating a random password, use one of
# the static methods in the RandomNumberGenerator class."

_NEW_RANDOM = re.compile(r"([A-Za-z_]\w*)\s*=\s*new\s+(?:System\s*\.\s*)?Random\s*\(")
_TYPED_RANDOM = re.compile(r"(?<![\w.])(?:System\s*\.\s*)?Random\s+([A-Za-z_]\w*)\s*[;=,)]")
_NEXT = r"\s*\.\s*Next(?:Bytes|Int64|Double|Single)?\s*\("
_SECRET = re.compile(
    r"(?i:token|secret|passw|passphrase|api_?key|session_?id"
    r"|(?:reset|verif\w*|confirm\w*|invite|activation|auth\w*|access|recovery|login|one_?time)"
    r"_?(?:code|key|pin)|(?:signing|encryption|private)_?key)"
    r"|(?<![A-Za-z])(?:otp|salt|nonce)(?![a-z])|(?:Otp|Salt|Nonce)(?![a-z])|OTP"
)
_NOT_SECRET = re.compile(r"CancellationToken\w*|[Tt]okeni[sz]\w*")


def random(src: Source) -> Iterator[Found]:
    if "Random" not in src.bare:
        return
    names = {m.group(1) for m in _NEW_RANDOM.finditer(src.bare)}
    names |= {m.group(1) for m in _TYPED_RANDOM.finditer(src.bare)}
    held = "|".join(re.escape(n) for n in sorted(names))
    uses = re.compile(
        (rf"(?<![\w.])(?:this\s*\.\s*)?(?:{held}){_NEXT}|" if held else "")
        + rf"(?<![\w])Random\s*\.\s*Shared{_NEXT}"
        + rf"|(?<![\w.])new\s+(?:System\s*\.\s*)?Random\s*\([^()]*\){_NEXT}"
    )
    for m in uses.finditer(src.bare):
        a, b = src.statement(m.start())
        where = src.bare[a:b] + " " + method(src, m.start())[0]
        if _SECRET.search(_NOT_SECRET.sub("", where)):
            yield src.found("own-cs-random", m.start())
