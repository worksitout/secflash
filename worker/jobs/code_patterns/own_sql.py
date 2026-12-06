"""SecFlash's own line rule for SQL text that a Python function fills with one of its own
parameters (an f-string, %, .format or +) and hands to execute() or text(), also when the text
is built a line above or is only a condition given to text(). The other tools only follow a
value that is read from the request in the same file; here the request is read by the caller,
often in another file, so this is the pattern without the proof. A parameter in a value's
place counts ('{name}', = %s), a table or column name does not. For PHP: request data in SQL
text where an escape function does not help (the value outside quotes), or that only the repo
pass can see (a session entry another file fills from the request, a name set in an included
file). Written from Python's DB-API, SQLAlchemy's and PHP's own documentation; none of it comes
from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import NEUTRAL, Found, Source, Span
from worker.jobs.code_patterns.own_text import calls_of, drop_calls

_RUNS_SQL = re.compile(r"(?:\.\s*(?:execute|executemany|executescript|raw)|(?<![\w.])text)\s*\(")
_SQL = re.compile(
    r"(?is)\bselect\b.+\bfrom\b|\binsert\s+into\b|\bupdate\b.+\bset\b|\bdelete\s+from\b"
)
# A condition on its own, which SQLAlchemy's text() takes: title = '%s', name like '{x}'.
_CONDITION = re.compile(r"(?i)(?:[=<>]|\blike)\s*'%?(?:%s|\{)")
# Where a value goes in SQL: after a comparison, or inside VALUES(...) or IN (...).
_VALUE_PLACE = re.compile(r"(?is)(?:[=<>]|\blike|\bin\s*\([^)]*|\bvalues\s*\([^)]*)\s*['\"%]*$")
_HOLE = re.compile(r"(?<!\{)\{(?!\{)([^{}]*)\}")  # of an f-string or of .format()
_PERCENT = re.compile(r"%(?:\([\w.]+\))?[sdr]")
_FORMAT_ARGS = re.compile(r"['\"]\s*\.\s*format\s*\(")
_PERCENT_ARGS = re.compile(r"['\"]\s*%(?!\w)")
_JOINED = re.compile(r"(['\"])\s*\+\s*(?:str\s*\(\s*)?([A-Za-z_]\w*)")
_NAME = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
_NUMBERS = re.compile(rf"(?<![\w.])(?:{NEUTRAL['python']})\s*\(")
_NOT_TEXT = r"\s*:\s*(?:int|float|bool|UUID|uuid\.UUID|datetime|date|Decimal)\b"
_OWN = {"self", "cls", "db", "conn", "connection", "cursor", "cur", "session", "engine"}
# Names a framework fills with a number (a route's <int:pk>), or that count things.
_NUMBER_NAME = re.compile(r"(?i)pk|id|\w+_(?:id|pk|no)|limit|offset|page|count|year|month|day")


def _built(src: Source, span: Span) -> Span:
    """The expression that makes the SQL text: the argument, or what its name was given just
    above."""
    name = _NAME.fullmatch(src.bare[span[0] : span[1]].strip())
    if name:
        for _, a, b, appended in src.assignments(name.group(0), span[0], 30)[:1]:
            if not appended:
                return a, b
    return span


def _put_in(src: Source, span: Span) -> list[str]:
    """The names placed where a value goes in the SQL text at the span."""
    a, b = span
    text, code = src.clean[a:b], drop_calls(src.bare[a:b], _NUMBERS)
    names: list[str] = []
    marks = list(_HOLE.finditer(text))
    args = _FORMAT_ARGS.search(code)
    if marks and re.search(r"(?<![\w.])[fF][rR]?['\"]", code):
        for m in marks:  # an f-string: the names are in the holes, which the code keeps
            if _VALUE_PLACE.search(text[: m.start()]):
                names += _NAME.findall(code[m.start() : m.end()])
    elif args and any(_VALUE_PLACE.search(text[: m.start()]) for m in marks):
        names += _NAME.findall(code[args.end() :])
    percent = _PERCENT_ARGS.search(code)
    if percent and any(_VALUE_PLACE.search(text[: m.start()]) for m in _PERCENT.finditer(text)):
        names += _NAME.findall(code[percent.end() :])
    for m in _JOINED.finditer(code):
        if _VALUE_PLACE.search(text[: m.start(1)]):
            names.append(m.group(2))
    return names


def _py_sql(src: Source) -> Iterator[Found]:
    for call in src.calls(_RUNS_SQL):
        if not call.args:
            continue
        span = _built(src, call.args[0])
        sql = src.clean[span[0] : span[1]]
        part = src.bare.startswith("text", call.start) and _CONDITION.search(sql)
        if not _SQL.search(sql) and not part:
            continue
        inside = src.enclosing_def(span[0])
        if inside is None:
            continue
        _, params, close = inside
        head = src.bare[max(0, close - 600) : close]
        for name in _put_in(src, span):
            if name in _OWN or name not in params or _NUMBER_NAME.fullmatch(name):
                continue
            if re.search(rf"(?<![\w.]){re.escape(name)}{_NOT_TEXT}", head):
                continue  # the function takes a number or a date there
            if any(start > close for start, *_ in src.assignments(name, span[0])):
                continue  # given a new value in the function: no longer what was passed in
            yield src.found("own-py-sql", span[0], src.dirty(*span))
            break


# --- PHP: what an escape function does not cover ----------------------------------------------

_PHP_RUNS = re.compile(
    r"(?<![\w$>:])(?:mysqli_query|mysqli_multi_query|mysqli_real_query|mysql_query|pg_query"
    r"|sqlite_query)\s*\(|->\s*(?:query|exec|multi_query|real_query)\s*\("
)
_PHP_SQL_TEXT = re.compile(
    r"(?is)^\s*(?:select\b.+\bfrom\b|insert\s+into\b|update\b.+\bset\b|delete\s+from\b"
    r"|replace\s+into\b)"
)
_PHP_LITERAL = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", re.S)
_PHP_VALUE = re.compile(r"\{?\$\w+(?:\s*\[[^\]\n]*\]|->\w+)*\}?")
# Escapes that make a value safe inside quotes only; quote() and the literal escapes add the
# quotes themselves.
_PHP_ESCAPES = (
    r"mysqli_real_escape_string|mysql_real_escape_string|mysql_escape_string|addslashes"
    r"|pg_escape_string|sqlite_escape_string|esc_sql|(?:\$\w+\s*->\s*)?(?:real_escape_string"
    r"|escape_string|escapeString)"
)
_PHP_QUOTING = r"(?:\$\w+\s*->\s*)?quote|pg_escape_literal|pg_escape_identifier|intval|floatval"
_PHP_IN_QUOTES = calls_of(f"{_PHP_ESCAPES}|{_PHP_QUOTING}")
_PHP_ANYWHERE = calls_of(_PHP_QUOTING)
_PHP_CHECKED = re.compile(
    r"is_numeric|ctype_digit|is_int|filter_var|preg_match|settype|in_array|array_key_exists"
)
_SET_HERE = re.compile(r"\s*\.?=(?![=>])")
_OPENS = re.compile(r"'%?\s*$")
_CLOSES = re.compile(r"\s*%?'")


def _php_quoted(text: str, a: int, b: int) -> bool:
    """Whether the value at text[a:b] sits inside quotes in the SQL: '$x', '" . $x . "'."""
    before = re.sub(r"\"\s*\.\s*$|\{$", "", text[max(0, a - 40) : a])
    after = re.sub(r"^\}|^\s*\.\s*\"", "", text[b : b + 40])
    return bool(_OPENS.search(before) and _CLOSES.match(after))


_PHP_CALLEE = re.compile(r"([\w$>\-:]+)\s*$")
_PHP_RUN_NAMES = re.compile(r"(?:mysqli_\w*query|mysql_query|pg_query|sqlite_query|query|exec)$")


def _handed_to(src: Source, start: int, at: int) -> str:
    """The name of the call whose brackets the place sits in, inside its statement ("" when
    none, or when that call is the one that runs the SQL)."""
    depth = 0
    for i in range(at - 1, start - 1, -1):
        ch = src.bare[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                callee = _PHP_CALLEE.search(src.bare[max(start, i - 60) : i])
                name = callee.group(1).split(">")[-1] if callee else ""
                return "" if _PHP_RUN_NAMES.search(name) else name or "("
            depth -= 1
    return ""


def _checked(src: Source, a: int, b: int) -> bool:
    """Whether a line above checks the value, or the request read it was given, with a test
    for a number or a list (is_numeric($id), preg_match('/^\\d+$/', $_GET['id']))."""
    name = re.match(r"\$\w+", src.bare[a:b])
    if name is None:
        return False
    told = [name.group(0)]
    for _, va, vb, _ in src.assignments(name.group(0), a)[:1]:
        told.append(src.clean[va:vb].strip().rstrip(";").strip())
    window = src.window(src.line(a), 30, clean=True)
    return any(
        re.search(rf"(?:{_PHP_CHECKED.pattern})\s*\([^;\n]*{re.escape(t)}", window)
        for t in told
        if t
    )


def _php_sql(src: Source) -> Iterator[Found]:
    """Request data in SQL text that an escape function does not make safe: a value outside
    quotes (WHERE id = $id after mysqli_real_escape_string), and values the plain request
    readers never see: a session entry another file fills from a form, a name a file this one
    includes sets from the request (own_repo)."""
    if not _PHP_RUNS.search(src.bare):
        return
    done: set[int] = set()
    for lit in _PHP_LITERAL.finditer(src.clean):
        if not src.is_code(lit.start()) or not _PHP_SQL_TEXT.match(lit.group(0)[1:]):
            continue
        start, end = src.statement(lit.start())
        if start in done:
            continue
        done.add(start)
        for m in _PHP_VALUE.finditer(src.bare, start, end):
            a, b = m.start(), m.end()
            if src.bare[a] == "{":
                a, b = a + 1, b - 1 if src.bare[b - 1] == "}" else b
            if _handed_to(src, start, a) or _SET_HERE.match(src.bare, m.end()):
                continue  # an argument of another call (an escape, a cast), or the name set
            if _checked(src, a, b):
                continue  # checked to be a number or one of a list first
            quoted = _php_quoted(src.clean, a, b)
            if origin := src.dirty(a, b, _PHP_IN_QUOTES if quoted else _PHP_ANYWHERE):
                yield src.found("own-php-sql", a, origin)
                break


MODULE = Module(
    checks={"python": (_py_sql,), "php": (_php_sql,)},
    words={
        "python": r"execute|\btext\s*\(|\.raw\s*\(",
        "php": r"mysqli?_query|pg_query|sqlite_query|->\s*(?:query|exec|multi_query|real_query)",
    },
)
