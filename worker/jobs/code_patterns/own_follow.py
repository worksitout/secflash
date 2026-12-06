"""One source file as SecFlash's own line rules read it, and how request data is followed in it:
where it comes from in each language's frameworks (SOURCES), straight into an expression or
through variables assigned from it above (own_follow_py: a dict or a list that holds it), or
through a Python function's parameter that a call in the same file fills; what ends the trail
(a number cast, a call the rule trusts, a comparison, PHP's `if` on a list of fixed values
around the call, the result of some other function) and what doesn't (a method of the value
itself, a call that only reshapes what it is given; in PHP also a foreach over it and the other
branch of an if/else). With what the whole repo told (own_repo, `repo`): a PHP session entry
some file fills from the request is request data too, and so is a name a PHP file gets from a
file it includes. Also the readers the rules share: the calls a pattern finds with their
arguments, the entries of an object literal, the Python function a place is in.
Uses: re, .own_text, .own_follow_py, .own_jvm_words, .own_script_lang (Perl and shell),
.own_lang_words (Swift, Groovy and PowerShell).
Used by: worker.jobs.code_patterns.own and
its rule modules, .own_repo, worker.jobs.code_mobile.android_code.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from worker.jobs.code_patterns import own_follow_py
from worker.jobs.code_patterns import own_jvm_words as jvm
from worker.jobs.code_patterns import own_lang_words as lang_words
from worker.jobs.code_patterns import own_script_lang as script_lang
from worker.jobs.code_patterns.own_text import (
    Lines,
    close_of,
    drop_calls,
    only_tested,
    prepare,
    split_top,
    statement,
)

if TYPE_CHECKING:
    from worker.jobs.code_patterns.own_repo import Repo

Span = tuple[int, int]
MAX_DEPTH = 4  # variables followed back from a call
WINDOW = 150  # lines above a call in which an assignment counts
MAX_NAMES = 12  # names looked up per expression
MAX_LOOKUPS = 4000  # expressions read per file while following values; then nothing more is

# Where request data comes from, by its usual names in each language's frameworks.
SOURCES = {
    "js": re.compile(
        r"(?<![\w$.])(?:req|request|_req)\s*\.\s*(?:query|body|params|headers|cookies|files|file"
        r"|nextUrl)\b|(?<![\w$.])(?:req|request)\s*\.\s*(?:param|header|json|formData|text)\s*\("
        r"|(?<![\w$.])ctx\s*\.\s*(?:query|params|request\s*\.\s*(?:body|query))\b"
        r"|\bsearchParams\s*\.\s*get\s*\("
    ),
    "python": re.compile(
        r"(?<![\w])request\s*\.\s*(?:args|form|values|json|data|files|cookies|headers|GET|POST"
        r"|COOKIES|FILES|META|body|query_params|path_params|get_json|get_data|query_string"
        r"|arguments|query_arguments|body_arguments)\b"  # ... and Tornado's handler methods
        r"|(?<![\w])self\s*\.\s*get_(?:query_|body_)?arguments?\s*\("
    ),
    "ruby": re.compile(
        r"(?<![\w.:@])params\b|(?<![\w.:@])cookies\s*\[|(?<![\w.:@])request\s*\.\s*(?:params"
        r"|query_parameters|request_parameters|headers|body|raw_post|query_string|GET|POST"
        r"|cookies)\b"
    ),
    "php": re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\b"
        r"|\$(?:request|req)\s*->\s*(?:input|get|query|post|all|only|except|cookie|header|json"
        r"|getContent|string|request|cookies|headers)\b"
        r"|(?<![\w$>:])request\s*\(\s*\)\s*->\s*(?:input|get|query|post|all|only|except|cookie"
        r"|header|json)\b|(?<![\w$>:])request\s*\(\s*['\"]"
        r"|(?<![\w$])(?:Request|Input)\s*::\s*(?:input|get|query|post|all|only|except|cookie"
        r"|header)\s*\(|(?<![\w$>:])file_get_contents\s*\(\s*['\"]"
    ),
}
# A source that only counts when the string beside it says so (read from the text with strings).
_CONFIRM = (
    (
        re.compile(r"\$_SERVER"),
        re.compile(
            r"\$_SERVER\s*\[\s*['\"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|PHP_SELF)['\"]"
        ),
    ),
    (re.compile(r"file_get_contents"), re.compile(r"file_get_contents\s*\(\s*['\"]php://input")),
)
# Calls whose result is a number, a yes or no, or a count: never the visitor's text.
NEUTRAL = {
    "js": r"parseInt|parseFloat|Number|Boolean|isNaN|BigInt",
    "python": r"int|float|bool|len|isinstance|UUID",
    "ruby": r"Integer|Float",
    "php": r"intval|floatval|boolval|count|strlen|isset|empty|is_numeric|is_array|is_string"
    r"|ctype_\w+|array_key_exists|in_array|password_verify|password_hash",
}
_NEUTRAL = {lang: re.compile(rf"(?<![\w$])(?:{words})\s*\(") for lang, words in NEUTRAL.items()}
# Calls that hand back what they were given, reshaped: the result is still the visitor's.
PASS_ON = {
    "js": r"String|decodeURIComponent|decodeURI|unescape|atob|URL|URLSearchParams|Buffer\.from"
    r"|JSON\.(?:parse|stringify)|path\.(?:join|resolve|normalize)|Object\.(?:assign|values"
    r"|entries)|Array\.from|structuredClone|encodeURI|(?:[\w$]+\.)?trunc(?:ate)?",
    "python": r"str|bytes|dict|list|tuple|set|format|os\.path\.(?:join|normpath|abspath)|Path"
    r"|urljoin|unquote|unquote_plus|urllib\.parse\.\w+|json\.(?:loads|dumps)|base64\.\w+"
    r"|html\.unescape|(?:\w+\.)+(?:replace|format|join)",
    "ruby": r"String|File\.join|URI\.(?:join|parse|decode\w*)|CGI\.unescape\w*|JSON\.parse|Array"
    r"|Hash",
    "php": r"array|trim|ltrim|rtrim|strtolower|strtoupper|ucfirst|ucwords|urldecode|rawurldecode"
    r"|stripslashes|addslashes|str_replace|str_ireplace|preg_replace|sprintf|vsprintf|implode|join"
    r"|substr|strval|nl2br|html_entity_decode|htmlspecialchars_decode|base64_decode|json_decode"
    r"|array_merge|mysqli_real_escape_string|mysql_real_escape_string|file_get_contents|request"
    r"|strrev|wordwrap|str_pad|strtr|mb_\w+|iconv|utf8_\w+",
}
_PASS_ON = {lang: re.compile(words) for lang, words in PASS_ON.items()}
_CALLEE = {
    "js": re.compile(
        r"(?<![\w$.])(?:new\s+)?(?P<callee>[A-Za-z_$][\w$]*(?:\s*\??\.\s*[\w$]+)*)\s*\("
    ),
    "python": re.compile(r"(?<![\w.])(?P<callee>[A-Za-z_]\w*(?:\s*\.\s*\w+)*)\s*\("),
    "ruby": re.compile(r"(?<![\w.:@])(?P<callee>@{0,2}[A-Za-z_]\w*(?:(?:\.|::)\w+[?!]?)*)\s*\("),
    "php": re.compile(
        r"(?<![\w$>:\\])(?P<callee>\$?(?:[A-Za-z_]\w*\\)*[A-Za-z_]\w*(?:\s*(?:->|::)\s*\w+)*)\s*\("
    ),
}
_PHP_CHAINED = re.compile(r"\s*(?:->|::)\s*\w+\s*\(")
_PHP_SUM = re.compile(r"\s*(?:[*/%]|\+(?![+=])|-(?![-=>]))")
_PHP_SUM_BEFORE = re.compile(r"(?:[*/%+]|(?<![-=])-)\s*$")
# Java and Kotlin server code (own_jvm.py): what the request is called there (own_jvm_words.py).
for _lang in ("java", "kotlin"):
    SOURCES[_lang] = jvm.REQUEST
    NEUTRAL[_lang] = jvm.NUMBERS
    _NEUTRAL[_lang] = re.compile(rf"(?<![\w$])(?:{jvm.NUMBERS})\s*\(")
    _PASS_ON[_lang] = jvm.RESHAPES
    _CALLEE[_lang] = jvm.CALLEE
_NOT_CALLS = {
    "if", "for", "while", "switch", "return", "catch", "function", "typeof", "await", "yield",
    "elif", "and", "or", "not", "in", "print", "echo", "unless", "until", "puts", "def", "class",
    "lambda", "new", "throw", "delete", "void", "else", "do", "match", "fn", "list",
}  # fmt: skip
_ROOT = re.compile(r"\$?[A-Za-z_@][\w$]*")
_PHP_CAST = re.compile(
    r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*\$?[\w$]+(?:\[[^\]\n]*\]|->\w+)*"
)
_NAMES = {
    "js": re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*"),
    "python": re.compile(r"(?<![\w.])[A-Za-z_]\w*"),
    "ruby": re.compile(r"(?<![\w.:@])@{0,2}[a-z_]\w*"),
    "php": re.compile(r"\$\w+|\$\{\w+\}"),
    "java": re.compile(r"(?<![\w.])[A-Za-z_]\w*"),
    "kotlin": re.compile(r"(?<![\w.])[A-Za-z_]\w*"),
}
# Perl and shell scripts (own_script_lang.py); Swift, Groovy and PowerShell (own_lang_words.py).
_WORDS = {**script_lang.WORDS, **lang_words.WORDS}
for _lang, _words in _WORDS.items():
    SOURCES[_lang] = _words.request
    NEUTRAL[_lang] = _words.numbers
    _NEUTRAL[_lang] = re.compile(rf"(?<![\w$])(?:{_words.numbers})\s*\(")
    _PASS_ON[_lang] = _words.reshapes
    _CALLEE[_lang] = _words.callee
    _NAMES[_lang] = _words.names
_CONFIRM = (*_CONFIRM, *script_lang.CONFIRM)
# C and C++ (own_c.py) only look names up (Source.literal); Opengrep follows their request data.
_NAMES["c"] = re.compile(r"(?<![\w.>])[A-Za-z_]\w*")
_NOT_NAMES = {
    "req", "request", "_req", "res", "response", "reply", "ctx", "params", "cookies", "self",
    "this", "true", "false", "null", "None", "nil", "undefined", "new", "await", "return",
    "typeof", "const", "let", "var", "if", "else", "and", "or", "not", "in", "is", "for", "of",
    "do", "end", "unless", "then", "async", "function", "def", "class", "lambda", "yield",
    "$this",
}  # fmt: skip
# What may follow a name or a source and still be the same value: .a, ?.a, ->a, ::a, [..], (..).
_CHAIN = re.compile(
    r"(?:\s*(?:\?\.|\.|->|::)\s*[\w$]+[?!]?|\s*\[[^\]\n]{0,80}\]|\([^()\n]{0,80}\))*"
)
_NUMBER_END = re.compile(r"\.\s*(?:to_i|to_f|length|size|count)\b")
# A regex match (Ruby's and Perl's =~, !~) only tests the value too.
_COMPARED = re.compile(r"\s*(?:===?|!==?|=~|!~|<=?(?!<)|>=?(?!>)|\bin\b|\bis\b|\bnot\s+in\b)")
_COMPARED_BEFORE = re.compile(r"(?:===?|!==?)\s*$")
_PY_ROUTE = re.compile(r"(?m)^[ \t]*@[\w.]+\.(?:route|get|post|put|patch|delete|api_route)\s*\(")
_PY_DEF = re.compile(r"(?m)^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(")
_PY_NOT_INPUT = re.compile(r"Depends|Request|Response|Session|BackgroundTasks|Security|WebSocket")
_PY_OWN_PARAMS = {"self", "cls", "request", "req", "db", "session", "response", "background_tasks"}
_JS_REQUEST_PARTS = re.compile(
    r"\(\s*\{([^{}]*)\}\s*:\s*(?:express\s*\.\s*)?(?:Request|NextRequest|FastifyRequest)\b"
)
_NOTHING = re.compile(r"(?!)")  # a language with no request sources of its own here
_PHP_IF = re.compile(r"(?<![\w$])if\s*\(")
_BLOCK_OPEN = re.compile(r"\s*\{")
_NEST_PARAM = re.compile(
    r"@(?:Body|Query|Param|Headers)\s*\([^)]*\)\s*(?:(?:private|public|protected|readonly)\s+)*"
    r"([A-Za-z_$][\w$]*)"
)


@dataclass(frozen=True)
class Found:
    rule: str
    line: int
    origin: int = 0  # the line the request data comes in on; 0 for a setting
    tag: str = ""  # a note for the rule's own second pass over the whole repo
    names: tuple[str, ...] = ()  # what is read on the origin line (own.named): "q"
    route: str = ""  # the route the origin line's handler is declared for: "/login"
    # A path across files (own_cross): the place is in the file `at`, the request comes in on
    # line `origin` of `origin_file` and passes the (file, line) calls in `via` on the way.
    at: str = ""
    origin_file: str = ""
    via: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class Call:
    start: int  # where the name starts
    open: int  # its opening bracket
    close: int
    args: tuple[tuple[int, int], ...]  # spans of the arguments


def _assign_rx(lang: str, name: str) -> re.Pattern[str]:
    n = re.escape(name)
    if lang in _WORDS:
        return re.compile(_WORDS[lang].assign.format(n=n))
    if lang == "js":
        return re.compile(
            rf"(?:(?:const|let|var)\s*[{{\[][^}}\]=;]*(?<![\w$]){n}(?![\w$])[^}}\]=;]*[}}\]]\s*="
            rf"|(?<![\w$.]){n}\s*(?P<op>\+)?=)(?![=>])\s*"
        )
    if lang == "python":
        return re.compile(
            rf"(?m)^[ \t]*(?:{n}\s*(?::[^=\n]+)?(?P<op>\+)?=(?!=)"
            rf"|{n}\s*(?P<held>{own_follow_py.STORED})"
            rf"|(?:async\s+)?for\s+(?:\w+\s*,\s*)?{n}\s+in\b)\s*"
        )
    if lang == "ruby":
        return re.compile(rf"(?<![\w@$.:]){n}\s*(?P<op>\+|<<|\|\|)?=(?![=~>])\s*")
    if lang == "php":
        return re.compile(rf"{n}(?![\w\[])\s*(?P<op>\.)?=(?![=>])\s*")
    return re.compile(rf"(?<![\w.]){n}\s*(?P<op>\+)?=(?!=)\s*")


class Source:
    """One file as the rules read it."""

    def __init__(self, rel: str, lang: str, text: str, repo: "Repo | None" = None) -> None:
        self.rel, self.lang = rel, lang
        self.repo = repo
        # Where request data comes from here; in PHP also a session entry the repo fills from
        # the request.
        own = repo.php_sources() if repo is not None and lang == "php" else None
        self.sources: re.Pattern[str] = own or SOURCES.get(lang) or _NOTHING
        self._includes: list[tuple[int, frozenset[str]]] | None = None
        self.clean, self.bare = prepare(text, lang)
        self.lines = Lines(self.bare)
        self._rx: dict[str, re.Pattern[str]] = {}
        self._params: list[tuple[str, int, int]] | None = None
        self._lookups = 0
        self._sink = 0  # where the expression a rule asked about starts

    def line(self, offset: int) -> int:
        return self.lines.of(offset)

    def found(self, rule: str, offset: int, origin: int = 0, tag: str = "") -> Found:
        return Found(rule, self.line(offset), origin, tag)

    def is_code(self, offset: int) -> bool:
        """Whether the character there is code: not inside a string or a comment."""
        return offset < len(self.bare) and self.bare[offset] == self.clean[offset] != " "

    def calls(self, rx: re.Pattern[str]) -> Iterator[Call]:
        """Every call the pattern finds; the pattern ends at the call's opening bracket."""
        for m in rx.finditer(self.bare):
            start = m.end() - 1
            end = close_of(self.bare, start)
            if end > 0:
                yield Call(m.start(), start, end, tuple(split_top(self.bare, start + 1, end)))

    def window(self, line: int, before: int, after: int = 0, clean: bool = False) -> str:
        a, b = self.lines.span(line - before, line + after)
        return (self.clean if clean else self.bare)[a:b]

    def statement(self, offset: int) -> tuple[int, int]:
        return statement(self.bare, offset, self.lang)

    # --- following request data -------------------------------------------------------------

    def _confirmed(self, offset: int, text: str) -> bool:
        if text.startswith("$_SESSION"):
            session = self.repo.session() if self.repo is not None else None
            return bool(session and session.match(self.clean, offset))
        for starts, needs in _CONFIRM:
            if starts.match(text):
                return bool(needs.match(self.clean, offset))
        return True

    def _still_raw(self, expr: str, start: int, end: int) -> bool:
        """Whether the value at expr[start:end] is used as it is: not turned into a number
        and not only compared with something."""
        chain = _CHAIN.match(expr, end)
        after = chain.end() if chain else end
        if _NUMBER_END.search(expr[end:after]):
            return False
        if self.lang == "php" and (
            _PHP_SUM.match(expr, after) or _PHP_SUM_BEFORE.search(expr[:start])
        ):
            return False  # PHP joins text with a dot: + - * / % make a number of it
        return not (_COMPARED.match(expr, after) or _COMPARED_BEFORE.search(expr[:start]))

    def assignments(
        self, name: str, before: int, window: int = WINDOW
    ) -> list[tuple[int, int, int, bool]]:
        """(start, value start, value end, appended) of each assignment to the name in the
        lines above an offset, nearest first."""
        rx = self._rx.get(name)
        if rx is None:
            rx = self._rx[name] = _assign_rx(self.lang, name)
        floor = self.lines.span(self.line(before) - window, self.line(before))[0]
        sink_line = self.line(before)
        out = []
        for m in rx.finditer(self.bare, floor, before):
            if self.line(m.start()) == sink_line:
                continue  # the statement the call itself is in
            end = statement(self.bare, m.end(), self.lang)[1]
            if m.end() <= before < end:
                continue  # the name is read inside this very assignment (x = x.trim(), over lines)
            groups = m.groupdict()
            out.append((m.start(), m.end(), end, bool(groups.get("op") or groups.get("held"))))
        return out[::-1]

    def params(self) -> list[tuple[str, int, int]]:
        """(name, from, to): parameters a framework fills from the request, and the stretch of
        the file each one holds in."""
        if self._params is not None:
            return self._params
        out: list[tuple[str, int, int]] = []
        if self.lang == "js":
            for m in _NEST_PARAM.finditer(self.bare):
                out.append((m.group(1), m.end(), m.end() + 6000))
            for m in _JS_REQUEST_PARTS.finditer(self.bare):
                # ({ query, body }: Request, res) => ...: the parts of the request by name
                parts = r"\b(query|body|params|headers|cookies|files?)\b"
                for part in re.findall(parts, m.group(1)):
                    out.append((part, m.end(), m.end() + 6000))
        elif self.lang == "python":
            for route in _PY_ROUTE.finditer(self.bare):
                d = _PY_DEF.search(self.bare, route.end(), route.end() + 1200)
                close = close_of(self.bare, d.end() - 1) if d else -1
                if d is None or close < 0:
                    continue
                indent = len(d.group(1).expandtabs(4))
                body_end = re.compile(rf"(?m)^[ \t]{{0,{indent}}}\S").search(self.bare, close)
                to = body_end.start() if body_end else len(self.bare)
                for a, b in split_top(self.bare, d.end(), close):
                    name = re.match(r"\s*\*{0,2}([A-Za-z_]\w*)", self.bare[a:b])
                    if (
                        name
                        and name.group(1) not in _PY_OWN_PARAMS
                        and not _PY_NOT_INPUT.search(self.clean[a:b])
                    ):
                        out.append((name.group(1), close, to))
        elif self.lang in ("java", "kotlin"):
            for m in jvm.PARAM.finditer(self.bare):
                kind = (m.group("jtype") or m.group("ktype") or "").strip()
                if not jvm.NOT_TEXT.fullmatch(kind):
                    param = m.group("jname") or m.group("kname")
                    out.append((param, m.end(), m.end() + 6000))
        self._params = out
        return out

    def dirty(
        self,
        a: int,
        b: int,
        clean: re.Pattern[str] | None = None,
        sources: re.Pattern[str] | None = None,
        depth: int = 0,
    ) -> int:
        """The line request data comes in on when the expression at [a, b) holds some, 0 when
        it holds none. clean: calls whose result the rule trusts. sources: only these count."""
        self._lookups += 1
        if self._lookups > MAX_LOOKUPS:
            return 0
        if depth == 0:
            self._sink = a
        expr = drop_calls(drop_calls(self.bare[a:b], _NEUTRAL[self.lang]), clean)
        if self.lang == "php":
            expr = _PHP_CAST.sub(lambda m: " " * len(m.group(0)), expr)
        if self.lang in ("php", "java"):
            expr = only_tested(expr)
        expr = self._without_other_calls(expr, a, clean, sources, depth)
        checked: set[str] = set()  # read and compared with a value in this same expression
        for m in (sources or self.sources).finditer(expr):
            if not self._confirmed(a + m.start(), m.group(0)):
                continue
            chain = _CHAIN.match(expr, m.end())
            read = re.sub(r"\s+", "", m.group(0) + (chain.group(0) if chain else ""))
            if self._still_raw(expr, m.start(), m.end()):
                if read not in checked:
                    return self.line(a + m.start())
            elif not (_NUMBER_END.search(read) or re.search(r"typeof\s+$", expr[: m.start()])):
                checked.add(read)  # x === 'asc' ? x : 'desc'
        if depth >= MAX_DEPTH:
            return 0
        seen: set[str] = set()
        for m in _NAMES[self.lang].finditer(expr):
            name = m.group(0)
            if name.startswith("${"):
                name = "$" + name[2:-1]  # PHP's other way to write $name inside a string
            if name in seen or name in _NOT_NAMES or len(seen) >= MAX_NAMES:
                continue
            after = expr[m.end() : m.end() + 3].lstrip()
            if after[:1] == "(" or (after[:1] == "=" and after[:2] != "=="):
                continue  # a function's name, or a keyword argument's
            if after[:1] == ":" and after[:2] != "::" and expr[: m.start()].rstrip()[-1:] in "{,":
                continue  # a key
            if not self._still_raw(expr, m.start(), m.end()):
                # A check of its value settles the name for this expression; a look at its
                # type or its length (typeof x === 'string' && x.length ? x : '') does not.
                chain = _CHAIN.match(expr, m.end())
                measured = chain and _NUMBER_END.search(chain.group(0))
                if not (measured or re.search(r"typeof\s+$", expr[: m.start()])):
                    seen.add(name)
                continue
            seen.add(name)
            origin = self._name_origin(name, a + m.start(), clean, sources, depth)
            if origin:
                return origin
        return 0

    def _without_other_calls(
        self,
        expr: str,
        a: int,
        clean: re.Pattern[str] | None,
        sources: re.Pattern[str] | None,
        depth: int,
    ) -> str:
        """The expression with the calls blanked whose result is the called function's own:
        every call except a method of the request or of a followed value, and the ones that
        only reshape what they are given (PASS_ON)."""
        out = expr
        done = 0
        for m in _CALLEE[self.lang].finditer(expr):
            if m.start() < done:
                continue  # inside a call that is already blanked
            callee = re.sub(r"\s+", "", m.group("callee"))
            if self.lang in ("java", "kotlin"):
                callee = jvm.PACKAGE.sub("", callee)  # java.net.URLDecoder.decode
            elif self.lang == "php":
                callee = callee.rsplit("\\", 1)[-1]  # Lib\escape(...): the function's own name
            if callee in _NOT_CALLS or _PASS_ON[self.lang].fullmatch(callee):
                continue
            if (sources or self.sources).search(m.group(0)):
                continue
            first = _ROOT.match(callee)
            name = first.group(0) if first else ""
            dotted = name != callee
            if (
                dotted
                and name not in _NOT_NAMES
                and depth < MAX_DEPTH
                and self._name_origin(name, a + m.start(), clean, sources, depth)
            ):
                continue
            end = close_of(expr, m.end() - 1)
            while end > 0 and self.lang == "php":
                # helper()->render($x): a method of what the call returned is its own too
                more = _PHP_CHAINED.match(expr, end + 1)
                further = close_of(expr, more.end() - 1) if more else -1
                if further < 0:
                    break
                end = further
            if end > 0:
                out = out[: m.start()] + " " * (end + 1 - m.start()) + out[end + 1 :]
                done = end + 1
        return out

    def _name_origin(
        self,
        name: str,
        at: int,
        clean: re.Pattern[str] | None,
        sources: re.Pattern[str] | None,
        depth: int,
    ) -> int:
        if self.lang == "php" and self._checked_above(name):
            return 0
        found = self.assignments(name, at)
        branch: tuple[int, int] | None = None
        python = self.lang == "python"
        for start, value_a, value_b, appended in found[:6]:
            if branch and (self._block(start, at) or branch)[1] > branch[0]:
                return 0  # not the other branch of the same if/else
            if python and appended and own_follow_py.other_entry(self.clean, name, at, start):
                continue
            origin = self.dirty(value_a, min(value_b, at), clean, sources, depth + 1)
            if origin:
                return origin
            if python and own_follow_py.fallback(self.bare, name, start, value_a, value_b, at):
                continue  # a fixed value in one branch: the other keeps the earlier value
            if not appended:
                # The nearest plain assignment gave it a value of the app's own. In PHP, one
                # made in a branch that ended above says nothing about the branch before it
                # (if (...) { $x = clean($v); } else { $x = $v; }), so that one is read too.
                branch = self._block(start, at) if self.lang == "php" and not branch else None
                if branch is None:
                    return 0
        if found:
            return 0
        if self.lang == "php" and (origin := self._looped(name, at, clean, sources, depth)):
            return origin
        if self.lang == "php" and sources is None and (origin := self.included(name, at)):
            return origin
        passed = python and depth < MAX_DEPTH
        if passed and (origin := own_follow_py.passed_in(self, name, at, clean, sources, depth)):
            return origin
        if sources is not None:
            return 0
        for param, start, end in reversed(self.params()):  # the nearest handler's first
            if param == name and start <= at <= end:
                return self.line(start)
        return 0

    def included(self, name: str, at: int) -> int:
        """PHP: the line of the nearest include above `at` of a file that sets the name from the
        request outside any function (own_repo); 0 when there is none."""
        if self.repo is None:
            return 0
        if self._includes is None:
            self._includes = self.repo.php_includes(self)
        for offset, names in reversed(self._includes):
            if offset < at and name in names:
                return self.line(offset)
        return 0

    def _block(self, pos: int, before: int) -> tuple[int, int] | None:
        """(open, close) of the { } block a place is in, when that block ends above `before`."""
        depth = 0
        for i in range(pos - 1, max(0, pos - 4000) - 1, -1):
            ch = self.bare[i]
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    end = close_of(self.bare, i, 20000)
                    return (i, end) if 0 < end < before else None
                depth -= 1
        return None

    def _looped(
        self,
        name: str,
        at: int,
        clean: re.Pattern[str] | None,
        sources: re.Pattern[str] | None,
        depth: int,
    ) -> int:
        """PHP: the name is what a foreach above hands out (foreach ($_COOKIE as $k => $v))."""
        n = re.escape(name)
        rx = re.compile(
            rf"foreach\s*\((?P<list>[^;{{}}]*?)\s+as\s+(?:&?{n}\s*=>\s*&?\$\w+|(?:&?\$\w+\s*=>\s*)?"
            rf"&?{n})\s*\)"
        )
        floor = self.lines.span(self.line(at) - WINDOW, self.line(at))[0]
        loops = list(rx.finditer(self.bare, floor, at))
        if not loops or depth >= MAX_DEPTH:
            return 0
        return self.dirty(*loops[-1].span("list"), clean, sources, depth + 1)

    def enclosing_def(self, at: int) -> tuple[str, list[str], int] | None:
        """(name, parameters, where its brackets close) of the Python function a place is in."""
        floor = self.lines.span(self.line(at) - WINDOW, self.line(at))[0]
        return own_follow_py.enclosing_def(self.bare, at, floor)

    def _checked_above(self, name: str) -> bool:
        """PHP: whether the call a rule asked about sits inside the block of an `if` that
        compares the name with fixed text (== 'jpg', in_array against a list): only a listed
        value gets there."""
        at = self._sink
        n = re.escape(name)
        rx = re.compile(
            rf"{n}(?![\w\[])\s*\)?\s*===?\s*['\"]|in_array\s*\(\s*(?:\w+\s*\(\s*)?{n}(?![\w\[])"
        )
        floor = self.lines.span(self.line(at) - 60, self.line(at))[0]
        for m in rx.finditer(self.bare, floor, at):
            heads = list(_PHP_IF.finditer(self.bare, floor, m.start()))
            cond_end = close_of(self.bare, heads[-1].end() - 1) if heads else -1
            block = _BLOCK_OPEN.match(self.bare, cond_end + 1) if cond_end > m.start() else None
            if block and close_of(self.bare, block.end() - 1, 20000) > at:
                return True
        return False

    def literal(self, a: int, b: int) -> str | None:
        """The text of a short string literal at [a, b), or of the one a name there was given
        in this file; None when it is anything else (a variable, an environment value)."""
        quoted = re.fullmatch(r"\s*[bB]?(['\"`])([^'\"`\n]*)\1\s*", self.clean[a:b])
        if quoted:
            return None if "${" in quoted.group(2) and quoted.group(1) == "`" else quoted.group(2)
        name = _NAMES[self.lang].fullmatch(self.bare[a:b].strip())
        if name is None:
            # A setting read back, app.config["JWT_KEY"]: the line that set it, if it is here.
            read = self.clean[a:b].strip()
            if not re.fullmatch(r"[\w.$>-]+(?:\[['\"][\w.-]+['\"]\])+", read):
                return None
            given = re.search(re.escape(read) + r"\s*=\s*(['\"])([^'\"\n]*)\1", self.clean)
            return given.group(2) if given else None
        # A constant can sit anywhere above: the whole file is looked through.
        for _, value_a, value_b, appended in self.assignments(name.group(0), a, 10**6)[:1]:
            if not appended:
                value = self.clean[value_a:value_b]
                inner = re.fullmatch(r"\s*[bB]?(['\"])([^'\"\n]*)\1\s*;?\s*", value)
                return inner.group(2) if inner else None
        return None


def pairs(src: Source, span: Span) -> Iterator[tuple[str, Span]]:
    """(key, span of the value) for each top-level entry of an object or dict literal at the
    span; a key-less entry ({ name }, ...rest) has the key ""."""
    a, b = span
    text = src.bare[a:b]
    inner = a + text.find("{") + 1
    end = close_of(src.bare, inner - 1)
    if end < 0:
        return
    for pa, pb in split_top(src.bare, inner, end):
        parts = split_top(src.bare, pa, pb, ":")
        if len(parts) >= 2 and "?" not in src.bare[pa : parts[0][1]]:
            key = src.clean[parts[0][0] : parts[0][1]].strip().strip("'\"`")
            yield key, (parts[1][0], pb)
        else:
            yield "", (pa, pb)


def code_at(src: Source, span: Span) -> str:
    """The code of an expression, without the space around it."""
    return src.bare[span[0] : span[1]].strip()
