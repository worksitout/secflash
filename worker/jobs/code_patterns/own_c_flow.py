"""Where a C or C++ variable's text comes from, inside one file, for own_c.py: the names a file
#defines for a value (`#define COMMAND_ARG3 data`, `#define SHELL_PATH "/bin/sh"`), the function a
place is in and its parameters, and whether the text in a variable was put together with other
text or read from outside (recv, fgets, a strcat of another value) above it: in its own function,
through a plain copy from another variable or a static one, through the callers that hand it in as
an argument, through a function that fills or returns it. Also whether it only ever holds fixed
text. Read as text, never compiled.
Uses: re, .own_follow (Source), .own_text. Used by: .own_c.
"""

import re
from collections.abc import Iterable

from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import close_of, split_top

Span = tuple[int, int]
DEPTH = 3  # steps followed from a variable to where its text comes from
FUNCTION_LINES = 200  # lines above a place still taken as its function, at most
_LITERAL = re.compile(
    r'\s*(?:[LuU]8?|u8)?"(?:[^"\\]|\\[\s\S])*"(?:\s*(?:[LuU]8?)?"(?:[^"\\]|\\[\s\S])*")*\s*'
)
_UNBOUNDED_S = re.compile(r"%(?:\d+\$)?[-+ #0]*(?:\*)?[hlLqjzt]*[s\[]")
# An object-like #define whose value is one name, one string or one number.
_VALUE_DEFINE = re.compile(
    r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+((?:[LuU]8?)?"(?:[^"\\\n]|\\.)*"'
    r"|[A-Za-z_]\w*|\d+)[ \t]*$",
    re.M,
)
_WRITES = (
    r"(?:sprintf|snprintf|vsprintf|vsnprintf|strcat|strncat|strcpy|strncpy|strlcpy|strlcat"
    r"|asprintf|wsprintf|wcscat|wcsncat|wcscpy|wcsncpy|swprintf|_snprintf|_snwprintf)"
)
_FIXED_FILLS = re.compile(r"(?:str|wcs)(?:n|l)?(?:cpy|cat)")
# Calls that only read the text handed to them first.
_READS = re.compile(
    r"(?:str|wcs)n?(?:cmp|len|chr|rchr|str|casecmp|dup)|printLine|printWLine|puts|fputs|f?w?printf"
    r"|syslog|strtol|atoi|free|delete"
)
_HEADER = re.compile(
    r"(?m)^[^\n;#{}]*?\b([A-Za-z_]\w*(?:\s*::\s*~?\w+)*)\s*\(([^;{}()]*(?:\([^()]*\)[^;{}()]*)*)\)"
    r"\s*(?:const\s*)?(?:noexcept\s*)?\{"
)
_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "catch", "do", "else"}


def defines(src: Source) -> dict[str, list[str]]:
    """Name -> the values the file #defines it as (one per #ifdef branch), as written."""
    out: dict[str, list[str]] = {}
    for m in _VALUE_DEFINE.finditer(src.clean):
        out.setdefault(m.group(1), []).append(m.group(2))
    return out


def resolve(defs: dict[str, list[str]], token: str) -> list[str]:
    """What a name stands for after #defines are followed (a few steps), itself if none."""
    seen, todo, out = set(), [token.strip()], []
    while todo and len(seen) < 8:
        t = todo.pop()
        if t in seen:
            continue
        seen.add(t)
        if t in defs:
            todo += defs[t]
        else:
            out.append(t)
    return out or [token.strip()]


def is_literal(text: str) -> bool:
    return bool(_LITERAL.fullmatch(text))


def literal_value(text: str) -> str | None:
    """The characters of a string literal (no prefix, quotes or escapes undone), or None."""
    m = re.fullmatch(r'\s*(?:[LuU]8?)?"((?:[^"\\]|\\.)*)"\s*', text)
    return m.group(1) if m else None


def function_start(src: Source, at: int) -> int:
    """Where the function holding `at` begins, near enough: after the closing brace in the first
    column above it, and not more than FUNCTION_LINES above."""
    a, _ = src.lines.span(src.line(at) - FUNCTION_LINES, src.line(at))
    return max(a, src.bare.rfind("\n}", a, at) + 1)


def function_at(src: Source, at: int) -> tuple[str, list[str], int, int] | None:
    """(name, parameter names, start of its body, end of its body) of the function `at` is in."""
    start = function_start(src, at)
    for m in _HEADER.finditer(src.bare, start, at):
        name = re.split(r"\s*::\s*", m.group(1))[-1]
        if name in _KEYWORDS:
            continue
        body = m.end() - 1
        end = close_of(src.bare, body)
        if end < at:
            continue
        return name, params(m.group(2)), body, end
    return None


def params(text: str) -> list[str]:
    """The names of a parameter list: `char * data, int n[]` -> ["data", "n"]; a C++ template's
    own commas (`map<int, char *> m`) do not split it."""
    while re.search(r"<[^<>]*>", text):
        text = re.sub(r"<[^<>]*>", "", text)
    out = []
    for p in text.split(","):
        p = re.sub(r"\[[^\]]*\]|=.*", "", p).strip()
        names = re.findall(r"[A-Za-z_]\w*", p)
        out.append(names[-1] if names and p not in ("void", "...") else "")
    return out


def bodies(src: Source, name: str) -> Iterable[tuple[list[str], int, int]]:
    """(parameters, body start, body end) of each definition of a function of this name."""
    rx = re.compile(
        rf"(?m)^[^\n;#{{}}]*?\b(?:\w+\s*::\s*)*{re.escape(name)}\s*\(([^;{{}}()]*"
        rf"(?:\([^()]*\)[^;{{}}()]*)*)\)\s*(?:const\s*)?\{{"
    )
    for m in rx.finditer(src.bare):
        end = close_of(src.bare, m.end() - 1)
        if end > 0:
            yield params(m.group(1)), m.end() - 1, end


def args_at(src: Source, bracket: int) -> list[Span]:
    close = close_of(src.bare, bracket)
    return split_top(src.bare, bracket + 1, close) if close > 0 else []


def plain_name(src: Source, span: Span) -> str | None:
    """The variable at the span (maybe with & or * before it, or a .c_str() after it)."""
    m = re.fullmatch(
        r"\s*[&*]?\s*\(?\s*([A-Za-z_]\w*)\s*\)?\s*(?:\.\s*(?:c_str|data)\s*\(\s*\))?\s*",
        src.bare[span[0] : span[1]],
    )
    return m.group(1) if m else None


class Origins:
    """Answers for one file: does outside text reach this variable here; does it only ever hold
    fixed text. Each answer follows at most DEPTH steps."""

    def __init__(self, src: Source) -> None:
        self.src = src
        self.defs = defines(src)
        self._busy: set[tuple[str, int]] = set()
        self._bodies: dict[str, list[tuple[list[str], int, int]]] = {}
        self.functions = {
            re.split(r"\s*::\s*", m.group(1))[-1] for m in _HEADER.finditer(src.bare)
        } - _KEYWORDS
        # Functions of the program's other files that return text from outside or write it into
        # a parameter (own_c_cross).
        program = getattr(src.repo, "c_program", None) if src.repo is not None else None
        self.returned: set[str] = program.returns - self.functions if program else set()
        self.filled: dict[str, set[int]] = (
            {f: i for f, i in program.fills.items() if f not in self.functions} if program else {}
        )

    def bodies(self, fn: str) -> list[tuple[list[str], int, int]]:
        if fn not in self.functions:
            return []
        if fn not in self._bodies:
            self._bodies[fn] = list(bodies(self.src, fn))
        return self._bodies[fn]

    # -- outside text ----------------------------------------------------------------------------

    def outside(self, name: str, at: int, depth: int = DEPTH) -> bool:
        key = (name, at)
        if depth < 0 or key in self._busy:
            return False
        self._busy.add(key)
        try:
            return self._outside(name, at, depth)
        finally:
            self._busy.discard(key)

    def _outside(self, name: str, at: int, depth: int) -> bool:
        src = self.src
        a = function_start(src, at)
        if self.pasted(name, a, at):
            return True
        if depth == 0:
            return False
        n = re.escape(name)
        above = src.bare[a:at]
        # name = other; T *name = other; T *&name = other; name = *ptr;
        for m in re.finditer(rf"(?<![\w.>])&?\s*{n}\s*=(?!=)\s*\*?\s*([A-Za-z_]\w*)\s*;", above):
            other = m.group(1)
            if other != name and self._from_name(other, a + m.start(), depth - 1):
                return True
        # name = make(...): a function of this file that returns outside text
        for m in re.finditer(rf"(?<![\w.>]){n}\s*=(?!=)\s*([A-Za-z_]\w*)\s*\(", above):
            if m.group(1) in self.returned or self._returns_outside(m.group(1), depth - 1):
                return True
        # fill(name): a function of this file that writes outside text into its parameter
        for m in re.finditer(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(", above):
            elsewhere = self.filled.get(m.group(1), set())
            if m.group(1) not in self.functions and not elsewhere:
                continue
            args = args_at(src, a + m.end() - 1)
            for i, sp in enumerate(args):
                if plain_name(src, sp) == name and (i in elsewhere or self._fills(m.group(1), i)):
                    return True
        # A parameter: what the callers in this file hand in.
        fn = function_at(src, at)
        if fn and name in fn[1]:
            calls = self.callers(fn[0], fn[1].index(name))
            return any(self.outside(arg, call, depth - 1) for arg, call in calls)
        return False

    def _from_name(self, other: str, at: int, depth: int) -> bool:
        """Outside text in `other` at `at`, or, for a variable of the file (not declared in this
        function), in what any assignment in the file gives it."""
        if self.outside(other, at, depth):
            return True
        src = self.src
        o = re.escape(other)
        fn = function_at(src, at)
        a = fn[2] if fn else function_start(src, at)
        declared = rf"(?:\w|\*|&)\s*(?<![\w.>]){o}\s*(?:\[[^\]]*\])?\s*(?:=|;|,)"
        if (fn and other in fn[1]) or re.search(declared, src.bare[a:at]):
            return False  # its function's own: the search above was the answer
        for m in re.finditer(rf"(?<![\w.>]){o}\s*=(?!=)\s*([A-Za-z_]\w*)\s*;", src.bare):
            if self.outside(m.group(1), m.start(), depth):
                return True
        return False

    def _returns_outside(self, fn: str, depth: int) -> bool:
        for _, body, end in self.bodies(fn):
            for m in re.finditer(r"\breturn\s+([A-Za-z_]\w*)\s*;", self.src.bare[body:end]):
                if self.outside(m.group(1), body + m.start(), depth):
                    return True
        return False

    def _fills(self, fn: str, index: int) -> bool:
        for names, body, end in self.bodies(fn):
            if index < len(names) and names[index] and self.pasted(names[index], body, end):
                return True
        return False

    def callers(self, fn: str, index: int) -> list[tuple[str, int]]:
        """(argument name, offset) of the calls in this file that hand in parameter `index`, also
        through a function pointer set to it (`void (*p)(char *) = fn;`)."""
        src, out = self.src, []
        # where each name calls it: the function itself anywhere, a pointer to it only inside
        # the function that set the pointer
        where = [(fn, 0, len(src.bare))]
        for m in re.finditer(
            rf"\(\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\([^()]*\)\s*=\s*{re.escape(fn)}\b", src.bare
        ):
            holder = function_at(src, m.start())
            if holder:
                where.append((m.group(1), m.end(), holder[3]))
        for name, a, b in where:
            for m in re.finditer(rf"(?<![\w.>:]){re.escape(name)}\s*\(", src.bare[a:b]):
                bracket = a + m.end() - 1
                args = args_at(src, bracket)
                close = close_of(src.bare, bracket)
                if close > 0 and re.match(r"\s*(?:const\s*)?\{", src.bare[close + 1 : close + 40]):
                    continue  # the definition itself
                if index < len(args) and (arg := plain_name(src, args[index])):
                    out.append((arg, a + m.start()))
        return out

    def pasted(self, name: str, a: int, at: int) -> bool:
        """Text from outside or other text put into the variable between a and at: read from a
        socket, a file or the console (recv, fgets...), written with a non-fixed value
        (strcat(x, y), sprintf(x, "%s", y)), or joined with + (C++ strings)."""
        src = self.src
        n = re.escape(name)
        if _read_into(src, n, a, at):
            return True
        # A pointer into the buffer (`char *c = &cmd[4];`, `p = cmd + len`) writes into it too.
        into = re.findall(
            rf"(?<![\w.>])([A-Za-z_]\w*)\s*=\s*(?:&\s*{n}\s*\[|{n}\s*\+)", src.bare[a:at]
        )
        names = "|".join([n, *map(re.escape, into)])
        rx = rf"(?<![\w.>])(?:{_WRITES}|memcpy|memmove)\s*\(\s*&?\s*\(?\s*(?:{names})\b"
        for w in re.finditer(rx, src.bare[a:at]):
            rest = args_at(src, a + w.start() + w.group(0).index("("))[1:]
            if w.group(0).lstrip().startswith(("str", "wcs", "mem")):
                if rest and not self.fixed_text(rest[0]):
                    return True
            elif any(
                is_literal(src.clean[x[0] : x[1]]) and _UNBOUNDED_S.search(src.clean[x[0] : x[1]])
                for x in rest
            ):
                return True
        for s in re.finditer(rf"(?<![\w.>]){n}\s*(?:\+=|=(?!=))([^;]*)", src.bare[a:at]):
            value = s.group(1)
            if "+=" in s.group(0)[: len(name) + 4] or "+" in value:
                pieces = re.split(r"\+", value)
                other = any(p.strip() and not re.fullmatch(r'\s*"\s*"\s*|\s*', p) for p in pieces)
                if other and re.search(r"[A-Za-z_]", value.replace('"', "")):
                    return True
        return False

    # -- fixed text ------------------------------------------------------------------------------

    def fixed_text(self, span: Span) -> bool:
        """A string literal, or a #defined name for one."""
        text = self.src.clean[span[0] : span[1]].strip()
        return is_literal(text) or all(is_literal(v) for v in resolve(self.defs, text))

    def fixed(self, name: str, at: int, depth: int = DEPTH) -> bool:
        """The variable holds fixed text only where it is used: every write to it above, in its
        function, is a string literal (a declaration with one, strcpy/strcat of one, a copy of a
        buffer that holds one), or, for a parameter, every caller in the file hands in such a
        variable."""
        key = ("=" + name, at)
        if depth < 0 or key in self._busy:
            return False
        self._busy.add(key)
        try:
            return self._fixed(name, at, depth)
        finally:
            self._busy.discard(key)

    def _fixed(self, name: str, at: int, depth: int) -> bool:
        src = self.src
        a = function_start(src, at)
        if self.pasted(name, a, at):
            return False
        n = re.escape(name)
        fills, others = 0, 0
        for m in re.finditer(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(", src.bare[a:at]):
            call = m.group(1)
            if call in _KEYWORDS:
                continue
            args = args_at(src, a + m.end() - 1)
            at_arg = [i for i, x in enumerate(args) if plain_name(src, x) == name]
            if not at_arg:
                continue
            if call in self.functions and depth > 0:
                # a function of this file that fills it: fixed text there, or something else
                said = [self._param_fixed(call, i, depth - 1) for i in at_arg]
                fills += sum(s is True for s in said)
                others += sum(s is False for s in said)
            elif at_arg[0] != 0 or _READS.fullmatch(call):
                continue  # read, not written
            elif _FIXED_FILLS.fullmatch(call) and len(args) > 1 and self.fixed_text(args[1]):
                fills += 1
            else:
                others += 1
        for m in re.finditer(
            rf"(?<![\w.>\[]){n}\s*(?:\[[^\]]*\])?\s*=(?!=)\s*([^;,]+)[;,]", src.bare[a:at]
        ):
            said = self._value_fixed((a + m.start(1), a + m.end(1)), a + m.start(), depth)
            fills += said is True
            others += said is False
        if others:
            return False
        if fills:
            return True
        fn = function_at(src, at)
        if depth > 0 and fn and name in fn[1]:
            calls = self.callers(fn[0], fn[1].index(name))
            return bool(calls) and all(self.fixed(arg, c, depth - 1) for arg, c in calls)
        return False

    def _value_fixed(self, span: Span, at: int, depth: int) -> bool | None:
        """Whether a value assigned holds fixed text: a literal (or NULL), a copy of a variable
        that does, a call of a function of this file that returns such text. None for a value
        that only reads the same text again (`*ptr`, `u.second`, `arr[2]`)."""
        src = self.src
        value = src.clean[span[0] : span[1]].strip()
        bare = src.bare[span[0] : span[1]].strip()
        if self.fixed_text(span) or value in ("NULL", "0", "nullptr"):
            return True
        if depth <= 0:
            return False
        if re.fullmatch(r"[A-Za-z_]\w*", bare):
            return self._name_fixed(bare, at, depth - 1)
        if call := re.fullmatch(r"([A-Za-z_]\w*)\s*\(.*\)", bare, re.S):
            return (
                self._returns_fixed(call.group(1), depth - 1)
                if call.group(1) in self.functions
                else False
            )
        if re.fullmatch(
            r"\(?\s*\*\s*\(?\s*[A-Za-z_]\w*\s*\)?|[A-Za-z_]\w*\s*(?:\.|->)\s*\w+"
            r"|[A-Za-z_]\w*\s*\[[^\]]*\]",
            bare,
        ):
            return None
        return False

    def _name_fixed(self, other: str, at: int, depth: int) -> bool:
        """A variable of the function (fixed where it is copied), or of the file (every
        assignment to it in the file is fixed text)."""
        src = self.src
        fn = function_at(src, at)
        a = fn[2] if fn else function_start(src, at)
        declared = rf"(?:\w|\*|&)\s*(?<![\w.>]){re.escape(other)}\s*(?:\[[^\]]*\])?\s*(?:=|;|,)"
        ref = re.search(rf"&\s*{re.escape(other)}\s*=\s*([A-Za-z_]\w*)\s*;", src.bare[a:at])
        if ref:  # a C++ reference: what the variable it names holds here
            return self.fixed(ref.group(1), at, depth)
        if (fn and other in fn[1]) or re.search(declared, src.bare[a:at]):
            return self.fixed(other, at, depth)
        sets = list(re.finditer(rf"(?<![\w.>]){re.escape(other)}\s*=(?!=)\s*([^;]+);", src.bare))
        return bool(sets) and all(
            self._value_fixed((m.start(1), m.end(1)), m.start(), depth) is not False for m in sets
        )

    def _param_fixed(self, fn: str, index: int, depth: int) -> bool | None:
        """What a function of this file leaves in its parameter: fixed text (True), something
        else (False), or it does not write it (None)."""
        said: bool | None = None
        for names, body, end in self.bodies(fn):
            if index >= len(names) or not names[index]:
                continue
            p = re.escape(names[index])
            if not re.search(
                rf"(?<![\w.>])(?:\w+\s*\(\s*&?\s*{p}\b|{p}\s*=(?!=))", self.src.bare[body:end]
            ):
                continue
            ok = self.fixed(names[index], end, depth)
            said = ok if said is None else said and ok
        return said

    def _returns_fixed(self, fn: str, depth: int) -> bool:
        found = False
        for _, body, end in self.bodies(fn):
            for m in re.finditer(r"\breturn\s+([A-Za-z_]\w*)\s*;", self.src.bare[body:end]):
                if not self.fixed(m.group(1), body + m.start(), depth):
                    return False
                found = True
        return found

    def unseen_parameter(self, name: str, at: int) -> bool:
        """A parameter of the function `at` is in that no call in this file hands in: its text
        comes from another file (Opengrep follows it there)."""
        fn = function_at(self.src, at)
        return bool(fn and name in fn[1] and not self.callers(fn[0], fn[1].index(name)))

    def _declared_elsewhere(self, fn: str) -> bool:
        """The file declares the function (a prototype at the top level) but has no body for it."""
        proto = rf"(?m)^[A-Za-z_][^;{{}}()\n]*\b{re.escape(fn)}\s*\([^;{{}}]*\)\s*;"
        return fn not in self.functions and re.search(proto, self.src.bare) is not None

    def from_elsewhere(self, name: str, at: int, depth: int = 2) -> bool:
        """The variable's text only comes in through such a parameter: it is one, or it is only
        set from one, read through a pointer, an array or a field (`char *data = *dataPtr;`)."""
        if self.unseen_parameter(name, at):
            return True
        fn = function_at(self.src, at)
        if depth <= 0 or not fn or self.pasted(name, fn[2], at):
            return False
        src, n = self.src, re.escape(name)
        sets = list(re.finditer(rf"(?<![\w.>\[]){n}\s*=(?!=)\s*([^;,]+)[;,]", src.bare[fn[2] : at]))
        for m in sets:
            value = m.group(1).strip()
            call = re.fullmatch(r"([A-Za-z_]\w*)\s*\(.*\)", value, re.S)
            if call and self._declared_elsewhere(call.group(1)):
                continue  # a function of the program that lives in another file
            if self._value_fixed((fn[2] + m.start(1), fn[2] + m.end(1)), fn[2] + m.start(), 1):
                continue  # fixed text before what comes in
            if re.fullmatch(r"[A-Za-z_]\w*", value) and re.search(
                rf"(?m)^\s*extern\b[^;]*\b{re.escape(value)}\s*;", src.bare
            ):
                continue  # a variable of another file
            base = re.fullmatch(
                r"\(?\s*(?:\(\s*[\w\s*]+\)\s*)?\*?\s*\(?\s*([A-Za-z_]\w*)\s*\)?"
                r"(?:\s*(?:\.|->)\s*\w+|\s*\[[^\]]*\])?\s*\)?",
                value,
            )
            if not base or not self.from_elsewhere(base.group(1), fn[2] + m.start(), depth - 1):
                return False
        return bool(sets)


def _read_into(src: Source, n: str, a: int, at: int) -> bool:
    """Outside input read straight into the variable's buffer: recv/read (buffer second),
    fgets/fread/fscanf (buffer first or last), maybe at an offset (`data + len`)."""
    into = rf"\(?\s*(?:\(\s*\w+\s*\*\s*\)\s*)?\(?\s*{n}\b"
    rx = (
        rf"(?<![\w.>])(?:recv|recvfrom|read|SSL_read|_read)\s*\([^,;()]+,\s*{into}"
        rf"|(?<![\w.>])(?:fgets|fgetws|fread|gets_s|_getws_s)\s*\(\s*{into}"
        rf"|(?<![\w.>])(?:fscanf|fwscanf|scanf|wscanf)\s*\([^;]*,\s*&?\s*{n}\s*\)"
    )
    return re.search(rx, src.bare[a:at]) is not None
