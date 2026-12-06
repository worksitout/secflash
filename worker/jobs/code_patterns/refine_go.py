"""The Go half of refine.py: reads the text of one Go file (strings and comments masked, no Go
toolchain) to see what a query flagged by gosec G201/G202 is really built from. Dropped when every
pasted part is a literal, a number (strconv.Itoa, %d), a quoted identifier, a list of conditions
the file itself only fills with such parts, or a function of this file that returns them. Also:
InsecureSkipVerify inside an `if` on one of the app's own settings becomes G402-option (info), and
MD5/DES in NTLM code or a hash handed to hmac.New is dropped. Anything it can't follow stays.
Uses: re, .tools (Hit). Used by: worker.jobs.code_patterns.refine.
"""

import re
from pathlib import Path

from worker.jobs.code_patterns.tools import Hit

MAX_DEPTH = 6
Span = tuple[int, int]

NTLM = re.compile(r"ntlm", re.I)
OPT_IN = re.compile(
    r"ignore|insecure|unsafe|skip|verif|valid|tls|ssl|cert|self_?signed|strict|reject|allow|trust",
    re.I,
)
LITERAL = re.compile(r'"[^"\n]*"|`[^`]*`|\'[^\'\n]*\'')
NUMBER = re.compile(r"\d+")
NAME = re.compile(r"[A-Za-z_][\w.]*")
CALL = re.compile(r"([A-Za-z_][\w.]*)\(")
NUMBERS = {
    "len", "strconv.Itoa", "strconv.FormatInt", "strconv.FormatUint", "strconv.FormatBool",
    "strconv.FormatFloat",
}  # fmt: skip
QUOTER = re.compile(r"^Quote(d)?Ident(ifier)?$")  # pq.QuoteIdentifier and the like
SAME_TEXT = {
    "string", "strings.TrimSpace", "strings.ToLower", "strings.ToUpper", "strings.TrimSuffix",
    "strings.TrimPrefix", "strings.Trim", "strings.TrimRight", "strings.TrimLeft",
    "strings.Repeat",
}  # fmt: skip
VERB = re.compile(r"%(?:\[(\d+)\])?[-+# 0]*(?:\d+|\*)?(?:\.\d+)?([a-zA-Z%])")
TEXT_VERBS = set("svq")  # the others print a number, a bool or hex
LEFT_SIDE = re.compile(
    r"\s*(?:if\s+|return\s+|var\s+)?"
    r"(?:[\w.\[\]*]+(?:\s*,\s*[\w.\[\]*]+)*\s*(?::=|\+=|=)(?!=)\s*)?"
)
QUERY_CALL = re.compile(r"^(?:Query|QueryRow|Exec|Prepare|Get|Select|Raw)(Context)?$")
OPERATORS = "+,(.|&=:"
SQL_BUILT = {"G201", "G202"}
WEAK_CRYPTO = {"G401", "G405", "G406"}


def _mask(text: str) -> str:
    """The same text with what is inside strings turned into S and comments into spaces, line
    breaks kept: brackets and operators that are left are code."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        two = text[i : i + 2]
        if two == "//":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif two == "/*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
        elif c in "\"`'":
            i += 1
            while i < n and text[i] != c:
                if text[i] == "\\" and c != "`":
                    out[i] = "S"
                    i += 1
                if i < n and text[i] != "\n":
                    out[i] = "S"
                i += 1
            i += 1
        else:
            i += 1
    return "".join(out)


class GoFile:
    def __init__(self, text: str) -> None:
        self.text = text
        self.masked = _mask(text)
        self.funcs = [m.start() for m in re.finditer(r"^func\b", self.masked, re.M)]
        self.busy: set[str] = set()

    # --- where things start and end ---------------------------------------------------------

    def line(self, number: int) -> int:
        at = 0
        for _ in range(number - 1):
            at = self.masked.find("\n", at) + 1
            if at == 0:
                raise IndexError(number)
        return at

    def function(self, pos: int) -> Span:
        """The function a position is in (from its `func` to the next one)."""
        start = max((f for f in self.funcs if f <= pos), default=0)
        end = min((f for f in self.funcs if f > pos), default=len(self.masked))
        return start, end

    def statement_end(self, start: int) -> int:
        m = self.masked
        depth, raw, last = 0, False, ""
        for i in range(start, len(m)):
            c = m[i]
            if c == "`":
                raw = not raw
            if raw:
                continue
            if c == "\n":
                if depth <= 0 and (not last or last not in OPERATORS):
                    return i
            elif c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            if not c.isspace():
                last = c
        return len(m)

    def closes(self, opening: int) -> int:
        """The index of the bracket that closes the one at `opening`, or -1."""
        m = self.masked
        pairs = {"(": ")", "[": "]", "{": "}"}
        depth = 0
        for i in range(opening, len(m)):
            if m[i] in pairs:
                depth += 1
            elif m[i] in pairs.values():
                depth -= 1
                if depth == 0:
                    return i
        return -1

    def trim(self, span: Span) -> Span:
        a, b = span
        m = self.masked
        while a < b and m[a].isspace():
            a += 1
        while b > a and m[b - 1].isspace():
            b -= 1
        return a, b

    def split(self, span: Span, sep: str) -> list[Span]:
        """The span cut at every `sep` that is not inside brackets or a string."""
        m = self.masked
        a, b = span
        parts: list[Span] = []
        depth, quote, start = 0, "", a
        for i in range(a, b):
            c = m[i]
            if quote:
                quote = "" if c == quote else quote
            elif c in "\"`'":
                quote = c
            elif c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == sep and depth == 0:
                parts.append((start, i))
                start = i + 1
        parts.append((start, b))
        return parts

    # --- what a name holds -------------------------------------------------------------------

    def assigned(self, name: str, pos: int) -> list[Span] | None:
        """Every value this file gives a variable or a struct field (the text right of = / := /
        += / `field:`), or None when the file doesn't show it: a parameter, a field set
        elsewhere, a name that takes one of several results."""
        m = self.masked
        field = name.rsplit(".", 1)[-1]
        word = re.escape(field)
        if "." in name:
            a, b = 0, len(m)
            patterns = [rf"\.{word}\s*\+?=(?!=)\s*", rf"(?<![\w.]){word}:(?!=)[ \t]*(?=\S)"]
        else:
            a, b = self.function(pos)
            header = m[a : m.find("{", a) if m.find("{", a) > 0 else b]
            if re.search(rf"\b{word}\b", header):
                return None  # a parameter or a named result
            if re.search(rf"(?<![\w.]){word}\s*,[^\n=]*:?=|,\s*{word}\s*:?=", m[a:b]):
                return None
            patterns = [rf"(?<![\w.]){word}\s*(?:[\w.\[\]*]+\s*)?(?::=|\+=|=)(?!=)\s*"]
        found: list[Span] = []
        for pattern in patterns:
            for hit in re.finditer(pattern, m[a:b]):
                start = a + hit.end()
                end = self.statement_end(start)
                if pattern.endswith(r"(?=\S)"):  # a struct field: up to its comma
                    end = self.split((start, end), ",")[0][1]
                found.append((start, end))
        if not found and "." not in name:  # a package-level const or var
            top = rf"^(?:(?:const|var)\s+|\t){word}\b[^=\n]*=(?!=)\s*"
            for hit in re.finditer(top, m, re.M):
                if m[hit.start()] != "\t" or not any(f < hit.start() for f in self.funcs):
                    found.append((hit.end(), self.statement_end(hit.end())))
        return found or None

    def list_safe(self, span: Span, depth: int) -> bool:
        """A slice of strings that this file only ever fills with safe text."""
        a, b = self.trim(span)
        name = self.masked[a:b]
        values = self.assigned(name, a) if NAME.fullmatch(name) else None
        if not values or name in self.busy:
            return False
        self.busy.add(name)
        try:
            for value in values:
                va, vb = self.trim(value)
                text = self.masked[va:vb]
                if text == "nil" or text.startswith("make("):
                    continue
                call = CALL.match(text)
                if (
                    call
                    and call.group(1) == "append"
                    and self.closes(va + call.end() - 1) == vb - 1
                ):
                    items = self.split((va + call.end(), vb - 1), ",")[1:]
                elif text.startswith("[]string{") and text.endswith("}"):
                    items = self.split((va + len("[]string{"), vb - 1), ",")
                else:
                    return False
                # A trailing comma leaves an empty last item.
                items = [i for i in items if self.trim(i)[0] < self.trim(i)[1]]
                if not all(self.safe(item, depth + 1) for item in items):
                    return False
            return True
        finally:
            self.busy.discard(name)

    # --- is this expression free of outside values -------------------------------------------

    def safe(self, span: Span, depth: int = 0) -> bool:
        a, b = self.trim(span)
        if a >= b or depth > MAX_DEPTH:
            return False
        parts = self.split((a, b), "+")
        if len(parts) > 1:
            return all(self.safe(p, depth + 1) for p in parts)
        text = self.masked[a:b]
        if LITERAL.fullmatch(text) or NUMBER.fullmatch(text) or text in ("nil", "true", "false"):
            return True
        if text[0] == "(" and self.closes(a) == b - 1:
            return self.safe((a + 1, b - 1), depth + 1)
        call = CALL.match(text)
        if call and self.closes(a + call.end() - 1) == b - 1:
            return self.call(call.group(1), (a + call.end(), b - 1), depth)
        if not NAME.fullmatch(text):
            return False
        if text in self.busy:
            return True  # x = x + ...: the other parts decide
        values = self.assigned(text, a)
        if not values:
            return False
        self.busy.add(text)
        try:
            return all(self.safe(v, depth + 1) for v in values)
        finally:
            self.busy.discard(text)

    def call(self, name: str, inside: Span, depth: int) -> bool:
        args = [a for a in self.split(inside, ",") if self.trim(a)[0] < self.trim(a)[1]]
        last = name.rsplit(".", 1)[-1]
        if name in NUMBERS or QUOTER.match(last):
            return True
        if name == "strings.Join":
            return (
                len(args) == 2 and self.list_safe(args[0], depth) and self.safe(args[1], depth + 1)
            )
        if name in SAME_TEXT:
            return all(self.safe(a, depth + 1) for a in args)
        if name == "fmt.Sprintf":
            return self.sprintf(args, depth)
        return self.returns_safe(last, depth)

    def sprintf(self, args: list[Span], depth: int) -> bool:
        if not args:
            return False
        fmt = self.literal(args[0])
        rest = args[1:]
        if fmt is None:
            return all(self.safe(a, depth + 1) for a in rest)
        index = 0
        for explicit, verb in VERB.findall(fmt):
            if verb == "%":
                continue
            if explicit:
                index = int(explicit) - 1
            if index >= len(rest):
                return False
            if verb in TEXT_VERBS and not self.safe(rest[index], depth + 1):
                return False
            index += 1
        return True

    def literal(self, span: Span) -> str | None:
        """The text of a string literal, or of a variable this file gives one literal."""
        a, b = self.trim(span)
        text = self.masked[a:b]
        if NAME.fullmatch(text):
            values = self.assigned(text, a)
            if not values or len(values) != 1:
                return None
            a, b = self.trim(values[0])
            text = self.masked[a:b]
        return self.text[a + 1 : b - 1] if LITERAL.fullmatch(text) else None

    def returns_safe(self, name: str, depth: int) -> bool:
        """A function or method of this file whose every return is safe text."""
        m = self.masked
        found = re.search(rf"^func\s*(?:\([^)]*\)\s*)?{re.escape(name)}\s*\(", m, re.M)
        key = f"{name}()"
        if not found or key in self.busy:
            return False
        params = self.closes(found.end() - 1)
        opening = m.find("{", params)
        closing = self.closes(opening) if params > 0 and opening > 0 else -1
        if closing < 0:
            return False
        self.busy.add(key)
        try:
            returns = list(re.finditer(r"\breturn\b", m[opening:closing]))
            for hit in returns:
                start = opening + hit.end()
                first = self.split((start, self.statement_end(start)), ",")[0]
                if not self.safe(first, depth + 1):
                    return False
            return bool(returns)
        finally:
            self.busy.discard(key)

    # --- the checks --------------------------------------------------------------------------

    def sql_built_safely(self, line: int) -> bool:
        m = self.masked
        start = self.line(line)
        end = self.statement_end(start)
        left = LEFT_SIDE.match(m, start, end)
        start = left.end() if left else start
        a, b = self.trim(self.split((start, end), ";")[0])
        if b > a and m[b - 1] == "{":
            b -= 1
        if self.safe((a, b)):
            return True
        # db.Query("..." + x, args...): the query text is the first argument (after a context).
        call = CALL.match(m, a, b)
        if not call or self.closes(call.end() - 1) != b - 1:
            return False
        method = QUERY_CALL.match(call.group(1).rsplit(".", 1)[-1])
        if not method:
            return False
        args = self.split((call.end(), b - 1), ",")
        text = 1 if method.group(1) else 0
        return len(args) > text and self.safe(args[text])

    def behind_option(self, line: int) -> bool:
        """Inside an `if` whose condition reads one of the app's own opt-in settings."""
        m = self.masked
        pos = self.line(line)
        open_at: list[int] = []
        for i in range(self.function(pos)[0], pos):
            if m[i] == "{":
                open_at.append(i)
            elif m[i] == "}" and open_at:
                open_at.pop()
        for brace in open_at:
            header = m[m.rfind("\n", 0, brace) + 1 : brace]
            cond = re.match(r"\s*(?:\}\s*else\s+)?if\s+(.*)", header)
            if cond and any(OPT_IN.search(n) for n in re.findall(r"[A-Za-z_]\w*", cond.group(1))):
                return True
        return False


def _go(src: GoFile, hit: Hit) -> Hit | None:
    if hit.rule in SQL_BUILT:
        return None if src.sql_built_safely(hit.line) else hit
    if hit.rule in WEAK_CRYPTO:
        if NTLM.search(hit.file) or NTLM.search(src.text):
            return None  # the NTLM protocol fixes these
        row = src.masked[src.line(hit.line) : src.statement_end(src.line(hit.line))]
        return None if hit.rule == "G401" and "hmac.New(" in row else hit
    if hit.rule == "G402" and src.behind_option(hit.line):
        return Hit(hit.tool, "G402-option", hit.file, hit.line, hit.severity, hit.confidence)
    return hit


def refine_go(root: Path, hits: list[Hit]) -> list[Hit]:
    files: dict[str, GoFile | None] = {}
    out: list[Hit] = []
    for hit in hits:
        if hit.file not in files:
            try:
                files[hit.file] = GoFile((root / hit.file).read_text(encoding="utf-8"))
            except (OSError, UnicodeError):
                files[hit.file] = None
        src = files[hit.file]
        try:
            kept = hit if src is None or not hit.line else _go(src, hit)
        except (IndexError, RecursionError, re.error):
            kept = hit  # couldn't follow it: what gosec said stands
        if kept is not None:
            out.append(kept)
    return out
