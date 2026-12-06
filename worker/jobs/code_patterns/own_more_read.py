"""Small readers the Dart, Scala and Lua line rules share: the heads of the { } blocks around a
place, the values a piece of text pastes in ($name, ${...}, + name, .. name), the value a name
was given above, and whether a pasted value is plainly a number or one of the app's own names.
Text is only read, never run.
Uses: re, .own_follow (Source), .own_text (close_of, split_top).
Used by: worker.jobs.code_patterns.own_dart, .own_scala, .own_lua.
"""

import re

from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import close_of, split_top

MAX_BACK = 8000  # characters looked back for the blocks around a place
MAX_BLOCKS = 12
MAX_DEPTH = 3  # names followed back to the text they were given

_HOLE = re.compile(r"\$\{(?P<expr>[^{}]*(?:\{[^{}]*\}[^{}]*)*)\}|\$(?P<name>[A-Za-z_]\w*)")
_IDENT = re.compile(r"[A-Za-z_]\w*")
# A pasted value that is the app's own: a table or column name, a list of ? marks, a count.
_OWN_PART = re.compile(
    r"(?i)(?:^|[._])(?:\w*table\w*|\w*column\w*|cols?|fields?|placeholders?|marks|qs"
    r"|questions|limit|offset|page|page_?size|size|count|len)$|\.length$|\bjoin\s*\(|\?"
)
_NUMBER_TYPE = r"(?:int|double|num|bool|Int|Long|Double|Float|Short|Boolean|BigDecimal|BigInt)"


def blocks(src: Source, at: int) -> list[str]:
    """The text that opens each { } block around an offset, innermost first."""
    floor = max(0, at - MAX_BACK)
    out: list[str] = []
    depth = 0
    for i in range(at - 1, floor - 1, -1):
        ch = src.bare[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth:
                depth -= 1
                continue
            head = max(src.bare.rfind(";", floor, i), src.bare.rfind("}", floor, i))
            head = max(head, src.bare.rfind("\n", floor, max(floor, i - 200)))
            out.append(src.clean[head + 1 : i].strip())
            if len(out) >= MAX_BLOCKS:
                break
    return out


def holes(src: Source, a: int, b: int) -> list[str]:
    """What a string in bare[a:b] pastes in with $name or ${...}: the expressions, as code."""
    return [m.group("expr") or m.group("name") for m in _HOLE.finditer(src.bare, a, b)]


def given(src: Source, name: str, at: int) -> tuple[int, int] | None:
    """The span of the value the name was last given above the offset in this file
    (final x = ...; val x = ...; local x = ...; x = ...), up to the end of its line or ;."""
    rx = re.compile(
        rf"(?<![\w.$])(?:(?:final|var|const|val|lazy\s+val|local)\s+)?(?:[\w<>?,\[\]]+\s+)?"
        rf"{re.escape(name)}\s*(?::\s*[\w<>?,\[\] ]+)?=(?![=>])\s*"
    )
    last = None
    for m in rx.finditer(src.bare, max(0, at - 20000), at):
        last = m
    if last is None:
        return None
    end = last.end()
    if src.bare.startswith(("'''", '"""'), end):  # a triple-quoted text runs over lines
        close = src.bare.find(src.bare[end : end + 3], end + 3)
        if close > 0:
            return end, close + 3
    stop = len(src.bare)
    for ch in (";", "\n"):
        pos = src.bare.find(ch, end)
        if pos >= 0:
            stop = min(stop, pos)
    return last.end(), stop


def plain_number(src: Source, name: str) -> bool:
    """Whether the name is declared as a number in this file, or given a parsed number."""
    n = re.escape(name)
    declared = re.search(rf"\b{_NUMBER_TYPE}\??\s+{n}\b|\b{n}\s*:\s*{_NUMBER_TYPE}\b", src.bare)
    parsed = re.search(
        rf"\b{n}\s*=\s*(?:(?:int|double|num)\s*\.\s*(?:try)?[Pp]arse\b|tonumber\s*\(|math\."
        rf"|[\w.()]+\s*\.\s*to(?:Int|Long|Double)(?:Option)?\b|\d+\s*[;\n])",
        src.bare,
    )
    return bool(declared or parsed)


def own_part(src: Source, expr: str) -> bool:
    """Whether a pasted expression is plainly the app's own part of the text: a table or column
    name, a list of ? marks, a count, a number, a constant written in capitals."""
    expr = expr.strip()
    if _OWN_PART.search(expr) or re.fullmatch(r"[A-Z][A-Z0-9_]*|\d+", expr):
        return True
    if _IDENT.fullmatch(expr):
        return plain_number(src, expr)
    # Sums of such parts: ${page * size}.
    parts = [p for p in re.split(r"[\s*+\-/%()]+", expr) if p]
    return bool(parts) and len(parts) > 1 and all(own_part(src, p) for p in parts)


def items(src: Source, a: int, b: int) -> list[tuple[int, int]]:
    """The elements of a list literal at [a, b) ([...], List(...), Seq(...), {...} in Lua), or
    the span itself when it is something else."""
    code = src.bare[a:b]
    m = re.match(r"\s*(?:const\s+)?(?:<[\w<>?, ]*>\s*)?(?:(?:Seq|List|Array)\s*)?([\[({])", code)
    if m is None:
        return [(a, b)]
    start = a + m.start(1)
    end = close_of(src.bare, start)
    if end < 0 or src.bare[end + 1 : b].strip():
        return [(a, b)]
    return split_top(src.bare, start + 1, end)


def pasted(src: Source, a: int, b: int, depth: int = 0) -> bool:
    """Whether the text at [a, b) pastes a value in that is not plainly the app's own: a hole in a
    string, a + or .. joining a string with a name or call, or a name given such text above."""
    if any(not own_part(src, h) for h in holes(src, a, b)):
        return True
    code = src.bare[a:b]
    quoted = re.search(r"['\"]", code)
    for m in re.finditer(r"(?:\+|\.\.)\s*(?P<v>[A-Za-z_][\w.]*(?:\([^()]*\))?)", code):
        if quoted and not own_part(src, m.group("v")):
            return True
    for m in re.finditer(r"(?P<v>[A-Za-z_][\w.]*)\s*(?:\+|\.\.)\s*['\"]", code):
        if not own_part(src, m.group("v")):
            return True
    name = code.strip()
    if depth < MAX_DEPTH and _IDENT.fullmatch(name):
        span = given(src, name, a)
        if span is not None:
            return pasted(src, *span, depth=depth + 1)
    return False
