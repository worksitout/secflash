"""Dynamic SQL inside a PL/pgSQL function body, read as text: an EXECUTE whose command text takes
one of the function's own text parameters as it is, joined with || or dropped into format() at a
%s. Left alone: %I and %L, quote_ident / quote_literal / quote_nullable, values passed with USING,
parameters of a type that can't carry SQL (numbers, uuid, dates, regclass), a parameter wrapped in
any other call, and one the body tests against a pattern or a list first.
PostgreSQL: https://www.postgresql.org/docs/current/plpgsql-statements.html (Executing Dynamic
Commands) and https://www.postgresql.org/docs/current/functions-string.html (format).
Uses: re, worker.jobs.code_rules.sqlwords. Used by: worker.jobs.code_rules.sqlfunctions.
"""

import re

from worker.jobs.code_rules.sqlwords import group_end, mask, no_comments, top_split

_TEXT_TYPE = re.compile(
    r"(?i)^(text|varchar|character\s+varying|char|character|bpchar|name|citext|json|jsonb)"
    r"(\s*\(\s*\d+\s*\))?(\s*\[\s*\])?$"
)
_MODE = {"in", "inout", "variadic"}
_EXECUTE = re.compile(r"(?i)(?<![\w.])execute\b(?!\s+(?:procedure|function|on)\b)")
_ASSIGN = re.compile(r"(?i)(?<![\w.$:])([a-z_]\w*)\s*:=")
_STOP = re.compile(r"(?i)\b(using|into)\b")
_FORMAT = re.compile(r"(?i)(?<!\w)format\s*\(")
_SPEC = re.compile(r"%(?:(\d+)\$)?-?(?:\d+|\*(?:\d+\$)?)?([sIL%])")
_PLAIN = re.compile(r'(?is)^"?([a-z_][\w$]*)"?(\s*::\s*(text|varchar|character\s+varying))?$')
_ONLY_TEXT = re.compile(r"^[\sEe']*$")
# The body compares the parameter with a pattern or a fixed list before using it.
_TESTED = r"(?i)(?<![\w.]){name}\s*(!~|~|(not\s+)?in\s*\(|(not\s+)?similar\s+to|=\s*any|<>\s*all)"


def text_params(args: str) -> list[str]:
    """The names of the arguments that hold text, from a CREATE FUNCTION argument list."""
    masked, _ = mask(args)
    out = []
    for a, b in top_split(masked, ","):
        item = re.split(r"(?i)\bdefault\b|=", masked[a:b])[0].split()
        if item and item[0].lower() == "out":
            continue
        if item and item[0].lower() in _MODE:
            item = item[1:]
        if len(item) >= 2 and _TEXT_TYPE.match(" ".join(item[1:])):
            out.append(item[0].strip('"').lower())
    return out


def _plain(expr: str, names: dict[str, str]) -> str:
    """The parameter behind `expr` when it is nothing but one of `names`, else ""."""
    expr = expr.strip()
    while expr.startswith("(") and group_end(expr, 0) == len(expr):
        expr = expr[1:-1].strip()
    m = _PLAIN.match(expr)
    return names.get(m.group(1).lower(), "") if m else ""


def _in_format(text: str, masked: str, names: dict[str, str]) -> str:
    args = [(a, b) for a, b in top_split(masked, ",")]
    if not args or not _ONLY_TEXT.match(masked[args[0][0] : args[0][1]]):
        return ""  # the pattern itself is built: can't tell which piece lands where
    nxt = 1
    for pos, kind in _SPEC.findall(text[args[0][0] : args[0][1]]):
        if kind == "%":
            continue
        at = int(pos) if pos else nxt
        nxt = at + 1
        if kind == "s" and at < len(args):
            a, b = args[at]
            found = _unsafe(text[a:b], masked[a:b], names)
            if found:
                return found
    return ""


def _unsafe(text: str, masked: str, names: dict[str, str]) -> str:
    """The parameter that lands in this command text as it is, else ""."""
    while m := _FORMAT.search(masked):
        end = group_end(masked, m.end() - 1)
        found = _in_format(text[m.end() : end - 1], masked[m.end() : end - 1], names)
        if found:
            return found
        gap = "''" + " " * (end - m.start() - 2)
        text = text[: m.start()] + gap + text[end:]
        masked = masked[: m.start()] + gap + masked[end:]
    stripped = masked.strip()
    if stripped.startswith("(") and group_end(stripped, 0) == len(stripped):
        lead = len(masked) - len(masked.lstrip()) + 1
        return _unsafe(text[lead : lead + len(stripped) - 2], stripped[1:-1], names)
    for a, b in top_split(masked, "||"):
        found = _plain(text[a:b], names)
        if found:
            return found
    return ""


def joined(body: str, params: list[str]) -> tuple[list[tuple[int, str]], bool]:
    """((line inside the body counted from 0, parameter) for each EXECUTE that takes a text
    parameter as it is, whether the body runs any dynamic command at all)."""
    text = no_comments(body)
    masked, _ = mask(text)
    names = {p: p for p in params if not re.search(_TESTED.format(name=re.escape(p)), masked)}
    out: list[tuple[int, str]] = []
    if not names:
        return out, bool(_EXECUTE.search(masked))
    for m in _ASSIGN.finditer(masked):
        end = masked.find(";", m.end())
        end = len(masked) if end < 0 else end
        found = _unsafe(text[m.end() : end], masked[m.end() : end], names)
        if found:  # a variable that holds such a text carries the parameter with it
            names.setdefault(m.group(1).lower(), found)
    runs = False
    for m in _EXECUTE.finditer(masked):
        runs = True
        end = masked.find(";", m.end())
        end = len(masked) if end < 0 else end
        depth = 0
        for k in range(m.end(), end):
            depth += (masked[k] == "(") - (masked[k] == ")")
            if depth == 0 and _STOP.match(masked, k):
                end = k
                break
        found = _unsafe(text[m.end() : end], masked[m.end() : end], names)
        if found:
            out.append((masked.count("\n", 0, m.start()), found))
    return out, runs
