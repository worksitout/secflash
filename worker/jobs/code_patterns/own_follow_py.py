"""The Python-only parts of following request data in one file: a name that only gets a fixed
value where it was empty (`if not x: x = ""`) or in one `case` of several still holds what it
was given before, and a value stored in a dict or a list (`d["k"] = x`, `items.append(x)`) is
found again when that entry is read; `d["other"]` is another entry. Also a function's
parameter that a call in the same file fills with request data, and the function a place is
in. Uses: re, .own_text, .own_follow (Source, for its readers).
Used by: worker.jobs.code_patterns.own_follow.
"""

import re
from typing import TYPE_CHECKING

from worker.jobs.code_patterns.own_text import close_of, split_top

if TYPE_CHECKING:
    from worker.jobs.code_patterns.own_follow import Source

MAX_CALLERS = 5  # calls of a function in its own file that are read for what they pass in
_DEF = re.compile(r"(?m)^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(")

# What own_follow's pattern for a Python assignment also takes as one: an entry stored in a
# dict or a list, or a value added to a list or a set. It counts as added to, not as replaced.
STORED = r"\[[^\]\n]*\]\s*=(?!=)|\.\s*(?:append|add|extend|appendleft)\s*\("

# A branch that says nothing about what the value holds: it was empty, or one case of a match.
# (`if x not in ALLOWED:` is a check; what it sets instead is the app's own.)
_EMPTY = r"not\s+{n}|{n}\s+is\s+None|{n}\s*==\s*(?:None|''|\"\")|len\s*\(\s*{n}\s*\)\s*==\s*0"
_FIXED = re.compile(
    r"\s*(?:[bBrRuU]{0,2}(['\"])[^'\"\n]*\1|-?\d[\w.]*|None|True|False|\[\s*\]|\{\s*\}|\(\s*\))\s*"
)
_KEY = re.compile(r"\s*\[\s*(['\"])([^'\"\n]*)\1\s*\]")


def _indent(line: str) -> int:
    wide = line.expandtabs(4)
    return len(wide) - len(wide.lstrip())


def fallback(bare: str, name: str, start: int, value_a: int, value_b: int, used_at: int) -> bool:
    """Whether the assignment at start only gives the name a fixed value where it was empty
    (`if not x:` / `x = ""`) or in one `case` of several, in a branch that is over before the
    name is used: on the other path the name keeps its earlier value."""
    if not _FIXED.fullmatch(bare, value_a, value_b):
        return False
    line_a = bare.rfind("\n", 0, start) + 1
    line_b = bare.find("\n", line_a)
    depth = _indent(bare[line_a : line_b if line_b >= 0 else len(bare)])
    after = bare[value_b:used_at].split("\n")[1:]
    if not any(line.strip() and _indent(line) < depth for line in after):
        return False  # the name is used in the same block: the fixed value is what it holds
    empty = _EMPTY.format(n=re.escape(name))
    head = re.compile(rf"\s*(?:(?:if|elif)\s+(?:{empty})|case\b[^\n]*)\s*:\s*")
    end = line_a - 1
    while end > 0:
        begin = bare.rfind("\n", 0, end) + 1
        above = bare[begin:end]
        if above.strip() and _indent(above) < depth:
            return bool(head.fullmatch(above))
        end = begin - 1
    return False


def enclosing_def(bare: str, at: int, floor: int) -> tuple[str, list[str], int] | None:
    """(name, parameters, where its brackets close) of the function a place is in, looked for
    from the place back to floor."""
    line_start = bare.rfind("\n", 0, at) + 1
    here = bare[line_start:at] + bare[at : at + 1]
    indent = _indent(here)
    for d in reversed(list(_DEF.finditer(bare, floor, at))):
        if _indent(d.group(1)) >= indent:
            continue
        close = close_of(bare, d.end() - 1)
        if close < 0 or close > at:
            return None
        names = [
            m.group(1)
            for a, b in split_top(bare, d.end(), close)
            if (m := re.match(r"\s*\*{0,2}([A-Za-z_]\w*)", bare[a:b]))
        ]
        return d.group(2), names, close
    return None


def passed_in(
    src: "Source",
    name: str,
    at: int,
    clean: re.Pattern[str] | None,
    sources: re.Pattern[str] | None,
    depth: int,
) -> int:
    """A function's parameter: the line request data comes in on when a call of the function
    in this same file passes some in that place."""
    inside = src.enclosing_def(at)
    if inside is None or name not in inside[1]:
        return 0
    func, names, _ = inside
    if names[:1] and names[0] in ("self", "cls"):
        names = names[1:]
        rx = re.compile(rf"(?<![\w.])(?:self\s*\.\s*)?{re.escape(func)}\s*\(")
    else:
        rx = re.compile(rf"(?<![\w.]){re.escape(func)}\s*\(")
    if name not in names:
        return 0  # the name is self or cls itself: never filled from a call's arguments
    index = names.index(name)
    keyword = re.compile(rf"\s*{re.escape(name)}\s*=(?!=)\s*")
    callers = 0
    for call in src.calls(rx):
        if re.search(r"def\s+$", src.bare[max(0, call.start - 12) : call.start]):
            continue
        callers += 1
        if callers > MAX_CALLERS:
            break
        spans = list(call.args[index : index + 1])
        spans += [(k.end(), b) for a, b in call.args if (k := keyword.match(src.bare, a, b))]
        for a, b in spans:
            if origin := src.dirty(a, b, clean, sources, depth + 1):
                return origin
    return 0


def other_entry(clean: str, name: str, read_at: int, stored_at: int) -> bool:
    """Whether a read of name["a"] and a store to name["b"] name two different entries."""
    read = _KEY.match(clean, read_at + len(name))
    at = clean.find(name, stored_at)
    stored = _KEY.match(clean, at + len(name)) if at >= 0 else None
    return bool(read and stored and read.group(2) != stored.group(2))
