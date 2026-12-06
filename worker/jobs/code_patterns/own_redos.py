r"""SecFlash's own line rules for a regex that request data can hold up (ReDoS) in Python and Ruby
(JavaScript has the ESLint check, slow-regex.mjs). A regex written in the code is read into a
small tree; a repeated group that holds another unbounded repeat is flagged when request data is
matched against it. own-*-redos: the inner repeat can run straight on into what follows it or
into the group's next round (([-.\w]*[0-9a-z])*, (\w+\s?)+), so one text splits in many ways.
own-*-redos-nested (info): repeats nested with a fixed character between them (([a-z0-9-]+\.)+),
slow on some engines and inputs. Written from how backtracking regex engines work; none of it
comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found).
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source

# --- reading a regex --------------------------------------------------------------------------

_ALPHABET = frozenset(range(128)) | {256}  # ASCII, and 256 standing for any other character
_DIGIT = frozenset(range(48, 58))
_WORD = _DIGIT | frozenset(range(65, 91)) | frozenset(range(97, 123)) | {95, 256}
_SPACE = frozenset((9, 10, 11, 12, 13, 32))
_CLASSES = {
    "d": _DIGIT,
    "w": _WORD,
    "s": _SPACE,
    "D": _ALPHABET - _DIGIT,
    "W": (_ALPHABET - _WORD) | {256},
    "S": _ALPHABET - _SPACE,
}
_ZERO_WIDTH = set("bBAZzG")
MAX_PATTERN = 2000


class Unreadable(Exception):
    """A regex this reader does not follow: no finding is made from it."""


@dataclass
class Item:
    """One piece of a sequence: a set of characters or a group, repeated low to high times
    (high None: no upper bound)."""

    chars: frozenset[int] | None
    alts: list[list["Item"]] | None
    low: int = 1
    high: int | None = 1


def _escape(p: str, i: int) -> tuple[frozenset[int] | None, int]:
    """The characters an escape at p[i] (after the backslash) stands for; None: zero width."""
    if i >= len(p):
        raise Unreadable
    c = p[i]
    if c in _CLASSES:
        return _CLASSES[c], i + 1
    if c in _ZERO_WIDTH:
        return None, i + 1
    if c.isdigit():
        return _ALPHABET, i + 1  # a back-reference: anything
    if c in "xu":
        return frozenset({256}), i + 1 + (2 if c == "x" else 4)
    return frozenset({ord(c) if ord(c) < 128 else 256}), i + 1


def _class(p: str, i: int) -> tuple[frozenset[int], int]:
    """A [...] set starting after its [; returns the set and the index after its ]."""
    negate = i < len(p) and p[i] == "^"
    i += negate
    out: set[int] = set()
    first = True
    while i < len(p) and (p[i] != "]" or first):
        first = False
        if p[i] == "\\":
            got, i = _escape(p, i + 1)
            out |= got or set()
            continue
        if p[i] == "[":  # a POSIX class ([:alpha:]) or a Ruby nested set: anything
            out |= _ALPHABET
            i = p.find("]", i) + 1 or len(p)
            continue
        a = ord(p[i]) if ord(p[i]) < 128 else 256
        if i + 2 < len(p) and p[i + 1] == "-" and p[i + 2] != "]":
            b = ord(p[i + 2]) if ord(p[i + 2]) < 128 else 256
            out |= set(range(a, b + 1)) if b < 256 else {256}
            i += 3
            continue
        out.add(a)
        i += 1
    if i >= len(p):
        raise Unreadable
    chars = frozenset(out)
    return ((_ALPHABET - chars) | {256} if negate else chars), i + 1


def _quantifier(p: str, i: int) -> tuple[int, int | None, int]:
    if i < len(p) and p[i] in "*+?":
        low, high = {"*": (0, None), "+": (1, None), "?": (0, 1)}[p[i]]
        i += 1
    elif i < len(p) and (m := re.match(r"\{(\d*)(,?)(\d*)\}", p[i:])):
        low = int(m.group(1) or 0)
        high = int(m.group(3)) if m.group(3) else (None if m.group(2) else low)
        i += m.end()
    else:
        return 1, 1, i
    if i < len(p) and p[i] in "?+":  # lazy or possessive: the same places, read the same
        i += 1
    return low, high, i


def _alts(p: str, i: int, depth: int = 0) -> tuple[list[list[Item]], int]:
    if depth > 30:
        raise Unreadable
    alts: list[list[Item]] = [[]]
    while i < len(p):
        c = p[i]
        if c == ")":
            return alts, i
        if c == "|":
            alts.append([])
            i += 1
            continue
        item: Item | None
        if c == "(":
            i += 1
            look = re.match(r"\?(?:<?[=!])", p[i:])
            if look:  # a lookaround matches nothing itself
                _, i = _alts(p, i + look.end(), depth + 1)
                item = None
            else:
                head = re.match(r"\?(?:P?<[A-Za-z_]\w*>|'[A-Za-z_]\w*'|[:>]|[imsxu-]+:)?", p[i:])
                if head and head.group(0) == "?":
                    raise Unreadable  # a flag group or a condition
                sub, i = _alts(p, i + (head.end() if head else 0), depth + 1)
                item = Item(None, sub)
            if i >= len(p):
                raise Unreadable
            i += 1
        elif c == "[":
            chars, i = _class(p, i + 1)
            item = Item(chars, None)
        elif c == "\\":
            esc, i = _escape(p, i + 1)
            item = Item(esc, None) if esc is not None else None
        elif c in "^$":
            i += 1
            item = None
        elif c == ".":
            i += 1
            item = Item(_ALPHABET - {10}, None)
        else:
            i += 1
            item = Item(frozenset({ord(c) if ord(c) < 128 else 256}), None)
        low, high, i = _quantifier(p, i)
        if item is not None:
            item.low, item.high = low, high
            alts[-1].append(item)
    return alts, i


def parse(pattern: str) -> list[list[Item]]:
    if len(pattern) > MAX_PATTERN:
        raise Unreadable
    alts, i = _alts(pattern, 0)
    if i != len(pattern):
        raise Unreadable
    return alts


def _nullable(seq: list[Item]) -> bool:
    return all(_item_nullable(x) for x in seq)


def _item_nullable(x: Item) -> bool:
    return x.low == 0 or (x.alts is not None and any(_nullable(a) for a in x.alts))


def _first(seq: list[Item]) -> frozenset[int]:
    out: frozenset[int] = frozenset()
    for x in seq:
        out |= _item_first(x)
        if not _item_nullable(x):
            break
    return out


def _item_first(x: Item) -> frozenset[int]:
    if x.chars is not None:
        return x.chars
    out: frozenset[int] = frozenset()
    for a in x.alts or ():
        out |= _first(a)
    return out


def _unbounded_inside(alts: list[list[Item]]) -> bool:
    return any(x.high is None or (x.alts and _unbounded_inside(x.alts)) for a in alts for x in a)


AMBIGUOUS, NESTED = "ambiguous", "nested"


def _judge(alts: list[list[Item]]) -> str | None:
    """AMBIGUOUS, NESTED or None for the worst repeated group in the tree."""
    worst: str | None = None
    for seq in alts:
        for x in seq:
            if x.alts is None:
                continue
            if x.high is None and _unbounded_inside(x.alts):
                worst = NESTED
                start = _item_first(x)
                for body in x.alts:
                    for k, inner in enumerate(body):
                        if inner.high is None:
                            rest = body[k + 1 :]
                            follow = _first(rest) | (start if _nullable(rest) else frozenset())
                            if _item_first(inner) & follow:
                                return AMBIGUOUS
            inner_worst = _judge(x.alts)
            if inner_worst == AMBIGUOUS:
                return AMBIGUOUS
            worst = worst or inner_worst
    return worst


def judge(pattern: str) -> str | None:
    """AMBIGUOUS when a repeated group holds an unbounded repeat that can run on into what
    follows it, NESTED when unbounded repeats are only nested, None when the regex is linear
    or can't be read."""
    try:
        return _judge(parse(pattern))
    except (Unreadable, ValueError, IndexError, RecursionError):
        return None


def _rule(lang: str, verdict: str) -> str:
    return f"own-{lang}-redos" + ("" if verdict == AMBIGUOUS else "-nested")


# --- Python: re.search(r"...", text), and a compiled pattern's .match(text) --------------------

_PY_LITERAL = re.compile(
    r"\s*(?P<p>[rRbBuU]{0,2})(?P<q>'''|\"\"\"|'|\")(?P<body>.*?)(?P=q)\s*,?\s*", re.S
)
_PY_METHODS = r"search|match|fullmatch|findall|finditer|sub|subn|split"
_PY_DIRECT = re.compile(rf"(?<![\w.])re\s*\.\s*(?:{_PY_METHODS})\s*\(")
_PY_COMPILED = re.compile(r"(?m)^[ \t]*([A-Za-z_]\w*)\s*=\s*re\s*\.\s*compile\s*\(")
_FUNC = re.compile(r"\.\s*(\w+)\s*\($")
_SUBS = ("sub", "subn")  # the text comes after the replacement


def _py_pattern(src: Source, a: int, b: int) -> str | None:
    m = _PY_LITERAL.fullmatch(src.clean[a:b])
    if m is None or "f" in m.group("p").lower():
        return None
    body = m.group("body")
    return body if "r" in m.group("p").lower() else body.replace("\\\\", "\\")


def _func(src: Source, start: int, open_: int) -> str:
    m = _FUNC.search(src.bare[start : open_ + 1])
    return m.group(1) if m else ""


def _py_redos(src: Source) -> Iterator[Found]:
    for call in src.calls(_PY_DIRECT):
        at = 2 if _func(src, call.start, call.open) in _SUBS else 1
        pattern = _py_pattern(src, *call.args[0]) if len(call.args) > at else None
        verdict = judge(pattern) if pattern else None
        if verdict and (origin := src.dirty(*call.args[at])):
            yield src.found(_rule("py", verdict), call.start, origin)
    for call in src.calls(_PY_COMPILED):
        name = re.match(r"\s*([A-Za-z_]\w*)", src.bare[call.start : call.open])
        pattern = _py_pattern(src, *call.args[0]) if call.args and name else None
        verdict = judge(pattern) if pattern else None
        if not verdict or name is None:
            continue
        use = re.compile(rf"(?<![\w.]){re.escape(name.group(1))}\s*\.\s*(?:{_PY_METHODS})\s*\(")
        for used in src.calls(use):
            at = 1 if _func(src, used.start, used.open) in _SUBS else 0
            if len(used.args) > at and (origin := src.dirty(*used.args[at])):
                yield src.found(_rule("py", verdict), used.start, origin)


# --- Ruby: text =~ /.../, a name given a regex, .match and .scan ------------------------------

_RB_GIVEN = re.compile(
    r"(?m)^[ \t]*(?P<name>@{0,2}[A-Za-z_]\w*)\s*=\s*(?=/|%r\{|Regexp\.new\s*\(\s*['\"])"
)
_RB_SLASHED = r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n])+/[imxo]*"
_RB_OPERAND = _RB_SLASHED + r"|[\w@.:\[\]'\"]+"
_RB_MATCH = re.compile(
    rf"(?P<l>{_RB_OPERAND})\s*=~\s*(?P<r>{_RB_OPERAND})"
    rf"|(?P<recv>{_RB_OPERAND})\s*\.\s*(?:match\??|scan|=~)\s*\(\s*(?P<arg>[^()\n]+?)\s*\)"
)


def _rb_literal(text: str) -> str | None:
    """The pattern of a Ruby regex written as /.../, %r{...} or Regexp.new("...")."""
    text = text.strip()
    if re.fullmatch(_RB_SLASHED, text):
        return text[1 : text.rindex("/")]
    if m := re.match(r"%r\{(.*)\}[imxo]*", text):
        return m.group(1)
    if m := re.match(r"Regexp\.new\s*\(\s*(['\"])(.*?)\1", text):
        return m.group(2)
    return None


def _rb_given(src: Source) -> dict[str, str]:
    """The regexes this file gives a name, by name."""
    out = {}
    for m in _RB_GIVEN.finditer(src.clean):
        end = src.clean.find("\n", m.end())
        rest = src.clean[m.end() : end if end >= 0 else len(src.clean)]
        if m.group("name") in out:
            continue
        body = _rb_literal(re.split(r"\s+(?:if|unless)\b", rest)[0])
        if body is not None:
            out[m.group("name")] = body
    return out


def _rb_redos(src: Source) -> Iterator[Found]:
    given = _rb_given(src)

    def pattern_of(text: str) -> str | None:
        text = text.strip()
        return given.get(text) if text in given else _rb_literal(text)

    for m in _RB_MATCH.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        pairs = (("l", "r"), ("r", "l")) if m.group("l") else (("recv", "arg"), ("arg", "recv"))
        for rx_side, text_side in pairs:
            pattern = pattern_of(m.group(rx_side))
            verdict = judge(pattern) if pattern else None
            if verdict and (origin := src.dirty(m.start(text_side), m.end(text_side))):
                yield src.found(_rule("rb", verdict), m.start(), origin)
                break


MODULE = Module(
    checks={"python": (_py_redos,), "ruby": (_rb_redos,)},
    words={
        "python": r"\bre\s*\.\s*(?:compile|search|match|fullmatch|findall|finditer|sub|split)",
        "ruby": r"=~|\.match\??\s*\(|\.scan\s*\(",
    },
)
