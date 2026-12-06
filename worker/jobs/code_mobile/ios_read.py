"""Readers the iOS rules share, over Swift and Objective-C read as text: the lines a release
build leaves out (`#if DEBUG`), a Swift call's arguments by label, the parts of an Objective-C
message `[receiver key:value]`, and the body of the function around a place.
Uses: re, worker.jobs.code_patterns (own_follow.Source, own_text). Used by:
worker.jobs.code_mobile (ios_code, ios_rules, ios_web).
"""

import re
from collections.abc import Callable, Iterator

from core.findings import Severity
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import close_of

Hit = tuple[str, int, str, Severity]  # kind, offset, what was found, severity
# One printf-style format specifier (%@, %d, %{public}@), not "%%".
SPEC = re.compile(r"%(?!%)[-+ #0-9.]*(?:\{[^}]*\})?[a-zA-Z@]")
Rule = Callable[[Source], Iterator[Hit]]
_END = r"\s*\)?\s*(?://[^\n]*)?$"
_DEBUG_IF = re.compile(rf"\s*#\s*(?:if\s+(?:defined\s*\(\s*)?DEBUG\b{_END}|ifdef\s+DEBUG\b)")
_RELEASE_IF = re.compile(rf"\s*#\s*(?:if\s+!\s*(?:defined\s*\(\s*)?DEBUG\b{_END}|ifndef\s+DEBUG\b)")
_ANY_IF = re.compile(r"\s*#\s*if")
_ELSE = re.compile(r"\s*#\s*(?:else|elif|elseif)\b")
_ENDIF = re.compile(r"\s*#\s*endif\b")
_KEYWORD = re.compile(r"(?<![\w:])([A-Za-z_]\w*)\s*:(?!:)")


def without_debug(text: str) -> str:
    """The text with the lines a release build leaves out (`#if DEBUG` up to its `#else` or
    `#endif`, the `#else` of `#if !DEBUG`) blanked. Same length, line for line."""
    out: list[str] = []
    stack: list[list[bool]] = []  # per open #if: [is about DEBUG, its lines are debug only]
    for line in text.splitlines(keepends=True):
        debug_if, release_if = _DEBUG_IF.match(line), _RELEASE_IF.match(line)
        if debug_if or release_if:
            stack.append([True, bool(debug_if)])
        elif _ANY_IF.match(line):
            stack.append([False, False])
        elif _ELSE.match(line) and stack:
            if stack[-1][0]:
                stack[-1][1] = not stack[-1][1]
        elif _ENDIF.match(line) and stack:
            stack.pop()
            out.append(line)
            continue
        hidden = any(debug for _, debug in stack)
        out.append(re.sub(r"[^\n]", " ", line) if hidden else line)
    return "".join(out)


def labeled(src: Source, args: tuple[tuple[int, int], ...]) -> dict[str, tuple[int, int]]:
    """A Swift call's arguments by label ("forKey"), unlabeled ones by position ("0", "1")."""
    out: dict[str, tuple[int, int]] = {}
    for i, (a, b) in enumerate(args):
        m = re.match(r"\s*([A-Za-z_]\w*)\s*:(?!:)", src.bare[a:b])
        if m:
            out[m.group(1)] = (a + m.end(), b)
        else:
            out[str(i)] = (a, b)
    return out


def message(src: Source, at: int) -> tuple[int, int] | None:
    """The square brackets of the Objective-C message around an offset, or None."""
    depth = 0
    for i in range(at, max(-1, at - 2000), -1):
        ch = src.bare[i]
        if ch == "]":
            depth += 1
        elif ch == "[":
            if depth == 0:
                end = close_of(src.bare, i)
                return (i, end) if end > at else None
            depth -= 1
        elif ch == ";" and depth == 0:
            return None
    return None


def parts(src: Source, span: tuple[int, int]) -> tuple[str, dict[str, tuple[int, int]]]:
    """(receiver code, {keyword: span of its argument}) of a message `[receiver kw:arg kw2:arg]`."""
    a, b = span[0] + 1, span[1]
    keys: list[tuple[str, int, int]] = []
    depth = 0
    i = a
    while i < b:
        ch = src.bare[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif (
            depth == 0
            and (m := _KEYWORD.match(src.bare, i))
            and m.end() <= b
            and (keys or src.bare[a:i].strip())  # the first keyword comes after a receiver
        ):
            keys.append((m.group(1), i, m.end()))
            i = m.end()
            continue
        i += 1
    if not keys:
        return src.bare[a:b].strip(), {}
    args = {}
    for n, (kw, _, value) in enumerate(keys):
        end = keys[n + 1][1] if n + 1 < len(keys) else b
        args[kw] = (value, end)
    return src.bare[a : keys[0][1]].strip(), args


def body(src: Source, header: re.Pattern[str], at: int, reach: int = 400) -> tuple[int, int]:
    """The braces of the innermost function (or block) whose header matches around an offset;
    the 30 lines above the offset when none does."""
    floor = src.lines.span(src.line(at) - reach, src.line(at))[0]
    best: tuple[int, int] | None = None
    for m in header.finditer(src.bare, floor, at):
        brace = src.bare.find("{", m.end() - 1, at + 1)
        end = close_of(src.bare, brace, 200_000) if brace >= 0 else -1
        if brace >= 0 and end > at:
            best = (brace, end)
    return best or src.lines.span(src.line(at) - 30, src.line(at))


_CAST = r"(?:\(\s*(?:const\s+)?\w+\s*\*+\s*\)\s*)?"  # (const void *)
_PLAIN = re.compile(rf"\s*{_CAST}&?\s*([A-Za-z_]\w*)\s*!?\s*")
_UNWRAP = re.compile(
    rf"\s*{_CAST}\[\s*([A-Za-z_]\w*)\s+(?:UTF8String|bytes|mutableBytes)\s*\]\s*"
    rf"|\s*{_CAST}\(?\s*([A-Za-z_]\w*)(?:\s+as\s+NSString\s*\))?\s*\??\s*\.\s*(?:UTF8String"
    r"|utf8String|bytes|cString\s*\([^()]*\))\s*!?\s*"
)


def plain_name(src: Source, a: int, b: int) -> str:
    """The variable an expression is, once `[x UTF8String]`, `x.bytes` and the like are taken
    off; "" when it is anything else."""
    m = _PLAIN.fullmatch(src.bare, a, b) or _UNWRAP.fullmatch(src.bare, a, b)
    if m is None:
        return ""
    return next(g for g in m.groups() if g)


def value_of(src: Source, a: int, b: int, hops: int = 1) -> tuple[int, int]:
    """The span of an expression, or of what the variable there was last given above it
    (`let sql = ...`, `NSString *sql = ...`, `sql = ...`); with more hops, of what that was
    given in turn."""
    for _ in range(hops):
        name = plain_name(src, a, b)
        if not name:
            break
        given = None
        rx = re.compile(rf"(?<![\w.]){re.escape(name)}\s*(?::[^=\n;]+)?(?<![=!<>])=(?!=)\s*")
        for m in rx.finditer(src.bare, max(0, a - 20_000), a):
            given = m
        if given is None:
            break
        a, b = given.end(), src.statement(given.end())[1]
    return a, b


def given(src: Source, name: str, before: int, hops: int = 2) -> str:
    """The name, and what it was last given above an offset, and so on back (text with
    strings): the trail a value took to get there."""
    trail = [name]
    for _ in range(hops):
        root = re.escape(trail[-1].split(".")[0].split("(")[0].strip())
        if not root:
            break
        rx = re.compile(rf"(?<![\w.]){root}\s*(?::[^=\n;]+)?(?<![=!<>])=(?!=)\s*")
        last = None
        for m in rx.finditer(src.bare, max(0, before - 20_000), before):
            last = m
        if last is None:
            break
        a, b = last.end(), src.statement(last.end())[1]
        trail.append(src.clean[a:b].strip())
        before = last.start()
    return "\n".join(trail)


def words(name: str) -> set[str]:
    """The words of a camelCase or snake_case name, lower case: authTokenValue is auth, token,
    value."""
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)}
