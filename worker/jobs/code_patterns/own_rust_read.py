"""What SecFlash's Rust line rules need to know about the place a line is in: whether the file is
a test, a benchmark, an example, a build script or build output (never read), whether the line
sits in code that only a test or a debug build compiles (#[cfg(test)], #[test],
#[cfg(debug_assertions)], `if cfg!(debug_assertions)`), whether it sits behind an `if` on one of
the app's own settings, the function it is in, and the text a name was given in the file.
Uses: re, .own_text (close_of), .own_follow (Source). Used by: .own_rust.
"""

import re
from functools import lru_cache

from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import close_of

MAX_BACK = 8000  # characters read back from a place to find the blocks around it
MAX_BLOCKS = 8
MAX_ITEM = 200_000  # characters one test module or debug block may run over

# Tests and benchmarks (tests/, benches/), examples, fuzz targets, build scripts, build output
# (target/) and copied crates (vendor/): none of it is the app that runs.
_SKIPPED = re.compile(
    r"(?:^|/)(?:tests?|benches|examples|fuzz|target|vendor|testing|test[-_]utils?)/"
    r"|(?:^|/)build\.rs$|_tests?\.rs$|(?:^|/)tests?\.rs$"
)
# An attribute that keeps the item after it out of a normal build: test code, a test function,
# code for debug builds only.
_QUIET_ATTR = re.compile(
    r"#\s*\[\s*(?:cfg\s*\(\s*(?:test|debug_assertions"
    r"|any\s*\([^()\]]*\b(?:test|debug_assertions)\b[^()\]]*\))\s*\)"
    r"|(?:\w+\s*::\s*)?test(?:\s*\([^\]]*\))?|rstest|test_case\s*\([^\]]*\))\s*\]"
)
_MORE_ATTRS = re.compile(r"(?:\s*#\s*\[[^\]]*\])*\s*")
_DEBUG_IF = re.compile(r"(?<![\w.])if\s+(?P<bang>!\s*)?cfg!\s*\(\s*debug_assertions\s*\)\s*\{")
_ELSE = re.compile(r"\s*else\s*\{")
_SETTING = re.compile(
    r"(?i)ignore|skip|insecure|allow|disable|bypass|trust|self_?signed|validat|verif|config"
    r"|option|setting|danger|accept|invalid"
)
_IF = re.compile(r"(?:^|[;{}]\s*|else\s+)if\s+(?!let\b)")
_FN = re.compile(
    r"(?<![\w])fn\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^{};]*?>)?\s*\((?P<params>[^{};]*)\)"
    r"(?:\s*->\s*(?P<ret>[^{};]*?))?\s*(?:where\b[^{};]*)?$"
)


def skipped(rel: str) -> bool:
    """A test, a benchmark, an example, a build script or someone else's crate."""
    return bool(_SKIPPED.search(rel))


def _item_end(bare: str, start: int) -> int:
    """Where the item that starts at start ends: its { } block, or its statement's semicolon."""
    brace = bare.find("{", start, start + MAX_ITEM)
    semi = bare.find(";", start, start + MAX_ITEM)
    if brace >= 0 and (semi < 0 or brace < semi):
        end = close_of(bare, brace, MAX_ITEM)
        return end if end > 0 else len(bare)
    return semi if semi >= 0 else len(bare)


@lru_cache(maxsize=2)
def _quiet_parts(bare: str) -> tuple[tuple[int, int], ...]:
    """The stretches of a file that only a test or a debug build compiles."""
    parts: list[tuple[int, int]] = []
    for m in _QUIET_ATTR.finditer(bare):
        start = _MORE_ATTRS.match(bare, m.end())
        begin = start.end() if start else m.end()
        parts.append((m.start(), _item_end(bare, begin)))
    for m in _DEBUG_IF.finditer(bare):
        close = close_of(bare, m.end() - 1, MAX_ITEM)
        if close < 0:
            continue
        if not m.group("bang"):
            parts.append((m.start(), close))
        elif other := _ELSE.match(bare, close + 1):
            end = close_of(bare, other.end() - 1, MAX_ITEM)
            if end > 0:
                parts.append((other.start(), end))
    return tuple(parts)


def quiet(src: Source, at: int) -> bool:
    """Whether the place is in test code or in code only a debug build has."""
    return any(a <= at <= b for a, b in _quiet_parts(src.bare))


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
            out.append(src.clean[head + 1 : i].strip())
            if len(out) >= MAX_BLOCKS:
                break
    return out


def behind_setting(src: Source, at: int) -> bool:
    """Whether the place sits inside an `if` on one of the app's own settings
    (if config.accept_invalid_certs { ... })."""
    return any(_IF.search(head) and _SETTING.search(head) for head in blocks(src, at))


def body_of_function(src: Source, at: int) -> tuple[int, int]:
    """The span of the { } body of the function the offset is in; (at, at) when none."""
    floor = max(0, at - MAX_BACK)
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
            if _FN.search(" ".join(src.bare[head + 1 : i].split())):
                end = close_of(src.bare, i, MAX_ITEM)
                return i, end if end > 0 else len(src.bare)
    return at, at


def function(src: Source, at: int) -> tuple[str, str]:
    """(name, parameters and return type) of the function the offset is in; ("", "") when it is
    in none (a constant, a static)."""
    for head in blocks(src, at):
        flat = " ".join(head.split())
        if m := _FN.search(flat):
            return m.group("name"), f"{m.group('params')} {m.group('ret') or ''}"
    return "", ""


def given_text(src: Source, name: str) -> str | None:
    """The literal a constant, a static or a variable of this name was given in the file:
    const KEY: &[u8] = b"..."; let secret = "...";"""
    n = re.escape(name)
    m = re.search(
        rf"(?<![\w.])(?:const|static|let)\s+(?:mut\s+)?{n}\s*(?::[^=;]+)?=\s*"
        r"(?:&\s*)?b?\"([^\"\n]*)\"\s*(?:\.\s*(?:as_bytes|as_ref|to_string|to_owned|into)\s*\(\s*\)"
        r"\s*)?;",
        src.clean,
    )
    return m.group(1) if m else None
