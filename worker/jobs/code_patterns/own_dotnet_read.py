"""What SecFlash's C# line rules need to know about the place a line is in: whether the file is a
test, generated code or build output (never read), the { } blocks around an offset with the text
that opens each, whether the line only runs in development (an `if` on IsDevelopment(), the
other branch of an `if` on IsProduction(), `#if DEBUG`) or behind one of the app's own settings,
and whether a name is something a web request fills (a text parameter of a controller action).
Uses: re, .own_follow (Source). Used by: .own_dotnet, .own_dotnet_built, .own_razor.
"""

import re
from functools import lru_cache

from worker.jobs.code_patterns.own_follow import Source

MAX_BACK = 8000  # characters read back from a place to find the blocks around it
MAX_BLOCKS = 8

# Test projects (Shop.Tests/, ShopTests/, tests/), test files (OrderTests.cs), generated code
# (*.Designer.cs, *.g.cs, the EF model snapshot) and build output (obj/, bin/).
_SKIPPED = re.compile(
    r"(?:^|/)(?:[\w.-]*[a-z\d.])?Tests?/|(?:^|/)(?:tests?|testing|obj|bin)/"
    r"|[a-z\d]Tests?\.cs$|(?:^|/)Tests?\.cs$"
    r"|\.(?:[Dd]esigner|g|g\.i|[Gg]enerated)\.cs$|ModelSnapshot\.cs$|AssemblyInfo\.cs$"
)
_IF_DEBUG = re.compile(
    r"(?m)^[ \t]*#if[ \t]+(?P<not>![ \t]*)?DEBUG\b[^\n]*\n(?P<a>.*?)"
    r"(?:^[ \t]*#else\b[^\n]*\n(?P<b>.*?))?^[ \t]*#endif\b",
    re.S,
)
_DEV = re.compile(
    r"(?P<bang>!\s*)?(?:[\w.]+\s*\.\s*)?(?:IsDevelopment\s*\(|Debugger\s*\.\s*IsAttached"
    r"|IsEnvironment\s*\(\s*(?:\"(?:Development|Dev|Local)\"|Environments\s*\.\s*Development))"
)
_LIVE = re.compile(r"(?P<bang>!\s*)?(?:[\w.]+\s*\.\s*)?(?:IsProduction|IsStaging)\s*\(")
_SETTING = re.compile(
    r"(?i)ignore|skip|insecure|allow|disable|bypass|trust|self_?signed|validat|verif|config"
    r"|option|setting"
)
_IF = re.compile(r"(?<![\w.])if\s*\(")
_ELSE_END = re.compile(r"(?<![\w.])else\s*$")
_CONTROL = re.compile(r"(?<![\w.])(?:if|for|foreach|while|switch|using|lock|catch|fixed)\s*\($")
_SIGNATURE = re.compile(
    r"(?P<name>[A-Za-z_]\w*)\s*(?:<[^<>()]*>)?\s*\((?P<params>[^()]*(?:\([^()]*\)[^()]*)*)\)"
    r"\s*(?:where\b[^{;]*)?$"
)
_LAMBDA = re.compile(r"\((?P<params>[^()]*)\)\s*=>\s*$")
# A class the framework hands requests to, or a route written out.
WEB = re.compile(
    r":\s*(?:[\w.]*\.)?(?:Controller|ControllerBase|ApiController|PageModel|Hub)\b"
    r"|\[\s*(?:ApiController|Route|Http(?:Get|Post|Put|Delete|Patch))\b"
    r"|\.\s*Map(?:Get|Post|Put|Delete|Patch)\s*\("
)
REQUEST = re.compile(
    r"(?<![\w.])(?:(?:HttpContext|Context|context|ctx)\s*\.\s*)?(?:Request|request|req)\s*"
    r"(?:\.\s*(?:Query|Form|Headers|Cookies|QueryString|Params|RouteValues|Body|Path|RawUrl"
    r"|Unvalidated)\b"
    r"|\[)"
)
_NOT_TEXT = (
    r"(?:int|long|short|uint|ulong|byte|decimal|double|float|bool|Guid|DateTime|DateTimeOffset"
    r"|DateOnly|TimeSpan|Int32|Int64|Boolean|CancellationToken)"
)


def skipped(rel: str) -> bool:
    """A test, generated code or build output: none of it is the app that runs."""
    return bool(_SKIPPED.search(rel))


def open_of(bare: str, close: int, floor: int = 0) -> int:
    """The offset of the { that the } at close ends, or -1."""
    depth = 0
    for i in range(close, floor - 1, -1):
        ch = bare[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _head(bare: str, opening: int, floor: int) -> int:
    """Where the text before a { starts: after the statement or the block before it."""
    depth = 0
    for i in range(opening - 1, max(floor, opening - 600) - 1, -1):
        ch = bare[i]
        if ch in ")]":
            depth += 1
        elif ch in "([":
            depth -= 1
        elif depth <= 0 and ch in ";{}":
            return i + 1
    return opening


def blocks(src: Source, at: int, clean: bool = False) -> list[str]:
    """The text that opens each { } block around an offset, innermost first. For an `else`
    block it is the text of the `if` it belongs to, with a "!" in front. clean: read with the
    inside of strings kept."""
    floor = max(0, at - MAX_BACK)
    text = src.clean if clean else src.bare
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
            start, end, mark = _head(src.bare, i, floor), i, ""
            if _ELSE_END.search(src.bare[start:end].rstrip()):
                before = src.bare.rfind("}", floor, start)
                first = open_of(src.bare, before, floor) if before > 0 else -1
                if first > 0:
                    start, end, mark = _head(src.bare, first, floor), first, "!"
            out.append(mark + text[start:end].strip())
            if len(out) >= MAX_BLOCKS:
                break
    return out


@lru_cache(maxsize=2)
def _debug_parts(bare: str) -> tuple[tuple[int, int], ...]:
    """The stretches of a file that only a debug build holds (#if DEBUG ... #endif)."""
    if "#if" not in bare:
        return ()
    parts = (m.span("b" if m.group("not") else "a") for m in _IF_DEBUG.finditer(bare))
    return tuple(p for p in parts if p[0] >= 0)


def _debug_only(src: Source, at: int) -> bool:
    return any(a <= at < b for a, b in _debug_parts(src.bare))


def _dev(cond: str) -> bool:
    """Whether a condition lets only a development run through."""
    flipped = cond.startswith("!")
    if m := _DEV.search(cond):
        return bool(m.group("bang")) == flipped
    if m := _LIVE.search(cond):
        return bool(m.group("bang")) != flipped
    return False


def guard(src: Source, at: int) -> str:
    """ "dev" when the place only runs in development, "option" when it sits behind an `if` on
    one of the app's own settings, "" otherwise."""
    if _debug_only(src, at):
        return "dev"
    start = src.statement(at)[0]
    conds = [src.clean[start:at]] if _IF.search(src.bare, start, at) else []
    conds += [head for head in blocks(src, at, clean=True) if _IF.search(head)]
    if any(_dev(c) for c in conds):
        return "dev"
    return "option" if any(_SETTING.search(c) for c in conds) else ""


def method(src: Source, at: int) -> tuple[str, str]:
    """(name, parameter list) of the method or the lambda the offset is in; ("", "") when
    none is found."""
    for head in blocks(src, at):
        text = head.lstrip("!")
        if _CONTROL.search(re.sub(r"\([^()]*(?:\([^()]*\)[^()]*)*\)\s*$", "(", text)):
            continue
        if m := _LAMBDA.search(text):
            return "", m.group("params")
        if (m := _SIGNATURE.search(text)) and m.group("name") not in ("if", "while", "switch"):
            return m.group("name"), m.group("params")
    return "", ""


def from_request(src: Source, a: int, b: int, depth: int = 0) -> bool:
    """Whether the expression at [a, b) holds text a web request brings: the request object, a
    text parameter of the action it is in, or a variable given one of those just above."""
    expr = src.bare[a:b]
    if REQUEST.search(expr):
        return True
    if not WEB.search(src.bare):
        return False
    params = method(src, a)[1]
    for name in dict.fromkeys(re.findall(r"(?<![\w.\"])[a-z_]\w*(?!\w*\s*\()", expr)):
        n = re.escape(name)
        if re.search(rf"(?<![\w.]){_NOT_TEXT}\??\s+{n}\b", params):
            continue
        typed = rf"(?<![\w.])(?:string\??|dynamic|\w+(?:Dto|Model|Request|Input|Form))\s+{n}\b"
        untyped = rf"(?:.*,)?\s*{n}\s*(?:,.*)?"  # a lambda's (name, other) => ...
        if re.search(typed, params) or (params and re.fullmatch(untyped, params, re.S)):
            return True
        if depth < 2:
            for _, va, vb, _ in src.assignments(name, a, 40)[:2]:
                if from_request(src, va, min(vb, a), depth + 1):
                    return True
    return False
