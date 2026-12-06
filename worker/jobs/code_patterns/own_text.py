"""Source text made ready for SecFlash's own line rules: comments blanked, and a second copy with
the inside of string literals blanked too (the quotes and what a string interpolates are kept),
both exactly as long as the file so an offset means the same place in each. Also the small
readers the rules share: the arguments of a call, the statement around a place, and a call
blanked out of an expression. Text is only read, never run.
Uses: re, bisect, .own_script_lang, .own_lang_words. Used by: worker.jobs.code_patterns.own
and its rule modules, worker.jobs.code_mobile (android_code, the iOS rules: Swift and
Objective-C).
"""

import re
from bisect import bisect_right

from worker.jobs.code_patterns import own_lang_words as lang_words
from worker.jobs.code_patterns import own_script_lang as script_lang

MAX_CALL = 4000  # characters of one call's arguments that are read
MAX_STATEMENT = 3000

_SQ = r"'(?:\\.|[^'\\\n])*'"
_DQ = r'"(?:\\.|[^"\\\n])*"'
_BLOCK = r"/\*.*?\*/"
_SLASHES = r"(?<![:\\/])//[^\n]*"
_TRIPLE = r"'''.*?'''|\"\"\".*?\"\"\""  # Dart and Scala text over several lines
_SWIFT_DQ = r'"(?:\\\((?:[^()"\n]|"[^"\n]*"|\([^()\n]*\))*\)|\\.|[^"\\\n])*"'
_TOKENS = {
    "js": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<t>`(?:\\.|[^`\\])*`)|(?P<s>{_DQ}|{_SQ})", re.S
    ),
    "python": re.compile(
        r"(?P<c>#[^\n]*)|(?P<p>\b[rRbBuU]{0,2}[fF][rR]?|\b[rRbBuU]{1,2})?"
        rf'(?P<s>""".*?"""|\'\'\'.*?\'\'\'|{_DQ}|{_SQ})',
        re.S,
    ),
    "ruby": re.compile(
        rf"(?P<c>^=begin\b.*?^=end\b[^\n]*|#(?!\{{)[^\n]*)|(?P<t>{_DQ}|`[^`\n]*`)|(?P<s>{_SQ})",
        re.S | re.M,
    ),
    "php": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES}|#(?!\[)[^\n]*)|(?P<t>\"(?:\\.|[^\"\\])*\")"
        r"|(?P<s>'(?:\\.|[^'\\])*')",
        re.S,
    ),
    "java": re.compile(rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<s>{_DQ}|{_SQ})", re.S),
    "kotlin": re.compile(rf'(?P<c>{_BLOCK}|{_SLASHES})|(?P<t>""".*?"""|{_DQ})|(?P<s>{_SQ})', re.S),
    # C#: @"..." runs over lines and writes a quote as "", $"..." has {holes}, """...""" is raw.
    "csharp": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<p>\$@|@\$|\$|@)?"
        rf'(?P<s>""".*?"""|(?:(?<=@)|(?<=@\$))"(?:""|[^"])*"|{_DQ}|{_SQ})',
        re.S,
    ),
    # Rust: r"..." and r#"..."# are raw, b"..." holds bytes, a string may run over lines, and 'x'
    # is a character while 'a alone names a lifetime.
    "rust": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<s>(?<!\w)b?r(?P<hash>#*)\".*?\"(?P=hash)"
        r"|(?<!\w)b?\"(?:\\.|[^\"\\])*\""
        r"|(?<!\w)b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^'\\\n])')",
        re.S,
    ),
    # Swift: "...\(x)..." (the hole may hold a quote of its own), """...""" and #"..."#.
    "swift": re.compile(
        rf'(?P<c>{_BLOCK}|{_SLASHES})|(?P<t>""".*?"""|#"[^\n]*?"#|{_SWIFT_DQ})', re.S
    ),
    # Objective-C: @"..." is a C string with an @ before it, which stays as code.
    "objc": re.compile(rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<s>{_DQ}|{_SQ})", re.S),
    # Dart: '...' and "..." hold $name and ${...}, triple quotes run over lines, r'...' is raw.
    "dart": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<p>(?<![\w$])r)(?P<s>{_TRIPLE}|{_DQ}|{_SQ})"
        rf"|(?P<t>{_TRIPLE}|{_DQ}|{_SQ})",
        re.S,
    ),
    # Scala: s"...", f"...", sql"..." and any other interpolator hold $name and ${...}; a plain
    # "..." does not; triple quotes run over lines; 'c' is a character.
    "scala": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES})|(?P<p>(?<![\w$])[A-Za-z_]\w*)(?P<t>{_TRIPLE}|{_DQ})"
        rf"|(?P<s>{_TRIPLE}|{_DQ}|'(?:\\.|[^'\\\n])')",
        re.S,
    ),
    # Lua: -- comments and --[[ ]] blocks; [[ ]] and [==[ ]==] are long strings; no holes.
    "lua": re.compile(
        r"(?P<c>--\[(?P<ceq>=*)\[.*?\](?P=ceq)\]|--[^\n]*)"
        rf"|(?P<s>\[(?P<seq>=*)\[.*?\](?P=seq)\]|{_DQ}|{_SQ})",
        re.S,
    ),
}
# What a string of each language runs as code: ${...}, #{...}, {...} of an f-string or of a
# C# $"..." string, $name, Swift's \(...).
_HOLES = {
    "js": re.compile(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}"),
    "python": re.compile(r"(?<!\{)\{(?!\{)[^{}]*\}"),
    "ruby": re.compile(r"#\{[^{}]*\}"),
    "php": re.compile(r"\{\$[^{}]*\}|\$\{[^{}]*\}|\$\w+(?:\[[^\]\n]*\]|->\w+)*"),
    "kotlin": re.compile(r"\$\{[^{}]*\}|\$\w+"),
    "csharp": re.compile(r"(?<!\{)\{(?!\{)[^{}\"]*\}"),
    "swift": re.compile(r"\\\((?:[^()]|\([^()]*\))*\)"),
    "dart": re.compile(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}|\$[A-Za-z_]\w*"),
    "scala": re.compile(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}|\$[A-Za-z_]\w*"),
}
# C and C++ (own_c.py) read like Objective-C; Perl and shell scripts by own_script_lang.
_TOKENS["c"] = _TOKENS["objc"]
# Solidity reads like C: // and /* */ comments, "..." and '...' strings (hex"..." too).
_TOKENS["solidity"] = _TOKENS["objc"]
# VB.NET: ' and REM comments run to the end of the line, "..." writes a quote as "", $"..." has
# {holes} like C#.
_TOKENS["vb"] = re.compile(
    r"""(?P<c>'[^\n]*|^[ \t]*REM\b[^\n]*)|(?P<p>\$)?(?P<s>"(?:""|[^"\n])*")""", re.M
)
_HOLES["vb"] = _HOLES["csharp"]
# F#: // and (* *) comments ((*) is the multiply operator), """...""", @"..." with "" for a
# quote, $"..." with {holes}, and 'c' characters (a lone 'a is a type parameter).
_TOKENS["fsharp"] = re.compile(
    r"(?P<c>\(\*(?!\)).*?\*\)|//[^\n]*)|(?P<p>\$@|@\$|\$|@)?"
    r'(?P<s>""".*?"""|(?:(?<=@)|(?<=@\$)|(?<=\$@))"(?:""|[^"])*"|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\\n])')",
    re.S,
)
_HOLES["fsharp"] = _HOLES["csharp"]
# Apex reads like Java: // and /* */ comments, '...' strings.
_TOKENS["apex"] = _TOKENS["java"]
_TOKENS |= script_lang.TOKENS
_HOLES |= script_lang.HOLES
# Groovy and PowerShell (own_lang_words.py).
_TOKENS |= lang_words.TOKENS
_HOLES |= lang_words.HOLES
_PHP_CODE = re.compile(r"<\?(?:php\b|(?P<echo>=))?(?P<code>.*?)(?P<end>\?>|\Z)", re.S)
_OPEN, _CLOSE = "([{", ")]}"
_NOT_NEWLINE = re.compile(r"[^\n]")
# A line that goes on from the one before, or a line the next one goes on from (JavaScript
# written without semicolons).
_JS_GOES_ON = re.compile(r"^\s*[.?:+\-*/&|,)\]}=]")
_JS_OPEN_END = re.compile(r"[,(\[{+\-*/&|?:=.]\s*$")


def blank(text: str) -> str:
    """The text as spaces, line breaks kept, so every offset after it still means the same."""
    return _NOT_NEWLINE.sub(" ", text) if "\n" in text else " " * len(text)


def _hollow(literal: str) -> str:
    """A string literal with its quotes kept and its inside blanked."""
    n = 3 if literal[:3] in ('"""', "'''") and len(literal) >= 6 else 1
    return literal[:n] + blank(literal[n:-n]) + literal[-n:]


def _php_only(text: str) -> str:
    """The file with everything outside <?php ... ?> blanked: page text is not code. The short
    echo tag <?= stays (the rules read it as an echo) and a closing ?> ends the statement."""
    out, last = [], 0
    for m in _PHP_CODE.finditer(text):
        opening = text[last : m.start("code")]
        out.append(blank(opening[:-3]) + "<?=" if m.group("echo") else blank(opening))
        out.append(m.group("code"))
        out.append(" ;" if m.group("end") else "")
        last = m.end()
    return "".join([*out, blank(text[last:])])


def prepare(text: str, lang: str) -> tuple[str, str]:
    """(clean, bare): the text without comments, and that with string contents blanked as well.
    Both are as long as the text, line for line."""
    if lang == "php":
        text = _php_only(text)
    holes = _HOLES.get(lang)
    bare: list[str] = []
    clean: list[str] = []
    last = 0
    for m in _TOKENS[lang].finditer(text):
        between = text[last : m.start()]
        clean.append(between)
        bare.append(between)
        last = m.end()
        whole = m.group(0)
        if m.group("c") is not None:
            clean.append(blank(whole))
            bare.append(blank(whole))
            continue
        clean.append(whole)
        groups = m.groupdict()
        prefix = groups.get("p") or ""
        hollow = prefix + _hollow(whole[len(prefix) :])
        held = groups.get("t") is not None or "f" in prefix.lower() or "$" in prefix
        if holes is not None and held:
            kept = list(hollow)
            for hole in holes.finditer(whole):
                kept[hole.start() : hole.end()] = whole[hole.start() : hole.end()]
            hollow = "".join(kept)
        bare.append(hollow)
    tail = text[last:]
    return "".join([*clean, tail]), "".join([*bare, tail])


def close_of(bare: str, start: int, limit: int = MAX_CALL) -> int:
    """The offset of the bracket that closes the one at start, or -1."""
    depth = 0
    for i in range(start, min(len(bare), start + limit)):
        ch = bare[i]
        if ch in _OPEN:
            depth += 1
        elif ch in _CLOSE:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top(bare: str, start: int, end: int, at: str = ",") -> list[tuple[int, int]]:
    """The spans between the top-level commas of bare[start:end] (the arguments of a call)."""
    spans: list[tuple[int, int]] = []
    depth, begin = 0, start
    for i in range(start, end):
        ch = bare[i]
        if ch in _OPEN:
            depth += 1
        elif ch in _CLOSE:
            depth -= 1
        elif ch == at and depth == 0:
            spans.append((begin, i))
            begin = i + 1
    if bare[begin:end].strip() or spans:
        spans.append((begin, end))
    return spans


def drop_calls(expr: str, names: re.Pattern[str] | None) -> str:
    """The expression with each call of one of the names blanked, arguments and all: what an
    escaping or checking function returns is no longer the raw value. Same length."""
    if names is None:
        return expr
    out = expr
    for m in names.finditer(expr):
        start = m.end() - 1
        end = close_of(expr, start)
        if end > 0:
            out = out[: m.start()] + " " * (end + 1 - m.start()) + out[end + 1 :]
    return out


def only_tested(expr: str) -> str:
    """The expression with the condition of each `a ? b : c` blanked: a value there is only
    tested, what comes out is b or c. PHP's and Kotlin's `a ?: b`, `??`, `?->` and `?.` hand
    the value on and are left alone. Same length."""
    if "?" not in expr:
        return expr
    out = list(expr)
    starts = [0]  # where the piece being read began, per open bracket
    for i, ch in enumerate(expr):
        if ch in _OPEN:
            starts.append(i + 1)
        elif ch in _CLOSE:
            if len(starts) > 1:
                starts.pop()
        elif ch in ",;" or (ch == ":" and expr[i + 1 : i + 2] != ":" and expr[i - 1 : i] != ":"):
            starts[-1] = i + 1
        elif ch == "?":
            if expr[i + 1 : i + 2] in ("?", ":", "-", ".", ">") or expr[i - 1 : i] in ("?", "<"):
                continue
            out[starts[-1] : i] = " " * (i - starts[-1])
            starts[-1] = i + 1
    return "".join(out)


def calls_of(words: str) -> re.Pattern[str]:
    """A pattern for a call of one of the names ("a|b"), as a function or a method. It ends at
    the opening bracket, which drop_calls and Source.calls rely on."""
    return re.compile(rf"(?<![\w$])(?:{words})\s*\(")


class Lines:
    """Offsets to 1-based line numbers."""

    def __init__(self, text: str) -> None:
        self.starts = [0, *(m.end() for m in re.finditer(r"\n", text))]
        self.size = len(text)

    def of(self, offset: int) -> int:
        return bisect_right(self.starts, offset)

    def span(self, first: int, last: int) -> tuple[int, int]:
        """Offsets of lines first..last (1-based, both included), cut to the file."""
        first = min(max(1, first), len(self.starts))
        last = min(max(first, last), len(self.starts))
        end = self.starts[last] if last < len(self.starts) else self.size
        return self.starts[first - 1], end


def _js_start(bare: str, offset: int, floor: int) -> int:
    """Where a JavaScript statement starts when no semicolon says so: the first line of the run
    of lines that go on into the one with the offset."""
    start = bare.rfind("\n", floor, offset) + 1
    for _ in range(20):
        if start <= floor:
            break
        before = bare.rfind("\n", floor, start - 1) + 1
        line_end = bare.find("\n", start)
        this = bare[start : line_end if line_end >= 0 else len(bare)]
        if not (_JS_GOES_ON.match(this) or _JS_OPEN_END.search(bare[before : start - 1])):
            break
        start = before
    return start


def _start(bare: str, offset: int, floor: int) -> int:
    """Where the statement with the offset starts: after the semicolon or the block bracket
    before it. A closing bracket of a string's ${...} part is not the end of a block."""
    depth = 0
    for i in range(offset - 1, floor - 1, -1):
        ch = bare[i]
        if ch in _CLOSE:
            if ch == "}" and depth == 0 and bare[floor:i].rstrip()[-1:] in ("", ";", "{", "}"):
                return i + 1
            depth += 1
        elif ch in _OPEN:
            if depth > 0:
                depth -= 1
            elif ch == "{":
                return i + 1
        elif ch == ";" and depth == 0:
            return i + 1
    return floor


def statement(bare: str, offset: int, lang: str) -> tuple[int, int]:
    """The span of the statement around an offset: up to the semicolons around it in the
    languages that end one with a semicolon, the line (and the lines its open brackets run
    over) in Python, Ruby and shell scripts."""
    lo = max(0, offset - MAX_STATEMENT)
    top = min(len(bare), offset + MAX_STATEMENT)
    if lang in ("python", "ruby", "shell", "powershell"):
        start = bare.rfind("\n", lo, offset) + 1
        depth = 0
        quote = ""  # the triple quote a text over several lines is open in
        for end in range(start, top):
            ch = bare[end]
            if lang == "python" and ch in "'\"" and bare[end : end + 3] == ch * 3:
                if bare[end - 2 : end] != ch * 2:  # not the 2nd or 3rd quote of a mark
                    quote = "" if quote == ch else quote or ch
            elif quote:
                continue
            depth += (ch in _OPEN) - (ch in _CLOSE)
            if ch == "\n" and depth <= 0 and end >= offset:
                return start, end
        return start, top
    start = _start(bare, offset, lo)
    if lang in ("js", "swift", "groovy"):  # no semicolons: the lines that go on into this one
        start = max(start, _js_start(bare, offset, lo))
    depth = 0
    for end in range(offset, top):
        ch = bare[end]
        if ch == "{" and depth == 0 and bare[start:end].rstrip()[-1:] == ")":
            return start, end  # the block of an if or a function starts here
        depth += (ch in _OPEN) - (ch in _CLOSE)
        if depth < 0 or (ch == ";" and depth == 0):
            return start, end
        if ch == "\n" and depth == 0 and lang in ("js", "kotlin", "swift", "groovy"):
            rest = bare[end + 1 : end + 200]
            if not (_JS_GOES_ON.match(rest) or _JS_OPEN_END.search(bare[start:end])):
                return start, end
    return start, top
