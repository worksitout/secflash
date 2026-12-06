"""SecFlash's own line rules for C and C++: gets() and `cin >>` into a char array; text copied into
a fixed-size array with no length limit (strcpy, strcat, sprintf with %s, scanf with a bare %s)
and memcpy into one with a length that is not checked first; a printf-style call whose format is
a variable that does not hold only fixed text; a shell command (system, popen, exec/_spawn of a
shell with -c) with text from outside or pasted in, followed through the file's #defines and its
functions (own_c_flow.py); certificate checks switched off (libcurl, OpenSSL, mbedTLS, cpr,
cpp-httplib, Qt, the ESP32 client); temporary file names another program can guess. Opengrep
follows request data through C and C++ (c-*.yaml). Written from cppreference, the Linux man
pages, Microsoft's CRT docs and the libraries' own docs; none comes from another scanner's rule
set (Flawfinder's and Cppcheck's are GPL and were not read). Tests, examples, fuzz targets and
copied-in libraries are left alone.
Uses: re, .own (Module), .own_follow, .own_script_lang, .own_c_flow. Used by: .own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_c_flow import (
    Origins,
    function_start,
    literal_value,
    plain_name,
    resolve,
)
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_script_lang import left_alone
from worker.jobs.code_patterns.own_text import calls_of, close_of, split_top

Check = Callable[[Source], Iterable[Found]]
Span = tuple[int, int]
MAX_PLACES = 100
WINDOW = 80  # lines above a call in which an array's declaration or a check of a length counts
_CHAR = r"(?:char|wchar_t|TCHAR|WCHAR|uint8_t|u_char|BYTE|int8_t|signed\s+char|unsigned\s+char)"
_LITERAL = re.compile(  # \\[\s\S]: a string may go on to the next line after a backslash
    r'\s*(?:[LuU]8?|u8)?"(?:[^"\\]|\\[\s\S])*"(?:\s*(?:[LuU]8?)?"(?:[^"\\]|\\[\s\S])*")*\s*'
)
_CONSTANT = re.compile(r"\s*(?:[A-Z][A-Z0-9_]*|\d+[uUlL]*|0x[0-9a-fA-F]+[uUlL]*)\s*")
_UNBOUNDED_S = re.compile(r"%(?:\d+\$)?[-+ #0]*(?:\*)?[hlLqjzt]*[s\[]")  # %s or %[ with no width


def _text(src: Source, span: Span) -> str:
    return src.clean[span[0] : span[1]].strip()


def _literal(src: Source, span: Span) -> bool:
    return bool(_LITERAL.fullmatch(src.clean, *span))


def _name(src: Source, span: Span) -> str | None:
    """The variable at the span (a plain name, maybe with & or a .c_str() after it)."""
    m = re.fullmatch(
        r"\s*&?\s*([A-Za-z_]\w*)\s*(?:\.\s*(?:c_str|data)\s*\(\s*\))?\s*",
        src.bare[span[0] : span[1]],
    )
    return m.group(1) if m else None


def _array_size(src: Source, name: str, at: int) -> str | None:
    """The size an array of characters of this name was declared with above `at`, or None."""
    a, _ = src.lines.span(src.line(at) - WINDOW, src.line(at))
    rx = rf"\b{_CHAR}\b[^;(){{}}]*?(?<![\w>.]){re.escape(name)}\s*\[\s*([^\]\s][^\]]*?)\s*\]"
    start = max(a, function_start(src, at))  # not an array of the same name in the function above
    found = list(re.finditer(rx, src.bare[start:at]))
    if not found:  # an array of the file, declared at the top level above
        found = [m for m in re.finditer(rx, src.bare[a:start]) if _top_level(src, a + m.start())]
    return found[-1].group(1) if found else None


def _top_level(src: Source, at: int) -> bool:
    """The line `at` is on starts in the first column (a declaration outside any function)."""
    line_start = src.bare.rfind("\n", 0, at) + 1
    return src.bare[line_start : line_start + 1] not in (" ", "\t")


_ALLOCATED = re.compile(
    r"\s*(?:\(\s*\w+\s*\*\s*\)\s*)?(?:ALLOCA|alloca|_alloca|malloc)\s*\(\s*(\d+)\s*"
    r"(?:\*\s*sizeof\s*\(\s*\w+\s*\)\s*)?\)\s*|\s*new\s+\w+\s*\[\s*(\d+)\s*\]\s*"
)


def _buffer_size(src: Source, name: str, at: int) -> str | None:
    """The size of the buffer a name holds: its own array, or the array or fixed-size block a
    pointer was last set to above (`char *data = small;`, `data = (char *)alloca(50)`)."""
    if (size := _array_size(src, name, at)) is not None:
        return size
    a = function_start(src, at)
    sets = list(re.finditer(rf"(?<![\w.>]){re.escape(name)}\s*=(?!=)\s*([^;]+);", src.bare[a:at]))
    if not sets:
        return None
    value = sets[-1].group(1)
    if alloc := _ALLOCATED.fullmatch(value):
        return alloc.group(1) or alloc.group(2)
    if re.fullmatch(r"\s*[A-Za-z_]\w*\s*", value) and value.strip() != name:
        other = value.strip()
        if (size := _array_size(src, other, at)) is not None:
            return size
        decl = re.search(rf"\*\s*{re.escape(other)}\s*=([^;]+);", src.bare[a:at])
        if decl and (alloc := _ALLOCATED.fullmatch(decl.group(1))):
            return alloc.group(1) or alloc.group(2)
    return None


# --- gets, and copies with no length limit ------------------------------------------------------
# gets(3): "Never use gets()", removed in C11. strcpy(3), strcat(3), sprintf(3): the destination
# must be large enough; scanf(3): %s and %[ with no maximum field width write as much as comes.

_GETS = re.compile(r"(?<![\w.>:])(?:std\s*::\s*)?gets\s*\(")
_STR_COPY = calls_of(r"strcpy|strcat|wcscpy|wcscat|lstrcpy|lstrcat|lstrcpyA|lstrcatA|StrCpy|StrCat")
_SPRINTF = calls_of(r"sprintf|vsprintf|swprintf_s_unsafe|wsprintf|wsprintfA")
_SCANF = re.compile(r"(?<![\w$.>:])(?P<f>scanf|sscanf|fscanf|wscanf|swscanf|fwscanf)\s*\(")
_FORMAT_AT = {"scanf": 0, "wscanf": 0, "sscanf": 1, "fscanf": 1, "swscanf": 1, "fwscanf": 1}


# Before C++20, `cin >> buf` into a char array reads a whole word, however long: the same as
# gets(). cin.width(n) or std::setw(n) set first limits it.
_CIN = re.compile(r"(?<![\w.>:])(?:std\s*::\s*)?w?cin\s*>>\s*([A-Za-z_]\w*)\s*;")
_WIDTH = re.compile(r"\bw?cin\s*\.\s*width\s*\(|\bsetw\s*\(")


def _gets(src: Source) -> Iterator[Found]:
    for m in _GETS.finditer(src.bare):
        yield src.found("own-c-gets", m.start())
    for m in _CIN.finditer(src.bare):
        if _array_size(src, m.group(1), m.start()) is None:
            continue
        a, _ = src.lines.span(src.line(m.start()) - 10, src.line(m.start()))
        if not _WIDTH.search(src.bare, a, m.end()):
            yield src.found("own-c-cin", m.start())


def _copies(src: Source) -> Iterator[Found]:
    for call in src.calls(_STR_COPY):
        if len(call.args) != 2 or _literal(src, call.args[1]):
            continue
        dst = _name(src, call.args[0])
        size = _buffer_size(src, dst, call.start) if dst else None
        if size is None:
            continue
        source = _name(src, call.args[1])
        from_size = _buffer_size(src, source, call.start) if source else None
        if from_size and from_size.isdigit() and size.isdigit() and int(from_size) <= int(size):
            continue  # from a smaller array
        yield src.found("own-c-copy", call.start)
    for call in src.calls(_SPRINTF):
        if len(call.args) < 3 or not _literal(src, call.args[1]):
            continue
        dst = _name(src, call.args[0])
        texts = [not _literal(src, arg) for arg in call.args[2:]]
        unbounded = _UNBOUNDED_S.search(_text(src, call.args[1]))
        if dst and unbounded and any(texts) and _array_size(src, dst, call.start):
            yield src.found("own-c-copy", call.start)
    for m in _SCANF.finditer(src.bare):
        args = _args_at(src, m.end() - 1)
        at = _FORMAT_AT[m.group("f")]
        fmt = _text(src, args[at]).replace("%%", "") if len(args) > at + 1 else ""
        # %*s reads a word and throws it away: nothing is written
        if _literal(src, args[at]) and _UNBOUNDED_S.search(re.sub(r"%\*", "", fmt)):
            yield src.found("own-c-copy", m.start())


def _args_at(src: Source, bracket: int) -> list[Span]:
    """The arguments of the call whose opening bracket is at `bracket`."""
    close = close_of(src.bare, bracket)
    return split_top(src.bare, bracket + 1, close) if close > 0 else []


# --- memcpy with a length that is not checked ---------------------------------------------------
# memcpy(3) copies exactly n bytes: n larger than the destination writes past its end.

_MEMCPY = calls_of(r"memcpy|memmove|CopyMemory|RtlCopyMemory|wmemcpy|wmemmove")
_CHAIN = re.compile(r"(?<![\w.>])[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*")  # p->len
_BOUNDED = re.compile(r"\bsizeof\b|\b(?:MIN|min|std\s*::\s*min|MIN_)\s*\(")


def _checked(src: Source, names: set[str], at: int) -> bool:
    """One of the names is compared with something in the lines above the call."""
    a, _ = src.lines.span(src.line(at) - WINDOW, src.line(at))
    above = src.bare[a:at]
    for n in names:
        e = r"\s*(?:->|\.)\s*".join(map(re.escape, re.split(r"\s*(?:->|\.)\s*", n)))
        if re.search(rf"(?<![\w.>]){e}\s*(?:<=?|>=?)(?![<>])|(?<![<>])(?:<=?|>=?)\s*{e}\b", above):
            return True
    return False


def _memcpy(src: Source) -> Iterator[Found]:
    for call in src.calls(_MEMCPY):
        if len(call.args) != 3:
            continue
        length = src.bare[call.args[2][0] : call.args[2][1]]
        if _BOUNDED.search(length) or _CONSTANT.fullmatch(length):
            continue
        dst = _name(src, call.args[0])
        if not dst or _array_size(src, dst, call.start) is None:
            continue
        names = {n for n in _CHAIN.findall(length) if not n.isupper()}
        if names and not _checked(src, names, call.start):
            yield src.found("own-c-memcpy", call.start)


# --- printf-style calls with a variable format --------------------------------------------------
# printf(3): the format is read for % directives, so text from outside as the format reads and
# writes memory it was never given. printf("%s", text) is the fix.

_FORMAT_ARG = {
    "printf": 0, "wprintf": 0, "warn": 0, "warnx": 0, "fprintf": 1, "dprintf": 1, "sprintf": 1,
    "syslog": 1, "fwprintf": 1, "err": 1, "errx": 1, "vsyslog": 1, "snprintf": 2,
    "_snprintf": 2, "_snwprintf": 2, "swprintf": 2,
}  # fmt: skip
_PRINTF = re.compile(
    r"(?<![\w$.>:])(?:std\s*::\s*)?(?P<f>"
    + "|".join(sorted(_FORMAT_ARG, key=len, reverse=True))
    + r")\s*\("
)
_TRANSLATED = re.compile(r"\s*(?:_|N_|gettext|dgettext|ngettext|tr|QT_TR_NOOP)\s*\(")
# `#define SNPRINTF _snprintf`, `#define SYSTEM system`: a portability name for the same call.
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+([A-Za-z_]\w*)[ \t]*$", re.M)


def _aliases(src: Source, names: Iterable[str]) -> dict[str, str]:
    """Names this file #defines as another name for one of `names`: alias -> the real name."""
    wanted = set(names)
    return {a: real for a, real in _DEFINE.findall(src.bare) if real in wanted and a not in wanted}


def _format_calls(src: Source) -> Iterator[tuple[int, int, int]]:
    """(start, opening bracket, format argument index) of each printf-style call."""
    for m in _PRINTF.finditer(src.bare):
        yield m.start(), m.end() - 1, _FORMAT_ARG[m.group("f")]
    alias = _aliases(src, _FORMAT_ARG)
    if alias:
        rx = rf"(?<![\w$.>:])({'|'.join(map(re.escape, alias))})\s*\("
        for m in re.finditer(rx, src.bare):
            yield m.start(), m.end() - 1, _FORMAT_ARG[alias[m.group(1)]]


# The va_list forms: a wrapper of the program's own (a logger) hands its format on, which is fine
# unless text from outside is followed into that format through the wrapper's callers.
_VFORMAT_ARG = {
    "vprintf": 0, "vwprintf": 0, "vfprintf": 1, "vfwprintf": 1, "vsprintf": 1, "vsnprintf": 2,
    "_vsnprintf": 2, "_vsnwprintf": 2, "vswprintf": 2,
}  # fmt: skip
_VPRINTF = re.compile(
    r"(?<![\w$.>:])(?:std\s*::\s*)?(?P<f>"
    + "|".join(sorted(_VFORMAT_ARG, key=len, reverse=True))
    + r")\s*\("
)


def _format_args(src: Source) -> Iterator[tuple[int, str | None]]:
    """(start, the variable or None) of each printf-style call whose format is not fixed text."""
    for start, bracket, at in sorted(_format_calls(src)):
        args = _args_at(src, bracket)
        if len(args) != at + 1:
            continue  # more arguments after the format: a format picked on purpose
        span = args[at]
        expr = src.bare[span[0] : span[1]]
        if _literal(src, span) or _CONSTANT.fullmatch(expr) or _TRANSLATED.match(expr):
            continue
        if not expr.strip() or "?" in expr or src.literal(*span) is not None:
            continue
        yield start, _name(src, span)


def _format(src: Source) -> Iterator[Found]:
    origins: Origins | None = None
    for start, name in _format_args(src):
        origins = origins or Origins(src)
        quiet = name and (origins.fixed(name, start) or origins.from_elsewhere(name, start))
        if quiet and not (origins.returned and origins.outside(name or "", start)):
            continue  # it only holds fixed text, or comes from another file (Opengrep's)
        yield src.found("own-c-format", start)
    for m in _VPRINTF.finditer(src.bare):
        args = _args_at(src, m.end() - 1)
        at = _VFORMAT_ARG[m.group("f")]
        if len(args) == at + 2 and (name := _name(src, args[at])):
            origins = origins or Origins(src)
            if origins.outside(name, m.start()):
                yield src.found("own-c-format", m.start())


# --- a shell command with text pasted in --------------------------------------------------------
# system(3) and popen(3) hand the text to /bin/sh -c; the exec(3) and Windows _spawn calls do the
# same when the program is a shell and "-c" (or cmd.exe's "/c") comes before the text, in their
# list form (execl, _spawnl) and their array form (execv with char *args[] = {...}). The names
# may be the file's own #defines for them; the text may come from another function of the file.

# call -> (index of the program, whether the arguments come as an array after it)
_SHELL_CALLS = dict.fromkeys(("system", "popen", "_popen", "_wsystem", "_wpopen"), (-1, False))
_SHELL_CALLS.update(
    dict.fromkeys(
        ("execl", "execlp", "execle", "_execl", "_execlp", "_execle", "_wexecl", "_wexeclp"),
        (0, False),
    )
)
_SHELL_CALLS.update(dict.fromkeys(("execv", "execvp", "execve", "execvpe", "_execv", "_execvp",
                                   "_wexecv", "_wexecvp"), (0, True)))  # fmt: skip
_SHELL_CALLS.update(
    dict.fromkeys(("_spawnl", "_spawnlp", "_wspawnl", "_wspawnlp", "spawnl", "spawnlp"), (1, False))
)
_SHELL_CALLS.update(dict.fromkeys(("_spawnv", "_spawnvp", "_wspawnv", "_wspawnvp"), (1, True)))
# "sh", "/bin/sh", "/usr/bin/env bash" is not one (env runs the next word), cmd.exe by any path.
_SHELL_PROGRAM = re.compile(r"(?i)(?:.*[/\\])?(?:sh|bash|zsh|dash|ksh|ash|cmd(?:\.exe)?)|%comspec%")
_RUN_TEXT = re.compile(r"-[a-z]*c|/[cCkK]")  # sh -c, bash -lc, cmd.exe /c


def _is(origins: Origins, span: Span, rx: re.Pattern[str]) -> bool:
    """The argument is (or #defines to) a string literal the pattern matches in full."""
    text = origins.src.clean[span[0] : span[1]].strip()
    values = [literal_value(v) for v in resolve(origins.defs, text)]
    return any(v is not None and rx.fullmatch(v) for v in values)


def _command(origins: Origins, call: str, args: list[Span], at: int) -> Span | None:
    """The argument holding the shell's command text, or None when this is no shell call."""
    program, array = _SHELL_CALLS[call]
    if program < 0:
        return args[0] if args else None
    if len(args) <= program or not _is(origins, args[program], _SHELL_PROGRAM):
        return None
    if not array:
        rest = list(range(program + 2, len(args) - 1))
        flag = next((i for i in rest if _is(origins, args[i], _RUN_TEXT)), None)
        return args[flag + 1] if flag is not None else None
    if len(args) <= program + 1 or not (name := plain_name(origins.src, args[program + 1])):
        return None
    src = origins.src
    a = function_start(src, at)
    found = list(re.finditer(rf"\b{re.escape(name)}\s*\[[^\]]*\]\s*=\s*\{{", src.bare[a:at]))
    if not found:
        return None
    items = _args_at(src, a + found[-1].end() - 1)
    flag = next((i for i, x in enumerate(items[:-1]) if _is(origins, x, _RUN_TEXT)), None)
    return items[flag + 1] if flag is not None else None


def _shell_args(src: Source, origins: Origins) -> Iterator[tuple[int, str | None, bool]]:
    """(start, the variable holding the command or None, whether text is joined to it with +)
    of each call that hands a shell a command that is not fixed text."""
    names = {a: real for a, real in _aliases(src, _SHELL_CALLS).items()}
    names.update({c: c for c in _SHELL_CALLS})
    rx = rf"(?<![\w$.>:])(?:std\s*::\s*)?({'|'.join(map(re.escape, names))})\s*\("
    for m in re.finditer(rx, src.bare):
        args = _args_at(src, m.end() - 1)
        span = _command(origins, names[m.group(1)], args, m.start())
        if span is None or _literal(src, span):
            continue
        expr = src.bare[span[0] : span[1]]
        cast = re.match(r"\s*\(\s*(?:const\s+)?\w+\s*\*+\s*\)", expr)  # (char *)job
        name = _name(src, (span[0] + cast.end(), span[1]) if cast else span)
        if name in origins.defs:
            name = resolve(origins.defs, name)[0]  # #define COMMAND_ARG3 data
            if not re.fullmatch(r"[A-Za-z_]\w*", name):
                continue
        joined = "+" in expr and re.search(r"[A-Za-z_]", expr.replace('"', "")) is not None
        yield m.start(), name, joined


def _shell(src: Source) -> Iterator[Found]:
    origins = Origins(src)
    for start, name, joined in _shell_args(src, origins):
        if joined or (name and origins.outside(name, start)):
            yield src.found("own-c-shell", start)


def sink_names(src: Source, origins: Origins) -> Iterator[tuple[str, str, int]]:
    """(rule, variable, start) of each shell command and printf-style format held in a plain
    variable: what own_c_cross follows into the program's other files."""
    for start, name, joined in _shell_args(src, origins):
        if name and not joined:
            yield "own-c-shell", name, start
    for start, name in _format_args(src):
        if name:
            yield "own-c-format", name, start
    for m in _VPRINTF.finditer(src.bare):  # a va_list wrapper: only what callers hand in counts
        args = _args_at(src, m.end() - 1)
        at = _VFORMAT_ARG[m.group("f")]
        if len(args) == at + 2 and (name := _name(src, args[at])):
            yield "own-c-format", name, m.start()


# --- certificate checks off ---------------------------------------------------------------------
# libcurl CURLOPT_SSL_VERIFYPEER / VERIFYHOST, OpenSSL SSL_CTX_set_verify(SSL_VERIFY_NONE) on a
# client (on a server it only means no client certificate is asked for), mbedTLS authmode, cpr
# VerifySsl, cpp-httplib enable_server_certificate_verification, Qt QSslSocket::VerifyNone, the
# ESP32 WiFiClientSecure setInsecure(). A value from the program's own option is left alone.

_TLS = re.compile(
    r"\bcurl_easy_setopt\s*\([^;]*?,\s*CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0L?|false|FALSE)\s*\)"
    r"|\bcpr\s*::\s*VerifySsl\s*[{(]\s*false\s*[})]"
    r"|\.\s*enable_server_certificate_verification\s*\(\s*false\s*\)"
    r"|\bQSslSocket\s*::\s*VerifyNone\b"
    r"|\.\s*setInsecure\s*\(\s*\)"
)
_VERIFY_NONE = re.compile(
    r"\bSSL_(?:CTX_)?set_verify\s*\([^;,]*,\s*SSL_VERIFY_NONE\b"
    r"|\bmbedtls_ssl_conf_authmode\s*\([^;,]*,\s*MBEDTLS_SSL_VERIFY_NONE\b"
)
_CLIENT = re.compile(
    r"\bSSL_connect\b|_client_method\b|SSL_set_tlsext_host_name|BIO_new_ssl_connect"
    r"|MBEDTLS_SSL_IS_CLIENT"
)
_SERVER = re.compile(r"\bSSL_accept\b|_server_method\b|MBEDTLS_SSL_IS_SERVER")


def _tls(src: Source) -> Iterator[Found]:
    for m in _TLS.finditer(src.bare):
        yield src.found("own-c-tls", m.start())
    if _CLIENT.search(src.bare) and not _SERVER.search(src.bare):
        for m in _VERIFY_NONE.finditer(src.bare):
            yield src.found("own-c-tls", m.start())


# --- temporary file names -----------------------------------------------------------------------
# tmpnam(3), tempnam(3), mktemp(3): "Never use these functions. Use mkstemp(3) or tmpfile(3)."

_TMP_CALLS = ("tmpnam", "tmpnam_r", "tempnam", "mktemp", "_mktemp", "_tempnam", "_wtmpnam",
              "_wtempnam", "_wmktemp")  # fmt: skip
_TMPNAM = re.compile(rf"(?<![\w$.>:])(?:std\s*::\s*)?(?:{'|'.join(_TMP_CALLS)})\s*\(")


def _tmpfile(src: Source) -> Iterator[Found]:
    starts = [m.start() for m in _TMPNAM.finditer(src.bare)]
    if alias := _aliases(src, _TMP_CALLS):  # #define TMPNAM tmpnam
        rx = rf"(?<![\w$.>:])(?:{'|'.join(map(re.escape, alias))})\s*\("
        starts += [m.start() for m in re.finditer(rx, src.bare)]
    for at in starts:
        # open(name, O_CREAT | O_EXCL) right after fails if another program made the file first
        _, b = src.lines.span(src.line(at), src.line(at) + 15)
        if not re.search(r"\b_?O_EXCL\b", src.bare[at:b]):
            yield src.found("own-c-tmpfile", at)


def _across(src: Source) -> Iterator[Found]:
    """Text from outside handed to another file's function that runs it as a shell command or
    uses it as a format (own_c_cross)."""
    from worker.jobs.code_patterns.own_c_cross import cross

    if src.repo is not None and src.repo.c_program is not None:
        yield from cross(src, Origins(src))


_CHECKS: tuple[Check, ...] = (_gets, _copies, _memcpy, _format, _shell, _tls, _tmpfile, _across)


def _read(check: Check) -> Check:
    def run(src: Source) -> Iterable[Found]:
        return () if left_alone(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"gets|(?:str|wcs)(?:n)?cpy|(?:str|wcs)(?:n)?cat|sprintf|scanf|mem(?:cpy|move)|CopyMemory"
    r"|printf|syslog|\berrx?\b|\bwarnx?\b|system|popen|exec[lv]|spawn[lv]|VERIFY|VerifySsl"
    r"|certificate_verification|VerifyNone|setInsecure|tmpnam|tempnam|mktemp|\bw?cin\b"
    r"|\brecv|fgetw?s|getenv|fread"  # outside text handed to another file (_across)
)
MODULE = Module(checks={"c": tuple(_read(c) for c in _CHECKS)}, words={"c": _WORDS})
