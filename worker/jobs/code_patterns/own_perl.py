"""SecFlash's own line rules for Perl (.pl, .pm, .cgi, .psgi): a command run through the shell
(system or exec with one string, backticks and qx, open with a pipe), open with two arguments,
eval of a string, DBI SQL text with values pasted in, and, when request data is followed to them
(CGI.pm, Mojolicious, Dancer2, Catalyst, Plack, a CGI script's environment), file paths, outgoing
requests and Storable or YAML loading; certificate checks switched off and CGI::Carp's error page
for visitors. Written from perldoc (perlfunc, perlsec, perlop, perlipc), the DBI, CGI, Storable,
LWP::UserAgent, IO::Socket::SSL, HTTP::Tiny and Mojolicious docs; none comes from another
scanner's rule set. Tests (t/, .t) and copied-in code are left alone.
Uses: re, .own (Module), .own_follow, .own_text, .own_script_lang. Used by: .own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_script_lang import left_alone
from worker.jobs.code_patterns.own_text import calls_of, close_of, split_top

Check = Callable[[Source], Iterable[Found]]
Span = tuple[int, int]
MAX_PLACES = 100
_WORD = r"(?<![\w$@%&>:])"  # a Perl word of its own: not $system, ->open or Foo::eval
_DYNAMIC = re.compile(r"\$\w|\$\{")  # a scalar read or expanded in the expression
# A low-precedence operator ends the arguments of a call written without brackets.
_LOW = re.compile(r"\s(?:or|and|unless|if|until|while|foreach|for)\b|\|\||&&")


def _arguments(src: Source, at: int) -> list[Span] | None:
    """The arguments of the call whose name ends at `at`: inside its brackets, or, written
    without them (system "ls $d";), up to the end of the statement or a low-precedence or/if."""
    i = at
    while i < len(src.bare) and src.bare[i] in " \t\n":
        i += 1
    if src.bare[i : i + 1] == "(":
        close = close_of(src.bare, i)
        return split_top(src.bare, i + 1, close) if close > 0 else None
    end = src.statement(i)[1]
    low = _LOW.search(src.bare, i, end)
    return split_top(src.bare, i, low.start() if low else end)


def _quoted(src: Source, span: Span) -> str | None:
    """The inside of a string literal at the span, with its variables written as they are."""
    text = src.clean[span[0] : span[1]].strip()
    m = re.fullmatch(r"\"(.*)\"|'(.*)'|q[qx]?\s*[{(\[<](.*)[})\]>]", text, re.S)
    return next((g for g in m.groups() if g is not None), "") if m else None


# --- a command run through the shell ------------------------------------------------------------
# perlfunc system/exec: with one argument "the argument is checked for shell metacharacters" and
# handed to /bin/sh -c; with a list it runs the program directly. perlop: `...` and qx// run a
# shell command. perlfunc open: a two-argument open whose name starts or ends with | runs a command
# ("-|" and "|-" with one string do the same); perlsec warns about both.

_SYSTEM = re.compile(_WORD + r"(?:system|exec)\b(?!\s*=>)")
_OPEN = re.compile(_WORD + r"open\b(?!\s*=>)")
_BACKTICK = re.compile(r"`[^`]*`")
_QX = re.compile(r"(?<![\w$@%&*>:-])qx\s*(?P<o>[^\w\s])")
_SHELL_SAFE = calls_of(r"quotemeta|shell_quote|String::ShellQuote::shell_quote|int")
_FIXED_MODE = re.compile(r"\+?[<>]|>>|\+?<:\w+|\+?[<>]:[\w()-]+")
_PAIRS = {"(": ")", "{": "}", "[": "]", "<": ">"}


def _shell(src: Source) -> Iterator[Found]:
    for m in _SYSTEM.finditer(src.bare):
        args = _arguments(src, m.end()) if src.is_code(m.start()) else None
        if not args or len(args) != 1:
            continue
        a, b = args[0]
        if src.bare[a:b].strip().startswith("{") or not _DYNAMIC.search(src.bare[a:b]):
            continue  # system { $prog } @list, or a fixed command
        yield src.found("own-pl-shell", m.start(), src.dirty(a, b, _SHELL_SAFE))
    for m in _BACKTICK.finditer(src.bare):
        if src.is_code(m.start()) and _DYNAMIC.search(m.group(0)):
            yield src.found("own-pl-shell", m.start(), src.dirty(*m.span(), _SHELL_SAFE))
    for m in _QX.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        o = m.start("o")
        pair = _PAIRS.get(m.group("o"))
        end = close_of(src.clean, o) if pair else src.clean.find(m.group("o"), o + 1)
        if end > 0 and _DYNAMIC.search(src.bare[o:end]):
            yield src.found("own-pl-shell", m.start(), src.dirty(o, end, _SHELL_SAFE))


def _open(src: Source) -> Iterator[Found]:
    for m in _OPEN.finditer(src.bare):
        args = _arguments(src, m.end()) if src.is_code(m.start()) else None
        if not args or len(args) < 2:
            continue
        if len(args) == 2:
            a, b = args[1]
            if not _DYNAMIC.search(src.bare[a:b]):
                continue
            inside = _quoted(src, args[1])
            origin = src.dirty(a, b, _SHELL_SAFE)
            if inside is not None and (inside.rstrip().endswith("|") or inside.lstrip()[:1] == "|"):
                yield src.found("own-pl-shell", m.start(), origin)
            elif inside is None or not re.match(r"\s*(?:\+?[<>]|>>)", inside):
                yield src.found("own-pl-open2", m.start(), origin)
            continue
        mode = (_quoted(src, args[1]) or "").strip()
        a, b = args[2]
        if mode in ("-|", "|-") and len(args) == 3 and _DYNAMIC.search(src.bare[a:b]):
            yield src.found("own-pl-shell", m.start(), src.dirty(a, b, _SHELL_SAFE))
        elif _FIXED_MODE.fullmatch(mode or "x") and (origin := src.dirty(a, b, _PATH_SAFE)):
            yield src.found("own-pl-path", m.start(), origin)


# --- eval of a string ---------------------------------------------------------------------------
# perlfunc eval: "eval EXPR" parses and runs the text; "eval BLOCK" is Perl's try and runs nothing
# new. Loading a module by a name held in a variable (eval "require $class") is reported only
# when the name comes from the request.

_EVAL = re.compile(_WORD + r"eval\b(?!\s*[{;)])")


def _eval(src: Source) -> Iterator[Found]:
    for m in _EVAL.finditer(src.bare):
        args = _arguments(src, m.end()) if src.is_code(m.start()) else None
        if not args:
            continue
        a, b = args[0]
        if not _DYNAMIC.search(src.bare[a:b]):
            continue
        origin = src.dirty(a, b)
        inside = _quoted(src, args[0]) or ""
        if origin or not _own_name(inside):
            yield src.found("own-pl-eval", m.start(), origin)


def _own_name(inside: str) -> bool:
    """The text only loads a module by a name, or puts code in the caller's own package
    ("package $caller; use Role::Tiny; 1"): no value from anywhere else is in it."""
    if re.match(r"\s*(?:require|use|no)\s+\$\w+\s*;?\s*(?:1\s*;?\s*)?$", inside):
        return True
    return bool(re.match(r"\s*package\s+\$\w+\s*;", inside)) and not re.search(
        r"\$(?!(?:caller|class|pkg|package|self|module)\b)\w", inside
    )


# --- SQL text for DBI ---------------------------------------------------------------------------
# DBI: do, prepare and the select* helpers take the statement as their first argument; values go
# in as ? placeholders with bind values, or through $dbh->quote. Request data pasted in is
# medium (and followed); any other value pasted into SQL text is info.

_DBI = re.compile(
    r"->\s*(?:do|prepare|prepare_cached|selectrow_array|selectrow_arrayref|selectrow_hashref"
    r"|selectall_arrayref|selectall_hashref|selectall_array|selectcol_arrayref)\s*\("
)
_SQL_SAFE = calls_of(r"[$\w]*\s*->\s*(?:quote|quote_identifier)|int")
_SQL_WORDS = re.compile(
    r"(?i)\b(?:select|insert|update|delete|replace|create|drop|alter|truncate|merge)\b"
)


def _pasted(src: Source, a: int, b: int) -> bool:
    """SQL text at [a, b) (or in the variable there, as last set above) with a value pasted in."""
    expr = src.bare[a:b]
    name = re.fullmatch(r"\s*(\$\w+)\s*", expr)
    if name:
        sets = src.assignments(name.group(1), a)
        if not sets:
            return False
        a, b = sets[0][1], sets[0][2]
        expr = src.bare[a:b]
    plain = re.sub(r"\$\w+\s*->\s*quote(?:_identifier)?\s*\([^()]*\)", "", expr)
    pasted = [n for n in re.findall(r"\$\w+", plain) if not _made_safe(src, n, a)]
    return bool(pasted) and bool(_SQL_WORDS.search(src.clean[a:b]))


_SAFE_VALUE = re.compile(r"->\s*quote(?:_identifier)?\s*\(|^\s*int\s*\(|=~|^\s*\d+\s*$")


def _made_safe(src: Source, name: str, at: int) -> bool:
    """The variable was last set to a quoted value, a number or a regex capture."""
    sets = src.assignments(name, at)
    return bool(sets) and bool(_SAFE_VALUE.search(src.bare[sets[0][1] : sets[0][2]]))


def _sql(src: Source) -> Iterator[Found]:
    for call in src.calls(_DBI):
        if not call.args:
            continue
        a, b = call.args[0]
        if origin := src.dirty(a, b, _SQL_SAFE):
            yield src.found("own-pl-sql", call.start, origin)
        elif _pasted(src, a, b):
            yield src.found("own-pl-sql-built", call.start)


# --- request data into a file path, an outgoing request or a loader -----------------------------
# perlfunc unlink/opendir/rmdir/mkdir, File::Slurp, Path::Tiny, File::Copy, Mojolicious
# reply->file, Dancer2 send_file, Catalyst serve_static_file; LWP::Simple and LWP::UserAgent,
# HTTP::Tiny, Mojo::UserAgent, HTTP::Request; Storable thaw/retrieve ("do not accept Storable
# documents from untrusted sources") and YAML's Load (which can bless objects).

_PATH_SAFE = calls_of(r"basename|File::Basename::basename|int")
_PATH_CALLS = re.compile(
    _WORD + r"(?:unlink|opendir|rmdir|mkdir|read_file|write_file|send_file|copy|move|slurp"
    r"|File::Slurp::read_file|File::Slurp::slurp|File::Copy::copy)\s*\(|->\s*(?:slurp|slurp_utf8"
    r"|spew|serve_static_file|file|move_to)\s*\("
)
_FETCHES = re.compile(
    _WORD + r"(?:get|getstore|getprint|head|mirror|LWP::Simple::get)\s*\("
    r"|\$\w*(?:ua|agent|http|client|lwp|mech|tiny|browser)\w*\s*->\s*(?:get|post|put|head"
    r"|delete|patch|request|mirror)\s*\("
    r"|->\s*new\s*(?:\([^()]*\))?\s*->\s*(?:get|post|request)\s*\("
    r"|HTTP::Request\s*->\s*new\s*\("
)
_LOADERS = re.compile(
    _WORD + r"(?:Storable::)?(?:thaw|retrieve|fd_retrieve)\s*\(|YAML(?:::XS|::Syck)?::Load\s*\("
)


def _followed(src: Source) -> Iterator[Found]:
    for rx, rule, safe in (
        (_PATH_CALLS, "own-pl-path", _PATH_SAFE),
        (_FETCHES, "own-pl-ssrf", None),
        (_LOADERS, "own-pl-deserialize", None),
    ):
        for call in src.calls(rx):
            for a, b in call.args[:2]:
                if origin := src.dirty(a, b, safe):
                    yield src.found(rule, call.start, origin)
                    break


# --- certificate checks off, and error details for visitors -------------------------------------
# LWP::UserAgent ssl_opts verify_hostname and PERL_LWP_SSL_VERIFY_HOSTNAME, IO::Socket::SSL
# SSL_verify_mode (SSL_VERIFY_NONE on a server only means no client certificate is asked for),
# HTTP::Tiny verify_SSL, Mojo::UserAgent insecure. CGI::Carp fatalsToBrowser sends every error,
# with file names and lines, to the visitor's browser.

_TLS = re.compile(
    r"""\bverify_hostname['"]?\s*=>\s*['"]?0\b"""
    r"""|\bSSL_verify_mode['"]?\s*=>\s*(?:['"]?0\b|(?:IO::Socket::SSL::)?SSL_VERIFY_NONE\b)"""
    r"""|\bPERL_LWP_SSL_VERIFY_HOSTNAME['"]?\s*\}\s*=\s*['"]?0\b"""
    r"""|\bverify_SSL['"]?\s*=>\s*['"]?0\b|->\s*insecure\s*\(\s*1\s*\)"""
)
_SERVER_SIDE = re.compile(
    r"SSL_server['\"]?\s*=>\s*1|\bListen['\"]?\s*=>|LocalPort|SSL_startHandshake"
)
_OPTION = re.compile(r"""['"][\w-]+(?:\|[\w-]+)+[=:!+]?\w*['"]\s*=>""")
_FATALS = re.compile(r"\buse\s+CGI::Carp\b[^;]*\bfatalsToBrowser\b")


def _switches(src: Source) -> Iterator[Found]:
    for m in _TLS.finditer(src.clean):
        if m.group(0).startswith("SSL_verify") and _SERVER_SIDE.search(
            src.window(src.line(m.start()), 8, 8, clean=True)
        ):
            continue
        if _OPTION.search(src.window(src.line(m.start()), 0, 0, clean=True)):
            continue  # the user's own --insecure option of a command-line tool (Getopt spec)
        yield src.found("own-pl-tls", m.start())
    for m in _FATALS.finditer(src.clean):
        yield src.found("own-pl-debug", m.start())


_CHECKS: tuple[Check, ...] = (_shell, _open, _eval, _sql, _followed, _switches)


def _read(check: Check) -> Check:
    def run(src: Source) -> Iterable[Found]:
        return () if left_alone(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"system|exec|open|eval|qx|`|->|thaw|retrieve|Load|verify|SSL_|insecure|fatalsToBrowser"
    r"|unlink|opendir|rmdir|mkdir|read_file|send_file|get|copy|move"
)
MODULE = Module(checks={"perl": tuple(_read(c) for c in _CHECKS)}, words={"perl": _WORDS})
