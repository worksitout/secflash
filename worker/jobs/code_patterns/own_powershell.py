"""SecFlash's own line rules for PowerShell scripts and modules (.ps1, .psm1): a script downloaded
and run as it comes (iex (iwr ...), irm ... | iex); Invoke-Expression of a value from outside (a
web request in an Azure Function, Pode or HttpListener, followed through the script's variables,
or the script's own parameters, $args, Read-Host and the environment); a command line built from
such a value and run through cmd, PowerShell or a Unix shell; SQL text for Invoke-Sqlcmd or a
SqlCommand with a value pasted in; certificate checks switched off; passwords given to
ConvertTo-SecureString as plain text; passwords, tokens and keys written into the script.
Pester tests, examples and copied-in code are left alone. Written from Microsoft's PowerShell
docs (links beside each rule); none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_script_lang (left_alone),
.plain_words, worker.jobs.secret_triage. Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_script_lang import left_alone
from worker.jobs.code_patterns.plain_words import plain_word
from worker.jobs.secret_triage import is_placeholder

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100
_PESTER = re.compile(r"(?i)\.tests\.ps1$")
_REQUEST_PARAMS = {"request", "triggermetadata", "webevent", "context"}
_PARAM_BLOCK = re.compile(r"(?i)(?<![\w-])param\s*\(")


def _outside(src: Source) -> re.Pattern[str]:
    """What comes from outside the script itself: its own parameters (the param() blocks), $args,
    $input, Read-Host and the environment. Not request data: what it reaches is reported without
    a path."""
    names: set[str] = set()
    for call in src.calls(_PARAM_BLOCK):
        for m in re.finditer(r"\$([A-Za-z_]\w*)", src.bare[call.open : call.close]):
            if m.group(1).lower() not in _REQUEST_PARAMS:
                names.add(re.escape(m.group(1)))
    alts = [r"\$(?:args|input)\b", r"(?<![\w-])Read-Host\b", r"\$env:\w+"]
    if names:
        alts.append(rf"\$(?:{'|'.join(sorted(names))})\b")
    return re.compile("(?i)" + "|".join(alts))


def _line(src: Source, at: int) -> tuple[int, int]:
    """The rest of the statement from an offset: to the end of the line, or of its brackets."""
    return at, src.statement(at)[1]


# --- a script downloaded and run as it comes ------------------------------------------------------
# https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/invoke-expression :
# Invoke-Expression runs a string as a command; Invoke-WebRequest / Invoke-RestMethod (iwr, irm,
# and curl and wget in Windows PowerShell 5.1) and WebClient.DownloadString fetch it.

_FETCH = (
    r"(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|\.\s*DownloadString"
    r"|\.\s*DownloadData)"
)
_IEX = r"(?:iex|Invoke-Expression)"
_DOWNLOAD_RUN = (
    re.compile(rf"(?i)(?<![\w-]){_IEX}\b[^\n;|]*?(?<![\w-]){_FETCH}\b"),
    re.compile(rf"(?i)(?<![\w-]){_FETCH}\b[^\n;]*\|\s*{_IEX}\b"),
    re.compile(rf"(?i)\[scriptblock\]\s*::\s*Create\s*\(\s*\(*\s*(?:{_FETCH}\b|\(?New-Object\b)"),
)


def _download_run(src: Source) -> Iterator[Found]:
    for rx in _DOWNLOAD_RUN:
        for m in rx.finditer(src.bare):
            yield src.found("own-ps-download-run", m.start())


def _downloads(src: Source, a: int, b: int) -> bool:
    return any(rx.search(src.bare, max(0, a - 200), b) for rx in _DOWNLOAD_RUN)


# --- Invoke-Expression of a value from outside ----------------------------------------------------

_IEX_CALL = re.compile(rf"(?i)(?<![\w-]){_IEX}\b(?:[ \t]+-Command)?[ \t]+(?=\S)")
_IEX_PIPED = re.compile(rf"(?i)(?P<value>\$[\w:]+)\s*\|\s*{_IEX}\b")


def _iex(src: Source) -> Iterator[Found]:
    outside = _outside(src)
    spans = [_line(src, m.end()) for m in _IEX_CALL.finditer(src.bare)]
    spans += [m.span("value") for m in _IEX_PIPED.finditer(src.bare)]
    for a, b in spans:
        if _downloads(src, a, b):
            continue  # own-ps-download-run
        if origin := src.dirty(a, b):
            yield src.found("own-ps-iex", a, origin)
        elif src.dirty(a, b, sources=outside):
            yield src.found("own-ps-iex", a)


# --- a command line run through a shell -----------------------------------------------------------
# cmd.exe /c, powershell -Command, bash -c and sh -c run the rest as shell code;
# https://learn.microsoft.com/powershell/module/microsoft.powershell.management/start-process
# hands -ArgumentList to the program it starts. The call operator & with a program from the request
# lets the request pick the program.

_SHELL_LINE = re.compile(
    r"(?i)(?<![\w.-])(?:cmd(?:\.exe)?['\"]?\s+/c|(?:powershell|pwsh)(?:\.exe)?['\"]?(?:\s+-\w+)*?\s+-(?:Command|c)"
    r"|(?:bash|sh)\s+-c)[ \t]+(?=\S)"
)
_START_PROCESS = re.compile(
    r"(?i)(?<![\w-])Start-Process\b[^\n]*?\b(?:cmd|powershell|pwsh|bash|sh)(?:\.exe)?\b[^\n]*?"
    r"-ArgumentList\s+"
)
_PROCESS_START = re.compile(r"(?i)\[(?:System\.)?Diagnostics\.Process\]\s*::\s*Start\s*\(")
_CALL_OPERATOR = re.compile(r"(?m)(?:^|[;{(|])\s*&\s*(?=\$)")
# A line that is only a quoted text (an element of the lines of a script being written out, as
# a shim or a .cmd file): nothing on it runs here.
_TEXT_LINE = re.compile(r"""\s*(?:"(?:[^"`\n]|`.|"")*"|'(?:[^'\n]|'')*')\s*,?\s*$""")


def _shell(src: Source) -> Iterator[Found]:
    outside = _outside(src)
    # The program may be written in quotes ("cmd.exe" /c ...): found in the text with strings.
    spans = [
        (m.start(), *_line(src, m.end()))
        for m in _SHELL_LINE.finditer(src.clean)
        if not _TEXT_LINE.match(src.window(src.line(m.start()), 0, 0, clean=True))
    ]
    spans += [(m.start(), *_line(src, m.end())) for m in _START_PROCESS.finditer(src.clean)]
    for call in src.calls(_PROCESS_START):
        if len(call.args) >= 2 and re.search(
            r"(?i)cmd|powershell|pwsh|bash|\bsh\b", src.clean[call.args[0][0] : call.args[0][1]]
        ):
            spans.append((call.start, *call.args[1]))
    for at, a, b in spans:
        if origin := src.dirty(a, b):
            yield src.found("own-ps-shell", at, origin)
        elif src.dirty(a, b, sources=outside):
            yield src.found("own-ps-shell", at)
    for m in _CALL_OPERATOR.finditer(src.bare):
        name = re.match(r"\$[\w:]+", src.bare[m.end() :])
        if name and (origin := src.dirty(m.end(), m.end() + name.end())):
            yield src.found("own-ps-shell", m.end(), origin)


# --- SQL text with a value pasted in --------------------------------------------------------------
# https://learn.microsoft.com/powershell/module/sqlserver/invoke-sqlcmd : -Query is the text;
# -Variable, or a SqlCommand with Parameters.AddWithValue, keeps values apart.

_SQL = re.compile(
    r"(?i)(?<![\w-])Invoke-Sqlcmd\b[^\n]*?-Query\s+"
    r"|\.\s*CommandText\s*=\s*"
    r"|New-Object\s+(?:System\.Data\.SqlClient\.|Microsoft\.Data\.SqlClient\.)?SqlCommand\s*"
    r"(?:-ArgumentList\s*)?\(?\s*"
)


def _pasted(src: Source, a: int, b: int) -> bool:
    """A variable or a $(...) in the text at [a, b): an expandable string's hole or a + $x."""
    return bool(re.search(r"\$[A-Za-z_({]", src.bare[a:b]))


def _sql(src: Source) -> Iterator[Found]:
    for m in _SQL.finditer(src.bare):
        a, b = _line(src, m.end())
        value = re.match(r"\"(?:`.|\"\"|[^\"`])*\"|\$[\w:]+(?:\s*\+\s*\S+)*", src.bare[a:b])
        if value is None:
            continue
        b = a + value.end()
        if not _pasted(src, a, b) and not value.group(0).startswith("$"):
            continue
        if origin := src.dirty(a, b):
            yield src.found("own-ps-sql", m.start(), origin)
        elif value.group(0).startswith('"') or "+" in value.group(0):
            yield src.found("own-ps-sql-built", m.start())
        else:
            name = value.group(0).split()[0]
            for _, va, vb, _ in src.assignments(name, a)[:1]:
                if _pasted(src, va, vb):
                    yield src.found("own-ps-sql-built", m.start())


# --- certificate checks switched off --------------------------------------------------------------
# https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/invoke-webrequest
# (-SkipCertificateCheck) and .NET's ServicePointManager.ServerCertificateValidationCallback.

_TLS = re.compile(
    r"(?i)ValidationCallback\s*=\s*(?:\[[\w.]+\]\s*)?\{\s*(?:param\s*\([^)]*\)\s*)?(?:return\s+)?"
    r"\$true\s*;?\s*\}"
    r"|(?<![\w-])-SkipCertificateCheck\b(?!\s*:\s*\$false)"
    r"|\]\s*::\s*CertificatePolicy\s*=\s*New-Object\s+\w*Trust\w*"
)
_LOCAL = re.compile(r"(?i)localhost|127\.0\.0\.1|\[::1\]")


def _tls(src: Source) -> Iterator[Found]:
    for m in _TLS.finditer(src.bare):
        if not _LOCAL.search(src.window(src.line(m.start()), 0, 0, clean=True)):
            yield src.found("own-ps-tls-off", m.start())


# --- passwords as plain text and secrets written in -----------------------------------------------
# https://learn.microsoft.com/powershell/module/microsoft.powershell.security/convertto-securestring
# : -AsPlainText with a literal puts the password in the script.

_SECURE = re.compile(r"(?i)(?<![\w-])ConvertTo-SecureString\b")
_LITERAL = re.compile(r"(?:-String\s+)?(?P<v>'(?:''|[^'\n])*'|\"[^\"\n$`]*\")")
_SECRET_SET = re.compile(
    r"(?im)^[ \t]*\$(?:env:|script:|global:)?(?P<name>\w*(?:password|passwd|secret|token|apikey"
    r"|api_key|accesskey|access_key|privatekey|private_key|clientsecret)\w*)\s*=\s*"
    r"(?P<v>'(?:''|[^'\n])*'|\"[^\"\n$`]*\")"
)
_SECRET_ARG = re.compile(
    r"(?i)(?<![\w-])-(?:Password|ApiKey|Token|Secret|ClientSecret|AccessKey)\s+"
    r"(?P<v>'(?:''|[^'\n])*'|\"[^\"\n$`]*\")"
)
_NOT_A_SECRET = re.compile(
    r"(?i)(?:file|path|dir|url|uri|name|id|header|length|prompt|var|env|type|field|count|policy"
    r"|expir\w*)$"
)


def _literal(value: str, shortest: int = 6, spaces: bool = False) -> bool:
    """A real-looking value: long enough, not a stand-in, and (unless it is known to be a
    password, which may be a passphrase) one word."""
    text = value[1:-1]
    one_word = spaces or " " not in text.strip()
    return len(text) >= shortest and one_word and not is_placeholder(text)


def _passwords(src: Source) -> Iterator[Found]:
    for m in _SECURE.finditer(src.bare):
        a, b = _line(src, m.end())
        if not re.search(r"(?i)-AsPlainText\b", src.bare[a:b]):
            continue
        for lit in _LITERAL.finditer(src.clean, a, b):
            if src.clean[lit.start() - 1 : lit.start()] in (" ", "\t") and _literal(
                lit.group("v"), 4, spaces=True
            ):
                yield src.found("own-ps-password", m.start())
                break


def _secrets(src: Source) -> Iterator[Found]:
    for m in _SECRET_SET.finditer(src.clean):
        name, value = m.group("name"), m.group("v")
        if _NOT_A_SECRET.search(name) or plain_word(name, value[1:-1]):
            continue  # $privateKey = "Deleted": a status word, not the key
        if _literal(value):
            yield src.found("own-ps-secret", m.start("name"))
    for m in _SECRET_ARG.finditer(src.clean):
        if src.is_code(m.start()) and _literal(m.group("v")):
            yield src.found("own-ps-secret", m.start())


_CHECKS: tuple[Check, ...] = (_download_run, _iex, _shell, _sql, _tls, _passwords, _secrets)


def _read(check: Check) -> Check:
    def run(src: Source) -> Iterable[Found]:
        skip = left_alone(src.rel) or _PESTER.search(src.rel)
        return () if skip else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"(?i)iex|invoke-expression|cmd|powershell|pwsh|start-process|process\]|bash|\bsh\b|&\s*\$"
    r"|sql|commandtext|certificate|validationcallback|securestring|pass|secret|token|key"
)
MODULE = Module(
    checks={"powershell": tuple(_read(c) for c in _CHECKS)}, words={"powershell": _WORDS}
)
