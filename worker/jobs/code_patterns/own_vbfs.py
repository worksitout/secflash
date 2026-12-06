"""SecFlash's own line rules for VB.NET and F# on .NET, from the same Microsoft Learn pages as the
C# rules (own_dotnet.py), written for each language's syntax: a certificate check replaced by one
that accepts any (a callback that returns True, DangerousAcceptAnyServerCertificateValidator),
loaders that can build any object (BinaryFormatter and its kin, Json.NET's TypeNameHandling), MD5
or SHA-1 on a password, and DES, RC2, Triple DES or ECB. Opengrep follows VB.NET's request data
(sf-vb-*); Opengrep cannot read F#, so its request data (Giraffe, Falco, routef, ASP.NET Core) is
followed here into SQL, a command, a file path or HTML. Tests, generated designer files and build
output are left alone. None comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_text (close_of).
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import close_of

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100
PREFIX = {"vb": "own-vb", "fsharp": "own-fs"}

_SKIPPED = re.compile(
    r"(?i)(?:^|/)(?:tests?|[\w.]*\.tests?|specs?|obj|bin|my project)/|\.designer\.vb$"
    r"|tests?\.(?:vb|fs)$"
)

# --- certificate checks switched off -------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httpclienthandler
# .servercertificatecustomvalidationcallback and .dangerousacceptanyservercertificatevalidator .

_ACCEPT_ANY = re.compile(r"\bDangerousAcceptAnyServerCertificateValidator\b")
_CALLBACK = re.compile(
    r"\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback"
    r"|RemoteCertificateValidationCallback)\b\s*(?:=|<-|\()\s*"
)
# VB: Function(s, c, ch, e) True, or a Function whose body is Return True; F#: fun _ _ _ _ -> true.
_TRUE_LAMBDA = re.compile(
    r"(?i)\(?\s*(?:New\s+[\w.]+\s*\(\s*)?(?:Function\s*\([^()]*\)\s*True\b"
    r"|Function\s*\([^()]*\)\s*\n\s*Return\s+True\b|fun\b[^-\n]*->\s*true\b)"
)
_ADDRESS_OF = re.compile(r"(?i)(?:New\s+[\w.]+\s*\(\s*)?AddressOf\s+(\w+)")


def _always_true(src: Source, name: str) -> bool:
    body = rf"(?i)\bFunction\s+{re.escape(name)}\s*\([^()]*\)\s*As\s+Boolean\s*\n\s*Return\s+True\b"
    return bool(re.search(body, src.bare))


def _tls(src: Source) -> Iterator[Found]:
    for m in _ACCEPT_ANY.finditer(src.bare):
        yield src.found(f"{PREFIX[src.lang]}-tls-off", m.start())
    for m in _CALLBACK.finditer(src.bare):
        named = _ADDRESS_OF.match(src.bare, m.end())
        if _TRUE_LAMBDA.match(src.bare, m.end()) or (named and _always_true(src, named.group(1))):
            yield src.found(f"{PREFIX[src.lang]}-tls-off", m.start())


# --- loaders that build any object ---------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide
# and Json.NET's TypeNameHandling ("use TypeNameHandling.None unless ... a custom binder").

_FORMATTER = re.compile(
    r"(?i)\b(?:New\s+)?(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter"
    r"|ObjectStateFormatter)\s*\("
)
_DESERIALIZE = re.compile(r"\.\s*Deserialize\s*\(")
_TYPE_NAMES = re.compile(
    r"\bTypeNameHandling\s*(?:=|<-|:=)\s*TypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b"
)


def _loader(src: Source) -> Iterator[Found]:
    if _DESERIALIZE.search(src.bare):
        for m in _FORMATTER.finditer(src.bare):
            yield src.found(f"{PREFIX[src.lang]}-deserialize", m.start())
    for m in _TYPE_NAMES.finditer(src.bare):
        yield src.found(f"{PREFIX[src.lang]}-deserialize", m.start())


# --- MD5 or SHA-1 on a password, and broken ciphers ----------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/standard/security/cryptographic-services and
# .../system.security.cryptography.ciphermode (ECB "is not recommended").

_WEAK_HASH = re.compile(
    r"\b(?:MD5|SHA1)\s*\.\s*(?:Create|HashData)\s*\(|\b(?:New\s+|new\s+)?(?:MD5CryptoServiceProvider"
    r"|SHA1CryptoServiceProvider|SHA1Managed)\b|\bHashPasswordForStoringInConfigFile\b"
)
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field|box")
_CIPHER = re.compile(
    r"\b(?:DES|RC2|TripleDES)\s*\.\s*Create\s*\(|\b(?:DES|RC2|TripleDES)CryptoServiceProvider\b"
    r"|\bCipherMode\s*\.\s*ECB\b"
)


def _crypto(src: Source) -> Iterator[Found]:
    for m in _WEAK_HASH.finditer(src.bare):
        near = src.window(src.line(m.start()), 3, 3)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found(f"{PREFIX[src.lang]}-pwhash", m.start())
    for m in _CIPHER.finditer(src.bare):
        yield src.found(f"{PREFIX[src.lang]}-weak-cipher", m.start())


_CHECKS: tuple[Check, ...] = (_tls, _loader, _crypto)


# --- F#: request data followed into SQL, a command, a file path or HTML --------------------------
# Giraffe's HttpContext extensions (https://giraffe.wiki/docs), Falco's Request module, routef's
# typed route values and ASP.NET Core's request object. A value counts when it is read from the
# request on the line itself, or a let (or let!, or the Some of a match) above gave it one;
# int, Guid.Parse, Path.GetFileName and the HTML encoders clear it.

LOOK_BACK = 80  # lines above a call in which a let counts
_FS_SOURCE = re.compile(
    r"\b(?:ctx|context|httpContext|hc|c)\s*\.\s*(?:Request\s*\.\s*(?:Query|Form|Headers|Cookies"
    r"|Body|Path|QueryString|RouteValues)\b|(?:Try)?Get(?:QueryStringValue|FormValue"
    r"|RequestHeader|CookieValue|RouteValue)\b|Bind\w*|ReadBodyFromRequestAsync\b)"
    r"|\bRequest\s*\.\s*(?:get|map|bind|stream)(?:Query|Form|Route|Json|Body|Headers|Cookies)\w*"
)
_FS_LET = re.compile(
    r"(?m)^[ \t]*(?:let!?|use!?)\s+(?:mutable\s+)?(?P<name>[a-z_]\w*)(?:\s*:\s*[^=\n]+)?\s*="
    r"(?!=)(?P<rhs>[^\n]*)"
)
_FS_SOME = re.compile(r"\|\s*Some\s+(?P<name>[a-z_]\w*)\s*->")
_FS_MATCH = re.compile(r"\bmatch\s+(?P<on>[^\n]*?)\s+with\b")
_FS_ROUTEF = re.compile(
    r"\broutef\s+\"(?P<fmt>[^\"\n]*)\"\s+\(?\s*fun\s+\(?(?P<params>[\w\s,]+?)\)?\s*->"
)
_FS_MAPGET = re.compile(
    r"\bFunc\s*<\s*string\b[^>]*>\s*\(\s*fun\s+\(?(?P<params>[\w\s,:]+?)\)?\s*->"
)
# What turns a value into a number or a safe one: the call and its argument are blanked.
_FS_CLEAN = re.compile(
    r"\b(?:int|int64|uint|float|decimal|Int32\.Parse|Int64\.Parse|Guid\.Parse|Path\.GetFileName"
    r"|WebUtility\.HtmlEncode|HttpUtility\.HtmlEncode|encodedText)\s*(?=[(\w])"
)


def _fs_clean(text: str) -> str:
    """The text with each clearing call blanked with what it is handed: int (x.ToString()),
    Path.GetFileName name."""
    out = text
    for m in _FS_CLEAN.finditer(text):
        if text[m.end()] == "(":
            end = close_of(text, m.end())
        else:
            arg = re.match(r"[\w.]+", text[m.end() :])
            end = m.end() + (arg.end() - 1 if arg else 0)
        if end > 0:
            out = out[: m.start()] + " " * (end + 1 - m.start()) + out[end + 1 :]
    return out


_FS_SINKS = {
    "sql": re.compile(
        r"\b(?:new\s+)?(?:SqlCommand|NpgsqlCommand|SqliteCommand|SQLiteCommand|MySqlCommand"
        r"|OracleCommand|SqlDataAdapter)\s*\(|\.\s*(?:Query|QueryAsync|QueryFirst\w*|QuerySingle\w*"
        r"|Execute|ExecuteAsync|ExecuteScalar\w*|FromSqlRaw|ExecuteSqlRaw\w*)\s*(?:<[^<>\n]*>)?\s*\("
        r"|\.\s*CommandText\s*<-|\bSql\s*\.\s*query\b|\bDb\s*\.\s*newCommand\b"
    ),
    "shell": re.compile(
        r"\bProcess\s*\.\s*Start\s*\(|\b(?:new\s+)?ProcessStartInfo\s*\(|\.\s*(?:Arguments"
        r"|FileName)\s*<-"
    ),
    "path": re.compile(
        r"\bFile\s*\.\s*(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|OpenText|Open|WriteAllText"
        r"|WriteAllBytes|AppendAllText|Delete|Copy|Move)\s*\(|\b(?:new\s+)?(?:FileStream|StreamReader"
        r"|StreamWriter)\s*\(|\b(?:htmlFile|streamFile)\b"
    ),
    "xss": re.compile(
        r"\b(?:rawText|htmlString|Text\s*\.\s*raw|Response\s*\.\s*ofHtmlString)\b"
        r"|\.\s*WriteHtmlStringAsync\b"
    ),
}
_NAME = re.compile(r"(?<![\w.\"])[a-z_]\w*")
_STREAM_ARG = re.compile(r"\s*(?:[\w.]*\.Body|[\w.]*[Ss]tream)\s*(?:[,)]|$)")


def _fs_bindings(src: Source) -> list[tuple[int, str, int]]:
    """(offset, name, origin line or 0) for every value given a name, in the file's order."""
    found: list[tuple[int, str, str]] = []  # offset, name, what it was given
    for m in _FS_LET.finditer(src.bare):
        rhs = m.group("rhs")
        if not rhs.strip():  # let x =\n    value
            rhs = src.bare[m.end() : src.bare.find("\n", m.end() + 1)]
        found.append((m.start("name"), m.group("name"), rhs))
    for m in _FS_MATCH.finditer(src.bare):
        line = src.line(m.start())
        a, b = src.lines.span(line, line + 6)
        for some in _FS_SOME.finditer(src.bare, max(a, m.end()), b):
            found.append((some.start("name"), some.group("name"), m.group("on")))
    for rx in (_FS_ROUTEF, _FS_MAPGET):
        for m in rx.finditer(src.clean):  # routef's format is a string: read with strings kept
            fmt = m.groupdict().get("fmt")
            kinds = re.findall(r"%([a-zA-Z])", fmt) if fmt is not None else []
            names = [p.split(":")[0].strip() for p in m.group("params").split(",")]
            if fmt is None and len(names) == 1:
                names = m.group("params").split()[:1]
            for i, name in enumerate(n for n in names if n):
                if fmt is None or (i < len(kinds) and kinds[i] == "s"):
                    found.append((m.start(), name, "ctx.Request.Path"))
    found.sort()
    out: list[tuple[int, str, int]] = []
    for at, name, given in found:
        out.append((at, name, _fs_origin(src, given, at, out)))
    return out


def _fs_origin(src: Source, text: str, at: int, bound: list[tuple[int, str, int]]) -> int:
    """The line the request data in a piece of text comes in on, or 0: read there, or a name a
    binding above (within LOOK_BACK lines) gave request data."""
    text = _fs_clean(text)
    if _FS_SOURCE.search(text):
        return src.line(at)
    floor = src.line(at) - LOOK_BACK
    for name in dict.fromkeys(_NAME.findall(text)):
        last = [o for a, n, o in bound if n == name and a < at and src.line(a) >= floor]
        if last and last[-1]:
            return last[-1]
    return 0


def _fs_argument(src: Source, m: re.Match[str]) -> tuple[int, int]:
    """The span a sink is handed: its call's arguments, or the rest of the line."""
    if src.bare[m.end() - 1] == "(":
        close = close_of(src.bare, m.end() - 1)
        if close > 0:
            return m.end(), close
    end = src.bare.find("\n", m.end())
    return m.end(), end if end >= 0 else len(src.bare)


def _fs_flows(src: Source) -> Iterator[Found]:
    bound = _fs_bindings(src)
    for flow, rx in _FS_SINKS.items():
        for m in rx.finditer(src.bare):
            a, b = _fs_argument(src, m)
            if flow == "path" and _STREAM_ARG.match(src.bare, a, b):
                continue  # new StreamReader(ctx.Request.Body): reads the request, opens no file
            if origin := _fs_origin(src, src.bare[a:b], m.start(), bound):
                yield src.found(f"own-fs-{flow}", m.start(), origin)


_FS_WORDS = r"Request|routef|Func|QueryString|FormValue|RequestHeader|Bind\w*"
_WORDS = (
    r"Certificate|Formatter|NetDataContractSerializer|TypeNameHandling|MD5|SHA1"
    r"|HashPasswordForStoringInConfigFile|DES|RC2|CipherMode"
)


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if _SKIPPED.search(src.rel) else islice(check(src), MAX_PLACES)

    return run


MODULE = Module(
    checks={
        "vb": tuple(_read(c) for c in _CHECKS),
        "fsharp": tuple(_read(c) for c in (*_CHECKS, _fs_flows)),
    },
    words={"vb": _WORDS, "fsharp": rf"{_WORDS}|{_FS_WORDS}"},
)
