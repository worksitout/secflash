"""SecFlash's own line rules for C# server code (ASP.NET Core and classic ASP.NET), which no other
tool here reads: switches that turn a protection off (certificate checks, sign-in token checks,
cookie flags, the anti-forgery check, request validation, CORS for any site with sign-in, the
developer error page outside development), loaders that build any object (BinaryFormatter and
its kin, Json.NET's TypeNameHandling), XML readers that load outside entities, DES and ECB, MD5
or SHA-1 on a password, and what own_dotnet_built.py reads (SQL, commands, System.Random).
Tests, generated code and lines that only run in development are left alone.
Written from Microsoft Learn and the .NET API reference (links beside each rule) and Json.NET's
own reference; none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_dotnet_read, .own_dotnet_built.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns import own_dotnet_built as built
from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_dotnet_read import WEB, guard, method, skipped
from worker.jobs.code_patterns.own_follow import Found, Source

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100  # places one rule reports in one file; a finding lists twenty lines

# --- certificate checks switched off -------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httpclienthandler
# .servercertificatecustomvalidationcallback , .../system.net.http.httpclienthandler
# .dangerousacceptanyservercertificatevalidator ("a cached delegate that always returns true") and
# .../system.net.servicepointmanager.servercertificatevalidationcallback .

_ACCEPT_ANY = re.compile(r"(?<![\w])DangerousAcceptAnyServerCertificateValidator\b")
_CERT_CALLBACK = re.compile(
    r"(?<![\w])(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback"
    r"|RemoteCertificateValidationCallback)\s*\+?=(?!=)\s*"
)
_RETURN_TRUE = r"return\s+true\s*;"
_RETURNS_TRUE = r"(?:true\b|\{\s*return\s+true\s*;\s*\})"
_ALWAYS_TRUE = re.compile(
    r"(?:new\s+[\w.]+\s*\(\s*)?(?:delegate\s*(?:\([^()]*\))?\s*\{\s*return\s+true\s*;\s*\}"
    r"|(?:\([^()]*\)|\w+)\s*=>\s*" + _RETURNS_TRUE + ")"
)
_NAMED = re.compile(r"(?:new\s+[\w.]+\s*\(\s*)?([A-Za-z_]\w*)\s*\)?\s*[;,}]")


def _tls(src: Source) -> Iterator[Found]:
    places = [m.start() for m in _ACCEPT_ANY.finditer(src.bare)]
    for m in _CERT_CALLBACK.finditer(src.bare):
        if _ALWAYS_TRUE.match(src.bare, m.end()):
            places.append(m.start())
        elif named := _NAMED.match(src.bare, m.end()):
            name = re.escape(named.group(1))
            body = rf"\bbool\s+{name}\s*\([^()]*\)\s*(?:=>\s*true\s*;|\{{\s*{_RETURN_TRUE}\s*\}})"
            if re.search(body, src.bare):
                places.append(m.start())
    for at in places:
        kind = guard(src, at)
        if kind != "dev":
            yield src.found("own-cs-tls-off-option" if kind else "own-cs-tls-off", at)


# --- sign-in tokens ------------------------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.tokens
# .tokenvalidationparameters : RequireSignedTokens ("whether a SecurityToken can be considered
# valid if not signed", default true), ValidateLifetime, SignatureValidator.
# ValidateIssuerSigningKey only switches the check of the key itself (the signature is still
# checked) and false is its default, so it is not reported.

_UNSIGNED = re.compile(r"(?<![\w])RequireSignedTokens\s*=\s*false\b")
_NO_EXPIRY = re.compile(r"(?<![\w])ValidateLifetime\s*=\s*false\b")
_OWN_VALIDATOR = re.compile(r"(?<![\w])SignatureValidator\s*=(?!=)\s*")
_READS_ONLY = re.compile(r"new\s+(?:JwtSecurityToken|JsonWebToken)\s*\(|\.\s*ReadJwtToken\s*\(")
# Reading an expired token to hand out a new one against a refresh token is how that is done.
_REFRESH = re.compile(r"(?i)expired|refresh")
_SIGNING_KEY = re.compile(r"(?<![\w.])new\s+SymmetricSecurityKey\s*\(")
_KEY_TEXT = re.compile(r"\s*Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*@?\"([^\"\n]*)\"\s*\)\s*")
_KEY_NAME = re.compile(
    r"\s*(?:Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*)?([A-Za-z_]\w*)\s*\)?\s*"
)
SHORT_SECRET = 32


def _jwt(src: Source) -> Iterator[Found]:
    for m in _UNSIGNED.finditer(src.bare):
        if guard(src, m.start()) != "dev":
            yield src.found("own-cs-jwt-noverify", m.start())
    for m in _OWN_VALIDATOR.finditer(src.bare):
        body = src.bare[m.end() : m.end() + 400]
        if _READS_ONLY.search(body) and not re.search(r"Validat|Verif", body):
            yield src.found("own-cs-jwt-noverify", m.start())
    for m in _NO_EXPIRY.finditer(src.bare):
        line = src.line(m.start())
        near = method(src, m.start())[0] + " " + src.window(line, 12, 2)
        if guard(src, m.start()) != "dev" and not _REFRESH.search(near):
            yield src.found("own-cs-jwt-lifetime", m.start())
    for call in src.calls(_SIGNING_KEY):
        if not call.args:
            continue
        a, b = call.args[0]
        text = _KEY_TEXT.fullmatch(src.clean, a, b)
        value = text.group(1) if text else None
        if value is None and (name := _KEY_NAME.fullmatch(src.bare, a, b)):
            given = re.search(
                rf"(?<![\w.]){re.escape(name.group(1))}\s*=\s*@?\"([^\"\n]*)\"\s*;", src.clean
            )
            value = given.group(1) if given else None
        if value is not None and len(value) < SHORT_SECRET:
            yield src.found("own-cs-jwt-secret", call.start)


# --- loaders that build any object ---------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide
# names the five types ("insecure and can't be made secure"; the others "are dangerous, just like
# BinaryFormatter"). https://www.newtonsoft.com/json/help/html/T_Newtonsoft_Json_TypeNameHandling
# .htm : any value but None needs a custom SerializationBinder for JSON from outside.

_FORMATTER = re.compile(
    r"(?<![\w.])new\s+(?:[\w.]*\.)?(?:BinaryFormatter|NetDataContractSerializer|LosFormatter"
    r"|SoapFormatter|ObjectStateFormatter)\s*\("
)
_LOADS = re.compile(r"\.\s*(?:Deserialize|UnsafeDeserialize|ReadObject)\s*\(")
_TYPE_NAMES = re.compile(
    r"(?<![\w])TypeNameHandling\s*=\s*(?:[\w.]*\.)?TypeNameHandling\s*\.\s*(?:All|Auto|Objects"
    r"|Arrays)\b"
)
_BINDER = re.compile(r"(?<![\w])(?:SerializationBinder|Binder)\s*=(?!=)")
_JSON_READ = re.compile(r"Deserialize|\.\s*Populate\s*\(|ToObject\s*[<(]")
_JSON_WRITE = re.compile(r"Serialize")


def _loaders(src: Source) -> Iterator[Found]:
    if _LOADS.search(src.bare):
        for m in _FORMATTER.finditer(src.bare):
            yield src.found("own-cs-deserialize", m.start())
    if _BINDER.search(src.bare):
        return
    if _JSON_WRITE.search(src.bare) and not _JSON_READ.search(src.bare):
        return  # the settings only ever write JSON here
    for m in _TYPE_NAMES.finditer(src.bare):
        yield src.found("own-cs-typenames", m.start())


# --- XML readers that load outside entities ------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/system.xml.dtdprocessing (Prohibit, Ignore, Parse),
# .../system.xml.xmlreadersettings.dtdprocessing (default Prohibit) and
# .../system.xml.xmldocument.xmlresolver ("to use for resolving external resources").

_DTD_ON = re.compile(r"(?<![\w])DtdProcessing\s*=\s*(?:[\w.]*\.)?DtdProcessing\s*\.\s*Parse\b")
_RESOLVER_ON = re.compile(r"(?<![\w])XmlResolver\s*=\s*new\s+(?:[\w.]*\.)?XmlUrlResolver\s*\(")
_RESOLVER_OFF = re.compile(r"(?<![\w])XmlResolver\s*=\s*null\b")


def _xxe(src: Source) -> Iterator[Found]:
    for m in _RESOLVER_ON.finditer(src.bare):
        yield src.found("own-cs-xxe", m.start())
    if not _RESOLVER_OFF.search(src.bare):
        for m in _DTD_ON.finditer(src.bare):
            yield src.found("own-cs-xxe", m.start())


# --- weak hashing and encryption -----------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.md5 and .sha1 ("Due to
# collision problems with MD5/SHA-1, Microsoft recommends SHA-256 or SHA-512"), .des ("Use DES
# only for compatibility with legacy applications and data") and .ciphermode (ECB "is not
# recommended because it opens the door for multiple security exploits").

_WEAK_HASH = re.compile(
    r"(?<![\w])(?:MD5|SHA1)\s*\.\s*(?:Create|HashData|HashDataAsync|TryHashData)\s*\("
    r"|(?<![\w.])new\s+(?:[\w.]*\.)?(?:MD5CryptoServiceProvider|MD5Cng|SHA1Managed"
    r"|SHA1CryptoServiceProvider|SHA1Cng)\s*\("
)
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")
# What MD5 and SHA-1 are still fine for: telling files and cached pages apart.
_NOT_FOR_SAFETY = re.compile(r"(?i)etag|cache|checksum|gravatar|fingerprint|dedup|content_?hash")
_WEAK_CIPHER = re.compile(
    r"(?<![\w])(?:DES|RC2)\s*\.\s*Create\s*\("
    r"|(?<![\w.])new\s+(?:[\w.]*\.)?(?:DES|RC2)CryptoServiceProvider\s*\("
    r"|(?<![\w])CipherMode\s*\.\s*ECB\b"
)


def _crypto(src: Source) -> Iterator[Found]:
    for m in _WEAK_HASH.finditer(src.bare):
        line = src.line(m.start())
        near = method(src, m.start())[0] + " " + src.window(line, 3, 4)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found("own-cs-pwhash", m.start())
        elif not _NOT_FOR_SAFETY.search(near):
            yield src.found("own-cs-weak-hash", m.start())
    for m in _WEAK_CIPHER.finditer(src.bare):
        yield src.found("own-cs-weak-cipher", m.start())


# --- cookies and CORS ----------------------------------------------------------------------------
# https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.http.cookieoptions (HttpOnly,
# Secure) and https://learn.microsoft.com/en-us/aspnet/core/security/cors : AllowAnyOrigin with
# AllowCredentials "is an insecure configuration and can result in cross-site request forgery",
# and the same warning for SetIsOriginAllowed(_ => true).

_APP_COOKIE = re.compile(
    r"(?<![\w])Cookie\s*\.\s*(?:HttpOnly\s*=\s*false\b"
    r"|SecurePolicy\s*=\s*(?:[\w.]*\.)?CookieSecurePolicy\s*\.\s*None\b)"
)
_FLAG_OFF = re.compile(r"(?<![\w])(?<!Cookie\.)(?:HttpOnly|Secure)\s*=\s*false\b")
_COOKIE_MADE = re.compile(r"CookieOptions|HttpCookie|CookieBuilder")
_COOKIE_NAME = re.compile(
    r"(?:Cookies\s*\.\s*(?:Append|Add)\s*\(\s*|new\s+HttpCookie\s*\(\s*)\"([^\"\n]*)\""
)
_SIGN_IN_COOKIE = re.compile(r"(?i)token|sess|auth|jwt|sid|login|identity|refresh|remember|user")
_WITH_SIGN_IN = re.compile(r"\.\s*AllowCredentials\s*\(")
_ANY_SITE = re.compile(
    r"\.\s*AllowAnyOrigin\s*\(|\.\s*SetIsOriginAllowed\s*\(\s*(?:\(\s*)?\w+\s*\)?\s*=>\s*true\s*\)"
)
MAX_POLICY = 1500  # characters of one policy's block that are read


def _cookies(src: Source) -> Iterator[Found]:
    for m in _APP_COOKIE.finditer(src.bare):
        if guard(src, m.start()) != "dev":
            yield src.found("own-cs-cookie", m.start())
    for m in _FLAG_OFF.finditer(src.bare):
        line = src.line(m.start())
        if not _COOKIE_MADE.search(src.window(line, 12, 1)) or guard(src, m.start()) == "dev":
            continue
        names = _COOKIE_NAME.findall(src.window(line, 6, 15, clean=True))
        if any(_SIGN_IN_COOKIE.search(n) for n in names):
            yield src.found("own-cs-cookie", m.start())


def _cors(src: Source) -> Iterator[Found]:
    for m in _WITH_SIGN_IN.finditer(src.bare):
        a = src.statement(m.start())[0]
        end = src.bare.find(";", m.start(), m.start() + MAX_POLICY)
        opened = _ANY_SITE.search(src.bare, a, end if end > 0 else m.end())
        if opened is None and re.fullmatch(r"\s*[\w.]+\s*", src.bare[a : m.start()]):
            # A policy written as a block: builder.AllowAnyOrigin(); builder.AllowCredentials();
            a = src.bare.rfind("{", max(0, m.start() - MAX_POLICY), m.start())
            b = src.bare.find("}", m.start(), m.start() + MAX_POLICY)
            if a < 0 or b < 0 or src.bare.count("}", a, m.start()):
                continue
            opened = _ANY_SITE.search(src.bare, a, b)
        if opened and guard(src, m.start()) != "dev":
            yield src.found("own-cs-cors", opened.start() + 1)


# --- error pages, request validation, the anti-forgery check -------------------------------------
# https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling : "Don't enable the
# Developer Exception Page unless the app is running in the Development environment."
# https://learn.microsoft.com/en-us/dotnet/api/system.web.mvc.validateinputattribute and
# https://learn.microsoft.com/en-us/aspnet/core/security/anti-request-forgery
# (IgnoreAntiforgeryToken takes the token check off an action or a controller).

_DEV_PAGE = re.compile(r"\.\s*(?:UseDeveloperExceptionPage|UseDatabaseErrorPage)\s*\(")
_VALIDATION_OFF = re.compile(
    r"\[\s*ValidateInput\s*\(\s*false\s*\)\s*\]|(?<![\w])ValidateRequest\s*=\s*false\b"
)
_IGNORE_FORGERY = re.compile(r"\[\s*IgnoreAntiforgeryToken(?:Attribute)?\b[^\]\n]*\]")
_IGNORE_EVERYWHERE = re.compile(r"(?<![\w.])new\s+IgnoreAntiforgeryTokenAttribute\s*\(")
_CHANGES = re.compile(r"\[\s*Http(?:Post|Put|Delete|Patch)\b|\bOn(?:Post|Put|Delete|Patch)\w*\s*\(")
_API = re.compile(r"\[\s*ApiController\b|:\s*(?:[\w.]*\.)?ControllerBase\b|JwtBearer")
_DECLARES = re.compile(r"(?:\s*\[[^\]\n]*\]\s*)*[^;{}]*?(?P<class>\bclass\b)?[^;{}]*\{")


def _debug(src: Source) -> Iterator[Found]:
    for m in _DEV_PAGE.finditer(src.bare):
        if guard(src, m.start()) != "dev":
            yield src.found("own-cs-devpage", m.start() + 1)
    for m in _VALIDATION_OFF.finditer(src.bare):
        yield src.found("own-cs-validation-off", m.start())


def _csrf(src: Source) -> Iterator[Found]:
    for m in _IGNORE_EVERYWHERE.finditer(src.bare):
        yield src.found("own-cs-csrf-ignore", m.start())
    if _API.search(src.bare) or not WEB.search(src.bare):
        return  # an API that signs in with a token has no cookie for another site to ride on
    for m in _IGNORE_FORGERY.finditer(src.bare):
        line = src.line(m.start())
        after = _DECLARES.match(src.bare, m.end())
        if after is None:
            continue
        on_class = after.group("class") is not None
        near = src.bare if on_class else src.window(line, 4) + src.bare[m.end() : after.end()]
        if _CHANGES.search(near):
            yield src.found("own-cs-csrf-ignore", m.start())


_CHECKS: tuple[Check, ...] = (
    _tls, _jwt, _loaders, _xxe, _crypto, _cookies, _cors, _debug, _csrf,
    built.sql, built.shell, built.random,
)  # fmt: skip


def _read(check: Check) -> Check:
    """The check, on the app's own code only."""

    def run(src: Source) -> Iterable[Found]:
        return () if skipped(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"CertificateValidat|CertificateCustomValidat|DangerousAcceptAny|RequireSignedTokens"
    r"|ValidateLifetime|SignatureValidator|SymmetricSecurityKey|Formatter|NetDataContract"
    r"|TypeNameHandling|DtdProcessing|XmlResolver|MD5|SHA1|DES|RC2|CipherMode|HttpOnly|Secure"
    r"|AllowCredentials|ErrorPage|ExceptionPage|ValidateInput|ValidateRequest|IgnoreAntiforgery"
    r"|Sql|Command|Query|Execute|Process|Arguments|FileName|Random"
)
MODULE = Module(
    checks={"csharp": tuple(_read(c) for c in _CHECKS)},
    words={"csharp": _WORDS},
)
