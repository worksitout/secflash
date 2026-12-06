"""iOS rules over Swift and Objective-C, read as text: a certificate check switched off (a
URLSession or NSURLConnection delegate that answers with URLCredential(trust:) and checks nothing,
SecTrustSetExceptions with the trust's own exceptions, Alamofire's DisabledTrustEvaluator or
.disableEvaluation, allowsAnyHTTPSCertificateForHost, AFNetworking's allowInvalidCertificates /
validatesDomainName); MD5 or SHA-1 on a password, DES, 3DES, RC4 and ECB mode, PBKDF2 with fewer
than 10,000 rounds; an encryption key,
IV, nonce or RNCryptor password written in the code; rand(), random() and drand48() making a
token, key or code; SQL for SQLite or FMDB with a value pasted inside its quotes. Where secrets
end up (UserDefaults, files, the Keychain, the log) is in ios_secrets.
Uses: re, worker.jobs.code_mobile (ios_read, names), worker.jobs.code_patterns.
Used by: worker.jobs.code_mobile (ios_code, ios_web).
"""

import re
from collections.abc import Iterator

from core.findings import Severity
from worker.jobs.code_mobile.ios_read import (
    SPEC,
    Hit,
    Rule,
    body,
    labeled,
    message,
    parts,
    value_of,
    words,
)
from worker.jobs.code_mobile.names import secret_names
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import calls_of

TLS = "tls_off"
CRYPTO = "weak_crypto"
KEY = "fixed_key"
RANDOM = "weak_random"
SQL = "local_sql"
MEDIUM = Severity.medium

# --- certificate checks -----------------------------------------------------------------------
_TRUST_CREDENTIAL = re.compile(
    r"URLCredential\s*\(\s*trust\s*:|NSURLCredential\s+credentialForTrust\s*:"
)
_USE_IT = re.compile(r"[uU]seCredential|\.\s*use\s*\(\s*\w+\s*,\s*for\s*:")
_CHECKED = re.compile(
    r"SecTrustEvaluate|SecTrustCopyCertificateChain|SecTrustGetCertificateAtIndex|SecCertificate"
    r"|SecTrustCopyKey|SecTrustCopyPublicKey|SecTrustSetAnchorCertificates|SecPolicyCreate"
    r"|[pP]inn(?:ed|ing)|[pP]ublicKey|\.\s*host\b|\bhost\s*\]|evaluate\s*\(|validate\w*\s*\("
    r"|TrustKit|AFSecurityPolicy|performDefaultHandling|PerformDefaultHandling"
)
_FUNC = re.compile(r"\bfunc\s+\w+\s*\(|(?m:^)[ \t]*[-+]\s*\([^)]*\)\s*\w+|\w+\s*=\s*\{|\^\s*\(")
_EXCEPTIONS = re.compile(r"\bSecTrustSetExceptions\s*\(")
_DISABLED = re.compile(r"\b(?:DisabledTrustEvaluator|DisabledEvaluator)\s*\(|\.disableEvaluation\b")
_LOCAL_HOST = re.compile(
    r'"(?:localhost|127\.0\.0\.1|[^"\n]*\.local|10\.\d[\d.]*|192\.168\.[\d.]+)"'
)
_ANY_CERT = re.compile(
    r"allowsAnyHTTPSCertificateForHost[^{;]*\{\s*return\s+(?:YES|true)\b"
    r"|setAllowsAnyHTTPSCertificate\s*:\s*YES\b"
)
_AF = re.compile(
    r"\ballowInvalidCertificates\s*=\s*(?:YES|true)\b|setAllowInvalidCertificates\s*:\s*YES\b"
    r"|\bvalidatesDomainName\s*=\s*(?:NO|false)\b|setValidatesDomainName\s*:\s*NO\b"
)


def _tls(src: Source) -> Iterator[Hit]:
    for m in _TRUST_CREDENTIAL.finditer(src.bare):
        a, b = body(src, _FUNC, m.start())
        code = src.bare[a:b]
        if _USE_IT.search(code) and not _CHECKED.search(code):
            what = (
                "a network delegate accepts any server certificate (URLCredential for the trust, "
                "no check)"
            )
            yield TLS, m.start(), what, MEDIUM
    for call in src.calls(_EXCEPTIONS):
        if "SecTrustCopyExceptions" in src.bare[call.open : call.close]:
            what = "SecTrustSetExceptions accepts whatever is wrong with the server's certificate"
            yield TLS, call.start, what, MEDIUM
    for m in _DISABLED.finditer(src.bare):
        line = src.window(src.line(m.start()), 0, clean=True)
        if not _LOCAL_HOST.search(line):
            name = m.group(0).rstrip("( ").lstrip(".")
            yield (
                TLS,
                m.start(),
                f"Alamofire is told not to check the server's certificate ({name})",
                MEDIUM,
            )
    for m in _ANY_CERT.finditer(src.bare):
        yield (
            TLS,
            m.start(),
            "NSURLRequest is told to allow any certificate (allowsAnyHTTPSCertificateForHost)",
            MEDIUM,
        )
    for m in _AF.finditer(src.bare):
        which = "allowInvalidCertificates" if "llowInvalid" in m.group(0) else "validatesDomainName"
        yield TLS, m.start(), f"AFNetworking's security policy is loosened ({which})", MEDIUM


# --- crypto -----------------------------------------------------------------------------------
_HASH = re.compile(r"(?<![\w.])(?P<fn>CC_MD5|CC_SHA1)\s*\(|\bInsecure\s*\.\s*(?P<kit>MD5|SHA1)\b")
_WEAK = re.compile(r"\bkCCAlgorithm(?:DES|3DES|RC4)\b|\bkCCOptionECBMode\b")
_ALGORITHMS = re.compile(r"\bkCCAlgorithm\w+")
_CRYPT = calls_of(r"CCCrypt|CCCryptorCreate")
_SYMMETRIC = re.compile(r"\bSymmetricKey\s*\((?=\s*data\s*:)")
_NONCE = re.compile(r"\b(?:AES\s*\.\s*GCM|ChaChaPoly)\s*\.\s*Nonce\s*\((?=\s*data\s*:)")
# A value written in the code: text, a list of numbers, bytes or data made from either.
_FIXED = re.compile(
    r"""\s*(?:try[?!]?\s+)?(?:@?"[^"\n]*"|\[\s*(?:0x[0-9a-fA-F]+|\d+)\s*[,\]]"""
    r"""|\[\s*UInt8\s*\]\s*\(\s*(?:repeating\s*:|")|(?:Data|Array|NSData)\s*\(\s*(?:\[|"|base64Encoded\s*:\s*")"""
    r"""|\{\s*(?:0x[0-9a-fA-F]+|\d+|'.')\s*[,}])"""
)


# PBKDF2 needs many rounds to slow down guessing (OWASP: 600,000 with SHA-256, 1,300,000 with
# SHA-1); below 10,000 a short PIN or password falls in seconds.
_PBKDF = calls_of(r"CCKeyDerivationPBKDF")
_FEW_ROUNDS = 10_000


def _rounds(src: Source, a: int, b: int) -> int | None:
    m = re.fullmatch(r"\s*(?:UInt32\s*\(\s*)?(\w+)\s*\)?\s*", src.bare[a:b])
    if not m:
        return None
    if m.group(1).isdigit():
        return int(m.group(1))
    inner = a + src.bare[a:b].index(m.group(1))
    x, y = value_of(src, inner, inner + len(m.group(1)), hops=2)
    number = re.fullmatch(r"\s*(\d[\d_]*)\s*;?\s*", src.bare[x:y])
    if number is None:
        # A parameter: what the file's caller sets it to (let rounds = 500; rounds: 500).
        number = re.search(
            rf"(?<![\w.]){re.escape(m.group(1))}\s*(?::\s*\w+\s*)?[=:]\s*(\d[\d_]*)\b", src.bare
        )
    return int(number.group(1).replace("_", "")) if number else None


def _crypto(src: Source) -> Iterator[Hit]:
    for call in src.calls(_PBKDF):
        if len(call.args) >= 7:
            rounds = _rounds(src, *call.args[6])
            if rounds is not None and rounds < _FEW_ROUNDS:
                what = f"PBKDF2 derives the key with only {rounds} rounds (CCKeyDerivationPBKDF)"
                yield CRYPTO, call.args[6][0], what, MEDIUM
    for m in _HASH.finditer(src.bare):
        a, b = src.statement(m.start())
        names = secret_names(src.bare[a:b])
        if names:
            fn = m.group("fn") or f"Insecure.{m.group('kit')}"
            yield CRYPTO, m.start(), f"{names[0]} is hashed with {fn}", MEDIUM
    for m in _WEAK.finditer(src.bare):
        near = src.window(src.line(m.start()), 3, 3)
        if len(set(_ALGORITHMS.findall(near))) >= 3:
            continue  # a table of every algorithm, not a choice
        name = m.group(0)
        what = (
            "encryption in ECB mode, which shows where the data repeats (kCCOptionECBMode)"
            if "ECB" in name
            else f"encryption with an algorithm that can be broken ({name})"
        )
        yield CRYPTO, m.start(), what, MEDIUM


def _fixed(src: Source, a: int, b: int) -> bool:
    a, b = value_of(src, a, b, hops=3)
    text = src.clean[a:b]
    # Bytes of a variable (Array(key.utf8), key.data(using:)): what was that variable given?
    inner = re.match(
        r"\s*(?:(?:Array|Data|\[UInt8\])\s*\(\s*([A-Za-z_]\w*)\s*\.\s*utf8\s*\)"
        r"|([A-Za-z_]\w*)\s*\.\s*data\s*\(\s*using\s*:)",
        text,
    )
    if inner:
        group = 1 if inner.group(1) else 2
        start = a + inner.start(group)
        a, b = value_of(src, start, start + len(inner.group(group)), hops=2)
        text = src.clean[a:b]
    return bool(_FIXED.match(text))


def _keys(src: Source) -> Iterator[Hit]:
    for call in src.calls(_CRYPT):
        if len(call.args) < 6:
            continue
        options = src.bare[slice(*call.args[2])]
        if _fixed(src, *call.args[3]):
            yield KEY, call.start, "an encryption key is written in the code (CCCrypt)", MEDIUM
        iv = src.bare[slice(*call.args[5])].strip()
        if iv in ("nil", "NULL", "0") and "ECB" not in options:
            yield (
                KEY,
                call.start,
                "the IV for encryption is left empty, so it is all zeros (CCCrypt)",
                MEDIUM,
            )
        elif iv and _fixed(src, *call.args[5]):
            yield KEY, call.start, "the IV for encryption is fixed in the code (CCCrypt)", MEDIUM
    for rx, what in (
        (_SYMMETRIC, "an encryption key is written in the code (SymmetricKey)"),
        (_NONCE, "the nonce for encryption is fixed in the code"),
    ):
        for call in src.calls(rx):
            data = labeled(src, call.args).get("data")
            if data and _fixed(src, *data):
                yield KEY, call.start, what, MEDIUM
    # An app's own AES helper handed the key: data.aes(operation:, keyData: keyData!).
    for call in src.calls(_OWN_CIPHER):
        for label in ("keyData", "key"):
            span = labeled(src, call.args).get(label)
            if span:
                a, b = span
                while b > a and src.bare[b - 1] in "!? ":
                    b -= 1
                if _fixed(src, a, b):
                    what = f"an encryption key is written in the code ({label}:)"
                    yield KEY, call.start, what, MEDIUM
                break
    yield from _rncryptor(src)


_OWN_CIPHER = calls_of(r"\w*(?:aes|AES|Aes|[Ee]ncrypt|[Dd]ecrypt)\w*")


_RN = re.compile(r"\bRN(?:Cryptor|Encryptor|Decryptor)\b")
_RN_PASSWORD = re.compile(r"\b(?:withPassword|password)\s*:")
_RN_WHAT = "the password that encrypts the data is written in the code (RNCryptor)"


def _rncryptor(src: Source) -> Iterator[Hit]:
    """RNCryptor's password argument (Swift `withPassword:` / `password:`, Objective-C
    `password:`) given text written in the code."""
    if not _RN.search(src.bare):
        return
    for m in _RN_PASSWORD.finditer(src.bare):
        span = message(src, m.start())
        if span and _RN.search(src.bare[span[0] : span[1]]):
            arg = parts(src, span)[1].get("password")
        else:
            a, b = src.statement(m.start())
            if not _RN.search(src.bare[a:b]):
                continue
            end = m.end()
            depth = 0
            while end < b and not (depth == 0 and src.bare[end] in ",)"):
                depth += (src.bare[end] in "([{") - (src.bare[end] in ")]}")
                end += 1
            arg = (m.end(), end)
        if arg and _fixed(src, *arg):
            yield KEY, m.start(), _RN_WHAT, MEDIUM


# --- random numbers ---------------------------------------------------------------------------
_RAND = re.compile(r"(?<![\w.$])(?P<fn>rand|random|drand48|lrand48|srand|srandom|srand48)\s*\(")
_SECRET_WORDS = {
    "token", "key", "otp", "nonce", "secret", "password", "passcode", "pwd", "salt", "session",
    "pin", "iv", "passphrase",
}  # fmt: skip
_CODE_WORDS = {"verification", "auth", "reset", "confirm", "confirmation", "login", "sms", "otp"}
_ASSIGNED = re.compile(r"([A-Za-z_]\w*)\s*(?::[^=\n;]+)?[+-]?=(?!=)")
_NAMED = re.compile(r"\bfunc\s+(\w+)|(?m:^)[ \t]*[-+]\s*\([^)]*\)\s*(\w+)")


def _secret_word(name: str) -> bool:
    w = words(name)
    return bool(w & _SECRET_WORDS) or ("code" in w and bool(w & _CODE_WORDS))


def _random(src: Source) -> Iterator[Hit]:
    for m in _RAND.finditer(src.bare):
        a, _ = src.statement(m.start())
        assigned = _ASSIGNED.search(src.bare[a : m.start()])
        if assigned:  # the name it is given decides
            names = [assigned.group(1)]
        else:  # returned or passed on: the function's name decides (makeToken)
            floor = src.lines.span(src.line(m.start()) - 30, src.line(m.start()))[0]
            funcs = list(_NAMED.finditer(src.bare, floor, m.start()))
            names = [funcs[-1].group(1) or funcs[-1].group(2)] if funcs else []
        name = next((n for n in names if n and _secret_word(n)), "")
        if name:
            yield RANDOM, m.start(), f"{m.group('fn')}() makes {name}", MEDIUM


# --- SQL --------------------------------------------------------------------------------------
_SQLITE = calls_of(r"sqlite3_exec|sqlite3_prepare(?:_v[23]|16(?:_v[23])?)?")
_FMDB = re.compile(r"\.\s*(?P<fn>executeQuery|executeUpdate|executeStatements)\s*\(")
_OBJC_FMDB = re.compile(r"\b(?P<fn>executeQuery|executeUpdate|executeStatements)\s*:")
# A value pasted inside the quotes of an SQL text: '\(name)', "'" + name + "'", '%@'. Text can
# only go into SQL inside quotes; what is pasted in bare is a number, a table or column name or
# a list of ? placeholders, which this rule leaves alone.
_IN_QUOTES = re.compile(
    r"'[^'\"\n]*\\\(\s*([A-Za-z_][\w.]*)[^)\n]*\)[^'\"\n]*'"
    r"|'\"\s*\+\s*([A-Za-z_][\w.]*)"
    r"|'\"\s*(?:stringByAppendingString\s*:|appending\s*\()\s*([A-Za-z_][\w.]*)"
)
_FORMAT = re.compile(
    r"(?:String\s*\(\s*format\s*:|stringWithFormat\s*:|appendFormat\s*:)\s*@?(\"(?:\\.|[^\"\\\n])*\")"
)
_SPEC_QUOTED = re.compile(r"'[^'\n]*%(?:@|s)[^'\n]*'")
_FORMAT_ARG = re.compile(r"\s*,\s*([A-Za-z_][\w.]*)(?:\s*\([^()]*\))?[^,\])\n]*")
_NUMBERISH = re.compile(
    r"(?:^|_)(?:id|count|limit|offset|index|page|size|age|year|num)$|(?:Id|ID|Count|Index|Limit|Offset)$"
)
_IDENTIFIER = re.compile(
    r"(?i)(?:table|column|col|field|index|schema|view|trigger)(?:_?names?)?s?$"
)
_SQL_KEYWORDS = frozenset(["self", "nil", "true", "false", "YES", "NO", "NULL", "format", "String"])


def constant(src: Source, name: str) -> bool:
    name = name.removeprefix("self.")
    if name.isupper() or name.endswith(".rawValue") or name in _SQL_KEYWORDS:
        return True
    root = name.split(".")[0]
    given = re.search(
        rf"(?:\blet\s+{re.escape(root)}\s*(?::[^=\n]+)?=\s*@?\"|#define\s+{re.escape(root)}\s+@?\""
        rf"|\bstatic\s+(?:let|var)\s+{re.escape(root)}\b)",
        src.clean,
    )
    return bool(given) or root[:1].isupper()


def quoted_values(src: Source, a: int, b: int) -> list[str]:
    """The variables pasted inside quotes of the text an expression builds (following the
    variable it is back up to three times): Swift's '\\(x)', "'" + x + "'", and the arguments
    of a format whose %@ or %s sits inside quotes."""
    a, b = value_of(src, a, b, hops=3)
    text = src.clean[a:b]
    out = [next(g for g in m.groups() if g) for m in _IN_QUOTES.finditer(text)]
    for m in _FORMAT.finditer(text):
        fmt, args, pos = m.group(1), [], m.end()
        while arg := _FORMAT_ARG.match(text, pos):
            args.append(arg.group(1))
            pos = arg.end()
        for q in _SPEC_QUOTED.finditer(fmt):
            n = len(SPEC.findall(fmt[: q.start()])) + len(SPEC.findall(q.group(0)[:-1])) - 1
            if 0 <= n < len(args):
                out.append(args[n])
    return out


def _built(src: Source, a: int, b: int) -> str:
    """The first variable that is not a constant pasted into the quotes of a piece of SQL."""
    for name in quoted_values(src, a, b):
        last = name.split(".")[-1]
        if constant(src, name) or _NUMBERISH.search(last) or _IDENTIFIER.search(last):
            continue
        return name
    return ""


def _sql(src: Source) -> Iterator[Hit]:
    for call in src.calls(_SQLITE):
        if len(call.args) >= 2:
            name = _built(src, *call.args[1])
            fn = src.bare[call.start : call.open].strip()
            if name:
                yield SQL, call.start, f"{fn} runs SQL joined with {name}", MEDIUM
    for call in src.calls(_FMDB):
        method = re.search(r"execute\w+", src.bare[call.start : call.open])
        if call.args and method and (name := _built(src, *call.args[0])):
            yield SQL, call.start, f"{method.group(0)} runs SQL joined with {name}", MEDIUM
    for m in _OBJC_FMDB.finditer(src.bare):
        span = message(src, m.start())
        if span is None:
            continue
        _, args = parts(src, span)
        arg = args.get(m.group("fn"))
        if arg and (name := _built(src, *arg)):
            yield SQL, span[0], f"{m.group('fn')} runs SQL joined with {name}", MEDIUM


# Each rule with the words a file must hold for the rule to read it (a quick first cut).
RULES: tuple[tuple[Rule, tuple[str, ...]], ...] = (
    (
        _tls,
        (
            "URLCredential", "credentialForTrust", "SecTrustSetExceptions", "Disabled",
            "disableEvaluation", "AnyHTTPSCertificate", "llowInvalidCertificates",
            "alidatesDomainName",
        ),
    ),
    (
        _crypto,
        ("CC_MD5", "CC_SHA1", "Insecure", "kCCAlgorithm", "kCCOptionECBMode")
        + ("CCKeyDerivationPBKDF",),
    ),
    (
        _keys,
        ("CCCrypt", "SymmetricKey", "Nonce", "RNCryptor", "RNEncryptor", "RNDecryptor", "keyData"),
    ),
    (_random, ("rand",)),
    (_sql, ("sqlite3_", "execute")),
)  # fmt: skip
