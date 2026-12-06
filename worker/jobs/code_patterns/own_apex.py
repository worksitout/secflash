"""SecFlash's own line rules for Salesforce Apex: a class marked without sharing that answers
people's requests (Lightning, Visualforce remote calls and page actions, Apex REST, invocable
methods, web services, page parameters) and reads or changes records; a method such a request
reaches (also through the class's own helper methods) that reads or changes records with no
object or field permission check anywhere in the class (isAccessible and the like,
Security.stripInaccessible, WITH SECURITY_ENFORCED, WITH USER_MODE, AccessLevel.USER_MODE, DML
as user, the project's own permission helper); a key, token or password written into the code or
compared with at sign-in; MD5 or SHA-1 on a password; Math.random or the clock making a token;
a password or session id in System.debug; and what a Visualforce page's form sets pasted into
SOQL or SOSL. Opengrep follows request data (sf-apex-*). Test classes are left alone. Written
from the Apex Developer Guide (links beside each rule); none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_text (close_of), .plain_words.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import close_of
from worker.jobs.code_patterns.plain_words import plain_word

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100

_SKIPPED = re.compile(r"(?i)(?:^|/)tests?/|_?tests?\.cls$")
_TEST_CLASS = re.compile(r"(?i)@isTest\b")
# What answers a request from outside.
_ENTRY = re.compile(
    r"(?i)@(?:AuraEnabled|RemoteAction|RestResource|InvocableMethod"
    r"|Http(?:Get|Post|Put|Patch|Delete))\b"
    r"|\bwebservice\s+static\b|\bApexPages\s*\.\s*currentPage\s*\(|\bRestContext\s*\.\s*request\b"
    r"|\bpublic\s+PageReference\s+\w+\s*\("  # a Visualforce page's action or button
)
_ENTRY_METHOD = re.compile(
    r"(?i)@(?:AuraEnabled|RemoteAction|InvocableMethod|Http(?:Get|Post|Put|Patch|Delete))\b"
    r"(?:\s*\([^()]*\))?"
    r"\s*(?:(?:public|global|static|private)\s+)+[\w<>,.\s\[\]]+?\s+\w+\s*\([^()]*\)\s*\{"
    r"|(?i:\bwebservice\s+static\s+[\w<>,.\s\[\]]+?\s+\w+\s*\([^()]*\)\s*\{)"
)
# Any method (or constructor) with its name: `public static void handle(...) {`.
_METHOD = re.compile(
    r"(?im)^[ \t]*(?:@\w+(?:\s*\([^()]*\))?\s*)*"
    r"(?:(?:public|global|private|protected|static|virtual|override|webservice)\s+)+"
    r"(?:[\w.]+(?:\s*<[^{};()]*?>)?(?:\s*\[\s*\])?\s+)?(?P<name>\w+)\s*\([^()]*\)\s*\{"
)
# A method that reads the request itself: a Visualforce page's parameters or an Apex REST call.
_READS_REQUEST = re.compile(
    r"(?i)\bApexPages\s*\.\s*currentPage\s*\(\s*\)\s*\.\s*getParameters\b"
    r"|\bSystem\s*\.\s*currentPageReference\s*\(|\bRestContext\s*\.\s*request\b"
)
MAX_HOPS = 3  # methods of the same class an entry method's calls are followed through
# Reading or changing records: a query written in the code, a dynamic one, or DML.
_RECORDS = re.compile(
    r"(?i)\[\s*(?:SELECT|FIND)\b|\bDatabase\s*\.\s*(?:query|countQuery|getQueryLocator|insert|update"
    r"|upsert|delete|undelete|merge)\s*\(|\bSearch\s*\.\s*query\s*\("
    r"|(?:^|[;{}])\s*(?:insert|update|upsert|delete|undelete|merge)\s+(?!as\s+user\b)\w"
)
# The org's own settings, which every user may read: the Organization record, custom metadata
# and record types.
_SETTINGS_FROM = re.compile(r"(?i)\bFROM\s+(?:Organization|RecordType|\w+__mdt)\b")
# A query for record ids or a count only: no field's value leaves it.
_IDS_ONLY = re.compile(r"(?i)\[\s*SELECT\s+(?:Id|COUNT\(\s*\))\s+FROM\b")
_PERMISSION_CHECK = re.compile(
    r"(?i)\.\s*is(?:Accessible|Createable|Updateable|Deletable|Upsertable|Queryable)\s*\("
    r"|\bSecurity\s*\.\s*stripInaccessible\b|\bWITH\s+(?:SECURITY_ENFORCED|USER_MODE)\b"
    r"|\bAccessLevel\s*\.\s*USER_MODE\b|\bas\s+user\b|\bUserRecordAccess\b"
    # the project's own helper for the same checks: UTIL_Permissions.getInstance().canRead(...),
    # a CRUD/FLS checker class
    r"|\b\w*Permission\w*\s*(?:\.\s*\w+\s*\(\s*\))?\s*\.\s*(?:can|has|check|is)[A-Z]\w*\s*\("
    r"|\b(?:check|assert|validate|enforce)(?:CRUD|FLS|ObjectAccess|FieldAccess|Access)\w*\s*\("
)

# --- without sharing on a class that answers requests --------------------------------------------
# https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/
# apex_classes_keywords_sharing.htm


def _records(src: Source, a: int, b: int, fields: bool = False) -> Iterator[int]:
    """Where records are read or changed between a and b, the org's own settings left out (and
    with fields, a query for ids or a count only)."""
    for m in _RECORDS.finditer(src.bare, a, b):
        if m.group(0).lstrip().startswith("["):
            close = close_of(src.bare, m.start() + m.group(0).index("["), b - m.start())
            if _SETTINGS_FROM.search(src.bare, m.start(), close if close > 0 else b):
                continue  # SELECT InstanceName FROM Organization
            if fields and _IDS_ONLY.match(src.bare, m.start() + m.group(0).index("[")):
                continue
        yield m.start() + len(m.group(0)) - len(m.group(0).lstrip(";{} \t\n"))


def _sharing(src: Source) -> Iterator[Found]:
    for m in re.finditer(r"(?i)\bwithout\s+sharing\b[^{;]*\{", src.bare):
        end = close_of(src.bare, m.end() - 1, len(src.bare))
        body = (m.end(), end if end > 0 else len(src.bare))
        # The class itself answers requests and reads or changes records.
        if _ENTRY.search(src.clean, *body) and next(_records(src, *body), None) is not None:
            yield src.found("own-apex-sharing", m.start())


# --- records read or changed with no permission check --------------------------------------------
# https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/
# apex_classes_perms_enforcing.htm


def _reached(src: Source) -> list[tuple[int, int]]:
    """The bodies of the methods a request reaches: entry methods (Lightning, remote calls, Apex
    REST, invocable, web services), methods that read the page's parameters or the REST request
    themselves, and the methods of this class they call, a few calls deep."""
    bodies: dict[str, tuple[int, int]] = {}
    todo: list[tuple[int, int]] = []
    entries = {m.end() for m in _ENTRY_METHOD.finditer(src.bare)}
    for m in _METHOD.finditer(src.bare):
        end = close_of(src.bare, m.end() - 1, len(src.bare))
        if end < 0:
            continue
        span = (m.end(), end)
        if m.end() in entries or _READS_REQUEST.search(src.clean, *span):
            todo.append(span)
        else:
            bodies.setdefault(m.group("name").lower(), span)
    for m in _ENTRY_METHOD.finditer(src.bare):  # an entry method _METHOD's shape missed
        end = close_of(src.bare, m.end() - 1, len(src.bare))
        if end > 0 and (m.end(), end) not in todo:
            todo.append((m.end(), end))
    reached, hops = list(todo), 0
    while todo and hops < MAX_HOPS:
        hops += 1
        called = {
            c.group(1).lower()
            for a, b in todo
            for c in re.finditer(r"(?<![\w.])(\w+)\s*\(", src.bare[a:b])
        }
        todo = [bodies.pop(name) for name in called if name in bodies]
        reached += todo
    return reached


# @SuppressWarnings('PMD.ApexCRUDViolation') on the method: its object access is a decision.
_SUPPRESSED = re.compile(r"(?i)@SuppressWarnings\s*\(\s*'[^']*\bApexCRUDViolation\b")


def _checks_permissions(src: Source) -> bool:
    """The class checks object or field access: the platform's calls, or the project's own
    permission helper (also held in a variable: `UTIL_Permissions perms; perms.canRead(...)`)."""
    if _PERMISSION_CHECK.search(src.clean):
        return True
    held = set(re.findall(r"\b\w*Permission\w*\s+(\w+)\s*[{;=]", src.bare))
    if any(
        re.search(rf"\b{re.escape(n)}\s*\.\s*(?:can|has|check|is)[A-Z]\w*\s*\(", src.bare)
        for n in held
    ):
        return True
    # A class of the project's own that wraps the platform's checks (CanTheUser.read(...)).
    helpers = _helpers(src)
    return bool(helpers) and any(
        m.group(1) in helpers for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\.\s*\w+\s*\(", src.bare)
    )


_HELPERS: dict[str, frozenset[str]] = {}
MAX_HELPER_FILES = 3000


def _helpers(src: Source) -> frozenset[str]:
    """Names of the repo's Apex classes whose text calls the platform's access checks, read once
    per clone (a .cls file's name is its class's name)."""
    root = getattr(src.repo, "root", None)
    if root is None:
        return frozenset()
    key = str(root)
    if key not in _HELPERS:
        names: set[str] = set()
        for path in sorted(root.rglob("*.cls"))[:MAX_HELPER_FILES]:
            try:
                if path.is_symlink() or path.stat().st_size > 400_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            named = _HELPER_NAME.search(path.stem)
            if named and _PLATFORM_CHECK.search(text) and not _TEST_CLASS.search(text):
                names.add(path.stem)
        if len(_HELPERS) > 8:
            _HELPERS.clear()
        _HELPERS[key] = frozenset(names)
    return _HELPERS[key]


# Named for the job: CanTheUser, SecurityUtils, CrudFlsChecker, AccessCheck, UTIL_Permissions.
_HELPER_NAME = re.compile(r"(?i)perm|access|secur|crud|fls|canthe|enforc")
_PLATFORM_CHECK = re.compile(
    r"(?i)\.\s*is(?:Accessible|Createable|Updateable|Deletable)\s*\(|\bstripInaccessible\b"
    r"|\bAccessLevel\s*\.\s*USER_MODE\b|\bWITH\s+(?:SECURITY_ENFORCED|USER_MODE)\b"
)


def _permissions(src: Source) -> Iterator[Found]:
    if _checks_permissions(src):
        return
    for a, b in _reached(src):
        head = src.clean[max(0, a - 600) : a]
        head = head[max(head.rfind("}"), head.rfind(";")) + 1 :]
        if _SUPPRESSED.search(head):
            continue  # the developer marked this method's access as decided
        first = next(_records(src, a, b, fields=True), None)
        if first is not None:
            yield src.found("own-apex-crud", first)


# --- keys written into the code ------------------------------------------------------------------
# Named credentials keep endpoints and keys out of code: https://help.salesforce.com/s/
# articleView?id=sf.named_credentials_about.htm

_SECRET_VALUE = re.compile(
    r"(?i)\bString\s+(?P<name>\w*(?:api_?key|secret|token|password|passwd|pwd)\w*)\s*=\s*"
    r"'(?P<v>[^'\s]{8,})'"
    r"|\bsetHeader\s*\(\s*'Authorization'\s*,\s*'(?:Bearer|Basic)\s+(?P<h>[^'\s]{8,})'"
    r"|\bsetPassword\s*\(\s*'(?P<p>[^'\s]{6,})'"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|changeme|your[_-]?\w*|todo|placeholder|example\w*)$|\{!|\$Credential"
)


# A constant that names a role, an address, a field or a setting rather than holding the secret.
_LABEL_NAME = re.compile(r"(?i)^(?:role|endpoint|path|url|field|param|header|key_?name)_|_const$")


def _a_label(name: str, value: str) -> bool:
    squashed = re.sub(r"[_\W]", "", value).lower()
    return (
        plain_word(name, value)
        or bool(_LABEL_NAME.search(name))
        or squashed == re.sub(r"[_\W]", "", name).lower()  # JWT_TOKEN = 'jwttoken'
    )


def _secret(src: Source) -> Iterator[Found]:
    for m in _SECRET_VALUE.finditer(src.clean):
        value = m.group("v") or m.group("h") or m.group("p") or ""
        if m.group("v") and _a_label(m.group("name"), value):
            continue  # IS_SECRET_CONST = 'isSecret', ENDPOINT_TOKENIZE = '/v1/tokens'
        if src.is_code(m.start()) and not _PLACEHOLDER.search(value):
            yield src.found("own-apex-secret", m.start())


# A sign-in that compares what it was handed with a password in the code: `password == 'x'` or
# `password == ADMIN_PASSWORD` where that constant holds the text.
_COMPARED = re.compile(
    r"(?i)(?<![\w.])(?P<var>\w*(?:password|passwd|pwd|passcode)\w*)\s*==\s*"
    r"(?:'(?P<lit>[^'\n]{6,})'|(?P<const>[A-Za-z_]\w*))(?!\s*[.(\[])"
)


def _hard_login(src: Source) -> Iterator[Found]:
    for m in _COMPARED.finditer(src.clean):
        if not src.is_code(m.start()) or re.search(r"(?i)hint|label|length|field", m["var"]):
            continue
        value = m["lit"]
        if m["const"]:
            held = re.search(
                rf"(?i)\bString\s+{re.escape(m['const'])}\s*=\s*'(?P<v>[^'\n]{{6,}})'\s*;",
                src.clean,
            )
            value = held["v"] if held else None
        if value and not _PLACEHOLDER.search(value) and not plain_word("password", value):
            yield src.found("own-apex-secret", m.start())


# --- a password hashed with MD5 or SHA-1 ---------------------------------------------------------
# https://developer.salesforce.com/docs/atlas.en-us.apexref.meta/apexref/apex_classes_
# restful_crypto.htm : generateDigest takes MD5, SHA1, SHA256, SHA512 (and SHA3 variants).

_DIGEST = re.compile(r"(?i)\bCrypto\s*\.\s*generateDigest\s*\(\s*'(?:MD5|SHA-?1)'")
_PASSWORD = re.compile(r"(?i)(?<![a-z])\w*(?:pass(?:word|wd|phrase)|passwd|pwd)\w*")
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field")


def _pwhash(src: Source) -> Iterator[Found]:
    for m in _DIGEST.finditer(src.clean):
        near = src.window(src.line(m.start()), 3, 1)
        if any(not _NOT_A_PASSWORD.search(n) for n in _PASSWORD.findall(near)):
            yield src.found("own-apex-pwhash", m.start())


# --- a guessable number used for a secret --------------------------------------------------------
# Math.random() and the clock are guessable; Crypto.getRandomInteger, getRandomLong and
# generateAesKey are the platform's secure source (Apex Reference Guide, Crypto class).

_GUESSABLE = re.compile(
    r"(?i)\bMath\s*\.\s*random\s*\(\s*\)"
    r"|\b(?:DateTime|System)\s*\.\s*now\s*\(\s*\)\s*\.\s*getTime\s*\(\s*\)"
    r"|\bSystem\s*\.\s*currentTimeMillis\s*\(\s*\)"
)
_SECRET = re.compile(
    r"(?i)token|secret|passw|passphrase|api_?key|session_?id|csrf|(?<![a-z])(?:nonce|salt|otp)"
    r"(?![a-z])|(?:reset|verif\w*|confirm\w*|invite|activation|auth\w*|access|recovery|login"
    r"|one_?time)_?(?:code|key|pin)|(?:signing|encryption|private|secret)_?key"
)
_NOT_SECRET = re.compile(r"(?i)\w*cancel\w*token\w*|tokeni[sz]\w*|tokens?_?count|token_?type")


def _random(src: Source) -> Iterator[Found]:
    for m in _GUESSABLE.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        a, b = src.statement(m.start())
        where = src.bare[a:b] + "\n" + _enclosing_name(src, m.start())
        where = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", where)  # newOtp -> new_Otp
        if _SECRET.search(_NOT_SECRET.sub("", where)):
            yield src.found("own-apex-random", m.start())


def _enclosing_name(src: Source, at: int) -> str:
    """The name of the method the offset sits in ('' when none is found above)."""
    last = ""
    for m in _METHOD.finditer(src.bare, 0, at):
        end = close_of(src.bare, m.end() - 1, len(src.bare))
        if end < 0 or end > at:
            last = m.group("name")
    return last


# --- a password or token written to the debug log ------------------------------------------------
# System.debug output lands in debug logs that admins and support users read and keep.

_DEBUG = re.compile(r"(?i)\bSystem\s*\.\s*debug\s*\(")
_LOGGED = re.compile(
    r"(?i)(?<![\w.'])(?:\w*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token"
    r"|session_?id)\w*|token)(?![\w'])"
)
_NOT_LOGGED = re.compile(r"(?i)hint|url|link|length|label|field|reset|type|count|expir|policy")


def _logged(src: Source) -> Iterator[Found]:
    for call in src.calls(_DEBUG):
        text = src.bare[call.open + 1 : call.close]  # string contents are blank here
        if any(not _NOT_LOGGED.search(n) for n in _LOGGED.findall(text)):
            yield src.found("own-apex-log-secret", call.start)


# --- what a Visualforce page's form sets, pasted into SOQL or SOSL --------------------------------
# A controller property with a public setter is filled from the page's input fields on every
# post; its text pasted into a dynamic query is the visitor's. String.escapeSingleQuotes only
# helps inside quotes: `ORDER BY ' + escaped` or `WHERE ' + escaped` is still open.

_PAGE_INPUT = re.compile(
    r"(?i)\bpublic\s+String\s+(\w+)\s*\{\s*(?:public\s+)?get\s*;\s*(?:public\s+)?set\s*;"
)
_QUERY_CALL = re.compile(
    r"(?i)\b(?:Database\s*\.\s*(?:query|countQuery|getQueryLocator)|Search\s*\.\s*query)\s*\("
)


def _page_sql(src: Source) -> Iterator[Found]:
    if not re.search(r"(?i)\bPageReference\s+\w+\s*\(", src.bare):
        return  # not a Visualforce controller
    inputs = {m.group(1) for m in _PAGE_INPUT.finditer(src.bare)}
    if not inputs:
        return
    for call in src.calls(_QUERY_CALL):
        if not call.args or re.search(r"(?i)\bUSER_MODE\b", src.bare[call.open : call.close]):
            continue  # in user mode the visitor reads only what they may read anyway
        a, b = call.args[0]
        text = src.clean[a:b]
        held = re.fullmatch(r"\s*(?:this\s*\.\s*)?(\w+)\s*", text)
        if held and held.group(1) in inputs:
            yield src.found("own-apex-sql", call.start)  # the whole query from the page
            continue
        if held:  # a local the method built above: String query = '...' + this.x;
            given = list(re.finditer(rf"\b{held.group(1)}\s*=(?!=)([^;]*);", src.clean[:a]))
            text = given[-1].group(1) if given else ""
        if _open_paste(text, inputs):
            yield src.found("own-apex-sql", call.start)


def _open_paste(text: str, inputs: set[str]) -> bool:
    """A page input pasted into the query text, bare or escaped outside quotes."""
    code = _LITERAL.sub(lambda q: "'" + " " * (len(q.group(0)) - 2) + "'", text)
    for m in re.finditer(r"(?:this\s*\.\s*)?\b(\w+)\b", code):
        if m.group(1) not in inputs:
            continue
        before = text[: m.start()]
        escaped = re.search(r"(?i)escapeSingleQuotes\s*\(\s*$", before)
        if escaped is None:
            return True
        literal = _LAST_LITERAL.search(before[: escaped.start()])
        if literal is None or not literal.group(1).endswith("\\'"):
            return True  # escaped, but not between quotes in the query
    return False


_LITERAL = re.compile(r"'(?:[^'\\\n]|\\.)*'")
_LAST_LITERAL = re.compile(r"'((?:[^'\\]|\\.)*)'\s*\+\s*(?:String\s*\.\s*)?$")


_CHECKS: tuple[Check, ...] = (
    _sharing, _permissions, _secret, _hard_login, _pwhash, _random, _logged, _page_sql,
)  # fmt: skip


def _read(check: Check) -> Check:
    """The check, on the app's own classes only."""

    def run(src: Source) -> Iterable[Found]:
        if _SKIPPED.search(src.rel) or _TEST_CLASS.search(src.bare):
            return ()
        return islice(check(src), MAX_PLACES)

    return run


MODULE = Module(
    checks={"apex": tuple(_read(c) for c in _CHECKS)},
    words={
        "apex": r"(?i)sharing|AuraEnabled|RemoteAction|Invocable|Http|webservice|String|ApexPages"
        r"|currentPageReference|RestContext|Crypto|Math|now|currentTimeMillis|debug"
    },
)
