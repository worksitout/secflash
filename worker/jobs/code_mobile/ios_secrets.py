"""iOS rules about where secrets end up, over Swift and Objective-C read as text: a password,
token or key kept in UserDefaults (also @AppStorage), written to a plain file or plist, or into
an unencrypted Core Data, Realm, YapDatabase or Couchbase Lite record; a Keychain item readable
while the phone is locked (kSecAttrAccessibleAlways, ...ThisDeviceOnly); a secret written to the
log (print, NSLog, CocoaLumberjack, os_log or Logger marked public), also a record that was given
one; typed text checked against a password written in the code. Names decide, as in Android.
Uses: re, worker.jobs.code_mobile (ios_read, names, secrets, storage), worker.jobs.code_patterns.
Used by: worker.jobs.code_mobile.ios_code.
"""

import re
from collections.abc import Iterator

from core.findings import Severity
from worker.jobs.code_mobile.ios_read import SPEC, Hit, Rule, labeled, message, parts, plain_name
from worker.jobs.code_mobile.names import ABOUT_IT, NOT_SECRET, secret_names
from worker.jobs.code_mobile.secrets import norm
from worker.jobs.code_mobile.storage import tokenish
from worker.jobs.code_patterns.own_follow import Call, Source
from worker.jobs.code_patterns.own_text import calls_of

STORAGE = "plain_storage"
KEYCHAIN = "keychain_access"
LOGS = "log_secrets"
MEDIUM, INFO = Severity.medium, Severity.info

# --- storage ----------------------------------------------------------------------------------
_DEFAULTS = re.compile(r"UserDefaults|NSUserDefaults|standardUserDefaults|(?i:defaults)\b")
_SET = re.compile(r"\.\s*set(?:Value)?\s*\(")
_OBJC_SET = re.compile(r"\bset(?:Object|Value)\s*:")
_APP_STORAGE = re.compile(r'@AppStorage\s*\(\s*"([^"\n]+)"')
_MORE_SECRETS = re.compile(r"(?:^|_)(?:API_?KEY|PIN|PASSCODE|PRIVATE_?KEY)(?:_|$)")
# Tokens that sign nobody in: push and device tokens, sync and paging tokens (CloudKit's server
# change token, a next-page cursor), cancellation tokens.
_NOT_A_SECRET_KEY = re.compile(
    r"(?i)push|fcm|apns|device|notification|csrf|change|sync|page|cursor|continuation|cancel"
)
_NOT_A_VALUE = re.compile(r"\s*(?:true|false|YES|NO|nil|NULL|@?\d[\d.]*|@?(?:YES|NO)|Date\(\))\s*")
_HARD = re.compile(r"(?i)pass|pwd|credential|secret|pin|private")
# Patterns given to Source.calls end at the call's opening bracket; the label is looked ahead.
_WRITE = re.compile(r"\.\s*(?:write|createFile)\s*\((?=\s*(?:to|toFile|atPath)\s*:)")
_OBJC_WRITE = re.compile(r"\bwriteTo(?:File|URL)\s*:")
_PROTECTED = re.compile(r"completeFileProtection|FileProtectionComplete|NSFileProtectionComplete")
_KEYS = re.compile(r'@?"([^"\n]{1,60})"\s*(?::|\]\s*=)|forKey\s*:\s*@?"([^"\n]{1,60})"')


def stored_secret(key: str) -> bool:
    """Whether a storage key names a sign-in secret (not a push token, a hint or a length)."""
    key = key.strip().strip("@").strip('"')
    last = key.rsplit(".", 1)[-1]
    if not last or _NOT_A_SECRET_KEY.search(last) or NOT_SECRET.search(last):
        return False
    return tokenish(last) or bool(_MORE_SECRETS.search(norm(last)))


def _store(src: Source, at: int, key: str, value: tuple[int, int], what: str) -> Iterator[Hit]:
    if _NOT_A_VALUE.fullmatch(src.bare, *value):
        return
    if key and _NOT_A_SECRET_KEY.search(key):
        return
    names = secret_names(src.bare[value[0] : value[1]])
    name = key.strip("@\"' ") if stored_secret(key) else names[0] if names else ""
    if name:
        yield (
            STORAGE,
            at,
            f"{what} keeps {name} unencrypted",
            MEDIUM if _HARD.search(name) else INFO,
        )


def _user_defaults(src: Source) -> Iterator[Hit]:
    for call in src.calls(_SET):
        start = src.statement(call.start)[0]
        if not _DEFAULTS.search(src.bare[start : call.start]):
            continue
        args = labeled(src, call.args)
        if "forKey" in args and "0" in args:
            key = src.clean[slice(*args["forKey"])].strip()
            yield from _store(src, call.start, key, args["0"], "UserDefaults")
    for m in _OBJC_SET.finditer(src.bare):
        span = message(src, m.start())
        if span is None:
            continue
        receiver, args = parts(src, span)
        value = args.get("setObject") or args.get("setValue")
        if value and "forKey" in args and _DEFAULTS.search(receiver):
            key = src.clean[slice(*args["forKey"])].strip()
            yield from _store(src, span[0], key, value, "NSUserDefaults")
    for m in _APP_STORAGE.finditer(src.clean):
        if src.is_code(m.start()) and stored_secret(m.group(1)):
            hard = MEDIUM if _HARD.search(m.group(1)) else INFO
            yield STORAGE, m.start(), f"@AppStorage keeps {m.group(1)} unencrypted", hard


def _written_secret(src: Source, receiver: str, at: int) -> str:
    """The secret a value written to a file holds, by its name or by the keys put in it."""
    names = secret_names(receiver)
    if names:
        return names[0]
    name = re.fullmatch(r"\s*\(?\s*([A-Za-z_]\w*)\s*(?:as\s+\w+\s*)?\)?\s*", receiver)
    if not name:
        return ""
    window = src.window(src.line(at), 40, clean=True)
    me = re.escape(name.group(1))
    filled = re.compile(
        rf"(?<![\w.]){me}\s*(?::[^=\n]+)?=\s*[^\n;]*|(?<![\w.]){me}\s*\[[^\]\n]*\]\s*=[^\n;]*"
        rf"|(?<![\w.]){me}\s*\.\s*set(?:Value|Object)?\s*\([^\n]*|\[\s*{me}\s+set(?:Object|Value)"
        r"\s*:[^\n]*"
    )
    for part in filled.finditer(window):
        for key in _KEYS.finditer(part.group(0)):
            if stored_secret(key.group(1) or key.group(2)):
                return str(key.group(1) or key.group(2))
    return ""


def _files(src: Source) -> Iterator[Hit]:
    for call in src.calls(_WRITE):
        stmt = src.statement(call.start)
        if _PROTECTED.search(src.bare[call.open : call.close]):
            continue
        if "createFile" in src.bare[call.start : call.open]:
            contents = labeled(src, call.args).get("contents")
            receiver = src.bare[slice(*contents)] if contents else ""
        else:
            receiver = re.split(r"(?<![=!<>])=(?!=)", src.bare[stmt[0] : call.start])[-1]
            receiver = re.sub(r"^\s*(?:try[?!]?\s+)?", "", receiver)
        name = _written_secret(src, receiver, call.start)
        if name:
            hard = MEDIUM if _HARD.search(name) else INFO
            yield STORAGE, call.start, f"{name} is written to a file unencrypted", hard
    for m in _OBJC_WRITE.finditer(src.bare):
        span = message(src, m.start())
        if span is None or _PROTECTED.search(src.bare[span[0] : span[1]]):
            continue
        receiver, _ = parts(src, span)
        name = _written_secret(src, receiver, span[0])
        if name:
            hard = MEDIUM if _HARD.search(name) else INFO
            yield STORAGE, span[0], f"{name} is written to a file unencrypted", hard


# --- Keychain ---------------------------------------------------------------------------------
_ALWAYS = re.compile(r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b")
_ACCESSIBLE = re.compile(r"\bkSecAttrAccessible\w+")


def _keychain(src: Source) -> Iterator[Hit]:
    for m in _ALWAYS.finditer(src.bare):
        near = src.window(src.line(m.start()), 4, 4)
        if len(set(_ACCESSIBLE.findall(near))) >= 3:
            continue  # a table that maps every class (a Keychain wrapper), not a choice
        what = f"a Keychain item can be read while the phone is locked ({m.group(0)})"
        yield KEYCHAIN, m.start(), what, MEDIUM


# --- logs -------------------------------------------------------------------------------------
_PRINT = calls_of(r"print|debugPrint|NSLog|os_log|DDLog(?:Verbose|Debug|Info|Warn|Error)")
_LOGGER = re.compile(
    r"(?<![\w$])(?P<recv>(?:\w+\s*\.\s*)*\w*(?:[lL]ogger|[lL]og))\s*\.\s*"
    r"(?:debug|info|notice|error|fault|warning|warn|trace|critical|log|verbose)\s*\("
)
_LOUD_LOGGERS = re.compile(r"\bimport\s+(?:SwiftyBeaver|XCGLogger|CocoaLumberjack\w*)\b")
_PUBLIC = re.compile(r"privacy\s*:\s*\.public\b|%\{public\}")
_SAID_WORDS = (
    r"password|passcode|passphrase|credit card|card number|cvv|pin code|secret key|api key"
    r"|credentials|login data|token"
)
_SAID_JOINED = re.compile(
    rf"\"[^\"\n]*\b(?P<what>(?i:{_SAID_WORDS}))\s*(?:is|was)?\s*[:=>-]*\s*\"\s*\+\s*"
    r"(?P<name>[a-z_]\w*)"
)
_SAID_HOLE = re.compile(
    rf"\"[^\"\n]*\b(?P<what>(?i:{_SAID_WORDS}))\s*(?:is|was)?\s*[:=>-]*\s*\\\(\s*(?P<name>[a-z_]\w*)"
)
_SAID_FORMAT = re.compile(
    rf"@?\"(?P<head>[^\"\n]*\b(?P<what>(?i:{_SAID_WORDS}))\s*(?:is|was)?\s*[:=>-]*\s*)%(?:@|s|d|i)"
)


def _said(src: Source, a: int, b: int, args: tuple[tuple[int, int], ...]) -> tuple[str, str]:
    """(value, what the message calls it) when the message names a secret and the value
    beside it: "password: " + typed, "password: \\(typed)", @"password: %@", typed."""
    for rx in (_SAID_JOINED, _SAID_HOLE):
        m = rx.search(src.clean, a, b)
        if m and not ABOUT_IT.match(src.bare, m.end()):
            return m.group("name"), m.group("what").lower()
    m = _SAID_FORMAT.search(src.clean, a, b)
    if m and args:
        n = len(SPEC.findall(m.group("head"))) + 1  # the argument after the format
        if n < len(args):
            value = plain_name(src, *args[n])
            if value and not ABOUT_IT.match(src.bare, args[n][1]):
                return value, m.group("what").lower()
    return "", ""


_WHOLE_VALUE = re.compile(
    r"(?<![\w.])([a-z_]\w*)(?=\s*(?:\.\s*(?:description|debugDescription)\b|[,)\]]|$))"
)


def _logged_record(src: Source, a: int, b: int) -> str:
    """A record written whole to the log (user, user.description) that a password or token was
    put into in the lines above: user["password"] = ..., [dict setObject:... forKey:@"token"]."""
    for name in dict.fromkeys(_WHOLE_VALUE.findall(src.bare, a + 1, b)):
        key = _written_secret(src, name, a)
        if key and key != name:
            return f"{name}, which holds {key},"
    return ""


def _log_calls(src: Source) -> Iterator[tuple[Call, str, bool]]:
    """(call, its name, whether it hides values unless marked public) of every log call whose
    kind is known: print and debugPrint, NSLog, CocoaLumberjack, os_log, and a logger that is
    os.Logger (hides values) or one of the libraries that write them as they are."""
    for call in src.calls(_PRINT):
        fn = src.bare[call.start : call.open].strip()
        yield call, fn, fn == "os_log"
    loud = bool(_LOUD_LOGGERS.search(src.bare))
    for call in src.calls(_LOGGER):
        m = _LOGGER.match(src.bare, call.start)
        recv = m.group("recv") if m else ""
        made_here = re.search(
            rf"(?<![\w.]){re.escape(recv)}\s*(?::[^=\n]+)?=\s*(?:os\s*\.\s*)?Logger\s*\(", src.bare
        )
        if made_here or recv in ("Logger", "os.Logger"):
            yield call, "Logger", True
        elif loud:
            yield call, recv, False


_PUSH_TOKEN = re.compile(r"(?i)\bpush\b|\bapns\b|\bfcm\b|device token")


def _logs(src: Source) -> Iterator[Hit]:
    for call, fn, hides in _log_calls(src):
        if hides and not _PUBLIC.search(src.clean[call.open : call.close]):
            continue  # os_log and Logger hide a value unless it is marked public
        names = secret_names(src.bare[call.open : call.close])
        if names and _PUSH_TOKEN.search(src.clean[call.open : call.close]):
            names = []  # "Push token registered (\(token))": a push or device token signs nobody in
        what = names[0] if names else ""
        if not what:
            value, said = _said(src, call.open, call.close, call.args)
            what = f"{value} ({said})" if value else ""
        if not what:
            what = _logged_record(src, call.open, call.close)
        if not what:
            continue
        if fn in ("print", "debugPrint"):
            yield LOGS, call.start, f"{what} is printed to the app's console ({fn})", INFO
        else:
            yield LOGS, call.start, f"{what} is written to the device log ({fn})", MEDIUM


# --- a database the app keeps unencrypted -----------------------------------------------------
# Core Data, Realm, Couchbase Lite and YapDatabase write their objects to a plain file unless
# the app sets a key (Realm's encryptionKey, an encrypted store) or file protection.
_DATABASE = re.compile(
    r"\bimport\s+(?:CoreData|RealmSwift|Realm|YapDatabase|CouchbaseLite\w*)\b"
    r"|NSManagedObjectContext|insertNewObject|\brealm\s*\.\s*(?:add|write)\b|createDocument\s*\("
    r"|readWrite\s*\{|transaction\s*\.\s*setObject|putProperties"
)
_DB_ENCRYPTED = re.compile(r"encryptionKey|NSPersistentStoreFileProtectionKey|cipherKey|SQLCipher")
# obj.password = ..., obj?.cardNumber = ...: a field of a record set to a value.
_FIELD = re.compile(r"(?<![\w.])[a-z_]\w*\??\s*\.\s*(?P<field>[A-Za-z_]\w*)\s*=(?!=)\s*")
# transaction.setObject(value, forKey: key, inCollection:), setValue(v, forKey: "password"),
# ["password": value] handed to putProperties.
_DB_SET = re.compile(r"\b(?:setObject|setValue)\s*\(")
_DICT_KEY = re.compile(r'"(?P<key>[A-Za-z_]\w*)"\s*:\s*(?P<value>[^,\]\n]+)')


def _record(name: str) -> bool:
    return bool(secret_names(name)) and not _NOT_A_SECRET_KEY.search(name)


def _database(src: Source) -> Iterator[Hit]:
    if not _DATABASE.search(src.bare) or _DB_ENCRYPTED.search(src.bare):
        return
    what = "the app's database keeps {} unencrypted"
    for m in _FIELD.finditer(src.bare):
        value = src.bare[m.end() : src.statement(m.end())[1]]
        if _record(m.group("field")) and not _NOT_A_VALUE.fullmatch(value.strip(";")):
            yield STORAGE, m.start(), what.format(m.group("field")), MEDIUM
    for call in src.calls(_DB_SET):
        if len(call.args) < 2:
            continue
        held = src.clean[call.open : call.close]
        names = [n for n in secret_names(src.bare[call.open : call.close]) if _record(n)]
        key = re.search(r'forKey\s*:\s*"(?P<key>[^"\n]+)"', held)
        name = names[0] if names else key.group("key") if key and _record(key.group("key")) else ""
        if name:
            yield STORAGE, call.start, what.format(name), MEDIUM
    if "putProperties" in src.bare:
        for m in _DICT_KEY.finditer(src.clean):
            if _record(m.group("key")):
                yield STORAGE, m.start(), what.format(m.group("key")), MEDIUM


# --- typed text checked against a secret written in the code ----------------------------------
_TYPED_LITERAL = re.compile(
    r"(?<![\w.])(?P<name>[A-Za-z_]\w*)(?:\s*\.\s*text)?\s*==\s*\"(?P<value>[^\"\n\\]{6,})\""
)


def _typed_secret(src: Source) -> Iterator[Hit]:
    """A text field's text (passwordTextField.text, or a name given it) compared with a literal
    in the code: the secret ships inside the app."""
    typed = set(re.findall(r"(?<![\w.])(\w+)\s*=\s*[\w.]*[Tt]ext[Ff]ield\s*\.\s*text\b", src.bare))
    for m in _TYPED_LITERAL.finditer(src.clean):
        name = m.group("name")
        field = ".text" in m.group(0) and re.search(r"(?i)field$", name)
        said = secret_names(src.bare[m.start() : m.end()])
        if src.is_code(m.start()) and (field or name in typed) and said:
            yield (
                "shipped_secret",
                m.start(),
                "text typed into a field is checked against one written in the code",
                MEDIUM,
            )


# Each rule with the words a file must hold for the rule to read it (a quick first cut).
RULES: tuple[tuple[Rule, tuple[str, ...]], ...] = (
    (
        _database,
        ("CoreData", "Realm", "realm", "Yap", "Couchbase", "insertNewObject", "putProperties")
        + ("readWrite",),
    ),
    (_typed_secret, ("==",)),
    (_user_defaults, ("efaults", "AppStorage")),
    (_files, ("write", "createFile")),
    (_keychain, ("kSecAttrAccessibleAlways",)),
    (_logs, ("print", "NSLog", "os_log", "DDLog", "log", "Log")),
)  # fmt: skip
