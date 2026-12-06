"""Risky code in a native Android app's Java and Kotlin source, read as text (no tool reads these
languages here): a password, token or key written to the device log (by its name, or by
what the message beside it says it is); a password or token saved
with plain SharedPreferences, or a password written as typed into the app's SQLite database (SQL
that inserts or updates a row with it); a file or preference store opened for every app on the phone
(MODE_WORLD_READABLE, MODE_WORLD_WRITEABLE); SQL for the app's SQLite database with a value joined
inside its quotes (rawQuery, execSQL; not in an upgrade); a web view that may read the app's
files, or runs JavaScript and hands pages an object of the app's code (addJavascriptInterface),
or loads an address typed in or a file:// path; an encryption key or IV written in the code
(SecretKeySpec, IvParameterSpec, DESKeySpec from a string or a byte list); a file written to shared
storage (the SD card); a password written as typed into a temporary file (createTempFile); and
typed text checked against a secret written in the code. Weak crypto, the clipboard, HTML from
outside in a web view and objects read back from external storage are in android_more. Only names
are kept, never values. Test and debug source sets are skipped. Misses values built at run time
and a key that comes from another file.
Uses: re, worker.jobs.code_mobile (android_more, files, names, project, storage),
worker.jobs.code_patterns (own_follow.Source, own_text), worker.jobs.code_rules.model.
Used by: worker.jobs.code_mobile.
"""

import re
from collections.abc import Iterator

from core.findings import Severity
from worker.jobs.code_mobile import android_more, files
from worker.jobs.code_mobile.names import ABOUT_IT, secret_names
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_mobile.storage import tokenish
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import calls_of
from worker.jobs.code_rules.model import Place

LOGS = "log_secrets"
STORAGE = "plain_storage"
WORLD = "world_readable"
SQL = "local_sql"
WEBVIEW = "webview_files"
KEY = "fixed_key"
SCRIPT = "webview_script"
SHIPPED = "shipped_secret"
ENDINGS = {".java": "java", ".kt": "kotlin"}
MEDIUM, INFO = Severity.medium, Severity.info
_SKIP_DIR = re.compile(r"/(?:debug|androidTest|test|sharedTest)/")
_LOG = calls_of(
    r"Log\s*\.\s*(?:v|d|i|w|e|wtf)|Timber\s*\.\s*(?:v|d|i|w|e)"
    r"|System\s*\.\s*(?:out|err)\s*\.\s*print(?:ln)?|println"
)
# A log message that names a secret and then joins a value on: "password: " + typed.
_SAID = re.compile(
    r"\"[^\"\n]*\b(?P<what>(?i:password|passcode|passphrase|credit card|card number|cvv|pin code"
    r"|secret key|api key|credentials|login data))\s*(?:is|was)?\s*[:=>-]*\s*\"\s*\+\s*"
    r"(?P<name>[a-z_]\w*)"
)
# A log line a release build never runs.
_DEBUG_ONLY = re.compile(r"\bif\s*\(\s*(?:BuildConfig\s*\.\s*)?DEBUG\b")
_PLAIN_NAME = re.compile(r"\s*([A-Za-z_]\w*)\s*(?:\.\s*(?:getBytes|toByteArray)\s*\([^()]*\))?\s*")
_PUT = re.compile(r"\.\s*(?:putString|putStringSet)\s*\(")
_WORLD = re.compile(
    r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b|\.\s*set(?:Readable|Writable)\s*\(\s*true\s*,\s*false\s*\)"
)
_SQL = re.compile(r"\.\s*(?:rawQuery|execSQL)\s*\(")
# A value of the code's own: a local, a field or a parameter. Not a constant or a class
# (TABLE_NAME, System.currentTimeMillis(), Defaults.interval.value), not a method that is called.
_VARIABLE = re.compile(r"(?<![\w.$])\$?\{?([a-z_]\w*)(?!\w*\s*\()")
_KEYWORDS = frozenset(
    ["new", "String", "null", "this", "true", "false", "val", "var", "it", "as", "is", "in"]
)
_JOINED = re.compile(r"\+|\$\{?\w|\.\s*format\s*\(")
_FILE_ACCESS = re.compile(
    r"setAllow(?P<wide>UniversalAccessFromFileURLs|FileAccessFromFileURLs|FileAccess)\s*\(\s*true\s*\)"
    r"|(?<![\w])allow(?P<wide2>UniversalAccessFromFileURLs|FileAccessFromFileURLs|FileAccess)"
    r"\s*=\s*true"
)
_JS_ON = re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true")
_BRIDGE = re.compile(r"\.\s*addJavascriptInterface\s*\(")
_SPEC = re.compile(
    r"(?<![\w.])(?P<what>SecretKeySpec|IvParameterSpec|DESKeySpec|DESedeKeySpec)\s*\("
)
# A value written in the code: text turned into bytes, or a list of bytes (also an empty one).
_FIXED = re.compile(
    r"""\s*(?:"[^"\n]*"|new\s+byte\s*\[\s*\d*\s*\]|byteArrayOf\s*\(|ByteArray\s*\(\s*\d+\s*\)"""
    r"""|Base64\s*\.\s*decode\s*\(\s*"|\{)"""
)


def _logs(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    for call in src.calls(_LOG):
        if _DEBUG_ONLY.search(src.window(src.line(call.start), 2)):
            continue
        names = secret_names(src.bare[call.open : call.close])
        if not names:
            # A message made a line above: logMessage = "Password: ${password.text}". Not the
            # log's tag (the first of two or more), and not a class's name in what was given.
            for arg in call.args[1:] if len(call.args) > 1 else call.args:
                if _PLAIN_NAME.fullmatch(src.bare, *arg):
                    code, _ = _value(src, *arg)
                    if code != src.bare[slice(*arg)]:
                        names = names or [n for n in secret_names(code) if n[0].islower()]
        if names:
            yield LOGS, call.start, f"{names[0]} is written to the device log", MEDIUM
            continue
        # The message says what the value is: "... credit card: " + number.
        said = _SAID.search(src.clean, call.open, call.close)
        if said and not ABOUT_IT.match(src.bare, said.end()):
            what = (
                f"{said.group('name')} ({said.group('what').lower()}) is written to the device log"
            )
            yield LOGS, call.start, what, MEDIUM


# What putString is called on when it is not a settings store: a Bundle (saved screen state, a
# request's extras), an Intent's extras or a fragment's arguments. They live in memory.
_NOT_PREFS = re.compile(r"(?i)(?:state|bundle|extras?|args|arguments|intent|result)\s*\??$")
_PREFS_FILE = re.compile(
    r"SharedPreferences|getPreferences|PreferenceManager|\.edit\s*\(|\bedit\s*\{"
)


def _storage(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    if "EncryptedSharedPreferences" in src.bare or not _PREFS_FILE.search(src.bare):
        return
    for call in src.calls(_PUT):
        if len(call.args) < 2:
            continue
        if _NOT_PREFS.search(src.bare[max(0, call.start - 40) : call.start]):
            continue
        key = src.clean[slice(*call.args[0])].strip().strip('"')
        value = secret_names(src.bare[slice(*call.args[1])])
        name = key if tokenish(key) else value[0] if value else ""
        if name:
            password = re.search(r"(?i)pass|pwd|credential|secret", name)
            yield (
                STORAGE,
                call.start,
                f"SharedPreferences keeps {name} unencrypted",
                MEDIUM if password else INFO,
            )


def _world(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    for m in _WORLD.finditer(src.bare):
        mode = "MODE_WORLD_WRITEABLE" if "WRIT" in m.group(0).upper() else "MODE_WORLD_READABLE"
        yield WORLD, m.start(), f"a file or settings store is opened for every app ({mode})", MEDIUM


def _value(src: Source, a: int, b: int, hops: int = 1) -> tuple[str, str]:
    """(code, text with strings) of an expression, or of what the name there was given; with
    more hops, of what that name was given in turn (keyBytes = key.getBytes(), key = "...")."""
    for _ in range(hops):
        name = _PLAIN_NAME.fullmatch(src.bare, a, b)
        given = name and re.search(
            rf"(?<![\w.]){name.group(1)}\s*(?::[^=\n;]+)?=(?!=)\s*", src.bare
        )
        if not given:
            break
        a, b = given.end(), src.statement(given.end())[1]
    return src.bare[a:b], src.clean[a:b]


# Text can only go into SQL inside quotes: '" + name + "', '${name}', '%s'. What is joined in
# bare is a number (an id, a count, a state), a name of the app's own or a list of ids.
_QUOTED = re.compile(r"'\s*\"\s*\+|\+\s*\"\s*'|'\$\{?\w|'%[sd]'")
# A database upgrade the app runs once over its own rows: nobody types into it.
_UPGRADE = re.compile(r"(?i)(?:upgrader|migrations?)\w*\.(?:java|kt)$|/migrations?/")


def _sql(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    if _UPGRADE.search(src.rel):
        return
    for call in src.calls(_SQL):
        if not call.args:
            continue
        code, text = _value(src, *call.args[0])
        names = [n for n in _VARIABLE.findall(code) if n not in _KEYWORDS]
        if names and _JOINED.search(code) and _QUOTED.search(text):
            method = "rawQuery" if "rawQuery" in src.bare[call.start : call.open] else "execSQL"
            yield SQL, call.start, f"{method} runs SQL joined with {names[0]}", MEDIUM


# SQL that writes a row (INSERT, UPDATE, REPLACE) into the app's own database.
_WRITES_ROW = re.compile(r"(?i)\"\s*(?:INSERT|UPDATE|REPLACE)\b")
_PASSWORD = re.compile(r"(?i)pass|pwd|credential")
# The value is hashed or encrypted on the way in: not kept as typed.
_PROTECTED = re.compile(r"(?i)hash|digest|encrypt|cipher|bcrypt|scrypt|pbkdf|argon")


def _db_storage(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    """A password kept as typed in the app's own SQLite database: SQL that writes a row and
    joins in a value named for a password. Anyone with the phone's backup or a rooted phone reads
    the database file; the joined SQL is local_sql's to report."""
    for call in src.calls(_SQL):
        if not call.args:
            continue
        code, text = _value(src, *call.args[0])
        if not _WRITES_ROW.match(text.lstrip()) or _PROTECTED.search(code):
            continue
        names = [n for n in secret_names(code) if _PASSWORD.search(n)]
        if names:
            what = f"the app's own database keeps {names[0]} as typed, unencrypted"
            yield STORAGE, call.start, what, MEDIUM


def _webview(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    for m in _FILE_ACCESS.finditer(src.bare):
        which = m.group("wide") or m.group("wide2")
        wide = which != "FileAccess"
        what = f"a web view is allowed to read local files (allow{which})"
        yield WEBVIEW, m.start(), what, MEDIUM if wide else INFO
    if _JS_ON.search(src.bare):
        for m in _BRIDGE.finditer(src.bare):
            what = "a web view with JavaScript on hands pages an object of the app's code"
            yield WEBVIEW, m.start(), f"{what} (addJavascriptInterface)", MEDIUM


def _keys(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    for call in src.calls(_SPEC):
        if not call.args:
            continue
        _, text = _value(src, *call.args[0], hops=3)
        if _FIXED.match(text):
            spec = src.bare[call.start : call.open].strip()
            what = (
                "the IV for encryption is fixed in the code (IvParameterSpec)"
                if spec == "IvParameterSpec"
                else f"an encryption key is written in the code ({spec})"
            )
            yield KEY, call.start, what, MEDIUM


# Shared storage (the SD card): any app with storage access reads what is written there. The
# public folders (Pictures, Downloads) are made for sharing: saving a photo there is the point.
_EXTERNAL = re.compile(r"\bEnvironment\s*\.\s*getExternalStorageDirectory\s*\(")
_WRITES = re.compile(
    r"FileWriter|FileOutputStream|BufferedWriter|\bwriteText\s*\(|\bappendText\s*\("
)


def _external(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    if not _WRITES.search(src.bare):
        return  # the file only reads from shared storage
    for m in _EXTERNAL.finditer(src.bare):
        what = "a file is written to shared storage (getExternalStorageDirectory)"
        yield WORLD, m.start(), what, MEDIUM


# A temporary file the app writes a password into, as typed: a plain file in the app's folder (or
# the cache) that outlives the screen, readable from a backup or a rooted phone.
_TEMP = re.compile(r"(?<![\w.])(?P<name>[a-z_]\w*)\s*=\s*(?:File\s*\.\s*)?createTempFile\s*\(")
_WRITER = re.compile(
    r"(?<![\w.])(?P<writer>[a-z_]\w*)\s*=\s*(?:new\s+)?(?:FileWriter|FileOutputStream|PrintWriter"
    r"|BufferedWriter\s*\(\s*(?:new\s+)?FileWriter)\s*\(\s*(?P<file>[a-z_]\w*)\s*[,)]"
)
_WRITE_CALL = re.compile(r"\.\s*(?:write|append|print|println|writeText|appendText)\s*\(")


def _temp_file(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    temps = {m.group("name"): m.start() for m in _TEMP.finditer(src.bare)}
    if not temps:
        return
    writers = {m.group("writer"): m.group("file") for m in _WRITER.finditer(src.bare)}
    for call in src.calls(_WRITE_CALL):
        receiver = re.search(r"([A-Za-z_]\w*)\s*$", src.bare[: call.start])
        file = receiver.group(1) if receiver else ""
        file = writers.get(file, file)
        if file not in temps:
            continue
        written = src.bare[call.open : call.close]
        if call.args and _PLAIN_NAME.fullmatch(src.bare, *call.args[0]):
            written, _ = _value(src, *call.args[0])  # data = "... ${password.text}"
        names = [n for n in secret_names(written) if _PASSWORD.search(n)]
        if names and not _PROTECTED.search(written):
            what = f"a temporary file ({file}) keeps {names[0]} as typed, unencrypted"
            yield STORAGE, temps[file], what, MEDIUM


# A web view with JavaScript on that loads what the user typed, or a file:// path. (An address
# from an intent is the app's own unless the screen is exported: the manifest check says so.)
_LOAD = re.compile(r"\.\s*loadUrl\s*\(")
# A file:// address built from a value (a folder on shared storage); the app's own bundled page
# (file:///android_asset/help.html) is written whole.
_HANDED = re.compile(
    r"\.\s*getText\s*\(\s*\)|\.\s*text\s*\.\s*toString\s*\(|\"file://[^\"\n]*(?:\"\s*\+|\$\{?\w)"
)


def _webview_load(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    if not _JS_ON.search(src.bare):
        return
    for call in src.calls(_LOAD):
        if not call.args:
            continue
        _, text = _value(src, *call.args[0], hops=2)
        if _HANDED.search(src.clean[slice(*call.args[0])]) or _HANDED.search(text):
            what = "a web view with JavaScript on loads an address typed in, or a file (loadUrl)"
            yield SCRIPT, call.start, what, MEDIUM


# What the user typed checked against a text written in the code: the secret ships in the app.
_TYPED_EQUALS = re.compile(
    r"\.\s*(?:getText\s*\(\s*\)|text)\s*\.\s*toString\s*\(\s*\)\s*(?:\.\s*equals\s*\(\s*|==\s*)"
    r"\"[^\"\n]{6,}\"|\"[^\"\n]{6,}\"\s*\.\s*equals\s*\([^()\n]*\.\s*getText\s*\("
)


# Typed text kept in a name first (val post = field.text.toString()), or a text written in the
# code kept in a name (private val promoCode = "NEW2019").
_TYPED_NAME = re.compile(
    r"(?<![\w.])(?P<name>[a-z_]\w*)\s*(?::\s*String\??\s*)?=\s*[\w.?]+\s*\.\s*"
    r"(?:getText\s*\(\s*\)|text)\s*\.\s*toString\s*\(\s*\)\s*(?:\.\s*trim\s*\(\s*\)\s*)?[;\n]"
)
_LITERAL_NAME = re.compile(
    r"(?<![\w.])(?P<name>[A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*\"[^\"\n$]{6,}\"\s*[;\n]"
)
_TYPED_TEXT = r"\.\s*(?:getText\s*\(\s*\)|text)\s*\.\s*toString\s*\(\s*\)"


def _typed_secret(src: Source) -> Iterator[tuple[str, int, str, Severity]]:
    what = "text typed into a field is checked against one written in the code"
    for m in _TYPED_EQUALS.finditer(src.clean):
        if src.is_code(m.start()) or src.clean[m.start()] == '"':
            yield SHIPPED, m.start(), what, MEDIUM
    typed = {m.group("name") for m in _TYPED_NAME.finditer(src.bare)}
    fixed = {m.group("name") for m in _LITERAL_NAME.finditer(src.clean) if src.is_code(m.start())}
    checks = [
        rf"(?<![\w.]){re.escape(n)}\s*(?:==\s*|\.\s*equals\s*\(\s*)\"[^\"\n]{{6,}}\"" for n in typed
    ]
    checks += [
        rf"{_TYPED_TEXT}\s*(?:==\s*|\.\s*equals\s*\(\s*){re.escape(n)}(?![\w(])" for n in fixed
    ]
    for rx in checks:
        for m in re.finditer(rx, src.clean):
            if src.is_code(m.start()):
                yield SHIPPED, m.start(), what, MEDIUM


_RULES = (
    _logs,
    _storage,
    _db_storage,
    _world,
    _sql,
    _webview,
    _keys,
    _external,
    _webview_load,
    _typed_secret,
    _temp_file,
    *android_more.RULES,
)
_WORDS = re.compile(
    r"Log\.|Timber\.|print|putString|MODE_WORLD|setReadable|setWritable|rawQuery|execSQL"
    r"|[aA]llow(?:Universal|File)Access|addJavascriptInterface|SecretKeySpec|IvParameterSpec"
    r"|getExternalStorage|loadUrl|\.equals\s*\(\s*\"|toString\s*\(\s*\)\s*==|createTempFile"
    r"|\.text\s*\.\s*toString|getText\s*\(\s*\)\s*\.\s*toString|KeySpec|" + android_more.WORDS
)


def check_text(rel: str, text: str) -> list[Place]:
    lang = next((v for k, v in ENDINGS.items() if rel.endswith(k)), None)
    if lang is None or not _WORDS.search(text):
        return []
    src = Source(rel, lang, text)
    out = [
        Place(kind, rel, src.line(offset), what, severity)
        for rule in _RULES
        for kind, offset, what, severity in rule(src)
    ]
    return list(dict.fromkeys(out))


def check(repo: files.Repo, proj: Project) -> list[Place]:
    if not proj.android:
        return []
    out: list[Place] = []
    for rel in repo.paths:
        if not rel.endswith(tuple(ENDINGS)) or not proj.owns(rel):
            continue
        # Judged by the folders above the package: com/example/... is a package name, not a
        # folder of examples.
        above = re.split(r"/(?:java|kotlin)/", f"/{rel}", maxsplit=1)[0]
        if files.is_test(f"{above}/") or _SKIP_DIR.search(f"/{rel}"):
            continue
        text = repo.read(rel)
        if text:
            out += check_text(rel, text)
    return out
