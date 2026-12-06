"""More risky code in a native Android app's Java and Kotlin source, read as text, in the words the
iOS rules use for the same weakness: encryption that can be broken (DES, 3DES, RC4, ECB mode)
and a password or PIN hashed with MD5 or SHA-1; a secret put on the clipboard; a web view with
JavaScript on that shows HTML built from what was typed, scanned or handed over in an intent
(loadData); and objects read back (ObjectInputStream) from a file on shared storage, where any
app can swap it. Only names are kept, never values.
Uses: re, worker.jobs.code_mobile.names, worker.jobs.code_patterns.own_follow.Source.
Used by: worker.jobs.code_mobile.android_code (check_text runs these with its own rules).
"""

import re
from collections.abc import Iterator

from core.findings import Severity
from worker.jobs.code_mobile.names import secret_names
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import calls_of

CRYPTO = "weak_crypto"
CLIPBOARD = "clipboard"
SCRIPT = "webview_script"
UNARCHIVE = "unarchive"
MEDIUM, INFO = Severity.medium, Severity.info
Hit = tuple[str, int, str, Severity]

# --- crypto -----------------------------------------------------------------------------------
# A cipher named by its transformation text: "DES", "DESede/CBC/...", "RC4", "AES/ECB/..." and
# a bare "AES", which Java runs in ECB mode.
_CIPHER = re.compile(
    r"(?:Cipher|SecretKeyFactory|KeyGenerator)\s*\.\s*getInstance\s*\(\s*\""
    r"(?P<name>(?i:DES(?:ede)?|3DES|TripleDES|RC4|ARCFOUR)(?:/[^\"]*)?|[^\"/]+/ECB/[^\"]*|AES)\""
)
_DIGEST = re.compile(r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?P<name>(?i:MD5|SHA-?1))\"")
_PASSWORD = re.compile(r"(?i)pass|pwd|pin|credential|secret")


def _crypto(src: Source) -> Iterator[Hit]:
    for m in _CIPHER.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        name = m.group("name")
        what = (
            f"encryption in ECB mode, which shows where the data repeats ({name})"
            if "ECB" in name.upper() or name == "AES"
            else f"encryption with an algorithm that can be broken ({name})"
        )
        yield CRYPTO, m.start(), what, MEDIUM
    for m in _DIGEST.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        # What it hashes: the same statement, or the update/digest calls of the next lines.
        a, b = src.statement(m.start())
        near = src.bare[a:b] + src.window(src.line(m.start()), 0, 3)
        hashed = re.findall(
            r"\.\s*(?:digest|update)\s*\(([^()\n]*(?:\([^()\n]*\))?[^()\n]*)\)", near
        )
        names = [n for n in secret_names(" ".join(hashed)) if _PASSWORD.search(n)]
        if names:
            what = f"{names[0]} is hashed with {m.group('name').upper()}"
            yield CRYPTO, m.start(), what, MEDIUM


# --- clipboard --------------------------------------------------------------------------------
_CLIP = calls_of(r"ClipData\s*\.\s*newPlainText")
_CLIP_LABEL = re.compile(r"(?i)password|passcode|\bpin\b|otp|one.time|card|cvv|token|secret")


def _clipboard(src: Source) -> Iterator[Hit]:
    if "setPrimaryClip" not in src.bare:
        return
    for call in src.calls(_CLIP):
        if len(call.args) < 2:
            continue
        label = src.clean[slice(*call.args[0])]
        names = secret_names(src.bare[slice(*call.args[1])])
        said = _CLIP_LABEL.search(label) if label.strip().startswith('"') else None
        if names or said:
            what = names[0] if names else f"a value labelled {label.strip()}"
            yield (
                CLIPBOARD,
                call.start,
                f"{what} is copied to the clipboard, where other apps can read it",
                INFO,
            )


# --- a web view showing HTML built from outside -------------------------------------------------
_LOAD_DATA = calls_of(r"loadData|loadDataWithBaseURL")
_JS_ON = re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true")
# Text from outside the code: typed into a field, scanned, or handed over in an intent or a link.
_OUTSIDE = re.compile(
    r"\.\s*getText\s*\(\s*\)|\.\s*text\b|getStringExtra\s*\(|getQueryParameter\s*\("
    r"|\.\s*extras\b|getExtras\s*\(\)"
)
_NAME = re.compile(r"(?<![\w.])\$?\{?([a-z_]\w*)")


def _given(src: Source, name: str) -> str:
    m = re.search(rf"(?<![\w.]){re.escape(name)}\s*(?::[^=\n;]+)?=(?!=)\s*", src.bare)
    if not m:
        return ""
    if src.bare.startswith('"""', m.end()):  # a Kotlin text over several lines
        end = src.bare.find('"""', m.end() + 3)
        return src.bare[m.end() : end + 3 if end > 0 else len(src.bare)]
    return src.bare[m.end() : src.statement(m.end())[1]]


def _from_outside(src: Source, a: int, b: int) -> bool:
    """Whether the expression, or a name in it a line above was given (two steps), reads text
    from outside the code."""
    todo, seen = [src.bare[a:b]], set()
    for _ in range(3):
        nxt = []
        for code in todo:
            if _OUTSIDE.search(code):
                return True
            for name in _NAME.findall(code):
                if name not in seen:
                    seen.add(name)
                    nxt.append(_given(src, name))
        todo = [c for c in nxt if c]
    return False


def _load_data(src: Source) -> Iterator[Hit]:
    if not _JS_ON.search(src.bare):
        return
    for call in src.calls(_LOAD_DATA):
        with_base = "WithBaseURL" in src.bare[call.start : call.open]
        index = 1 if with_base else 0
        if len(call.args) <= index:
            continue
        if _from_outside(src, *call.args[index]):
            fn = "loadDataWithBaseURL" if with_base else "loadData"
            what = f"a web view with JavaScript on shows HTML built from text from outside ({fn})"
            yield SCRIPT, call.start, what, MEDIUM


# --- objects read back from shared storage ----------------------------------------------------
_OBJECTS = re.compile(r"\bObjectInputStream\s*\(")
_SHARED = re.compile(
    r"getExternalStorageDirectory|getExternalFilesDir|getExternalCacheDir"
    r"|getExternalStoragePublicDirectory|\"/sdcard/"
)


def _unarchive(src: Source) -> Iterator[Hit]:
    if not _SHARED.search(src.bare):
        return
    for m in _OBJECTS.finditer(src.bare):
        what = (
            "objects are read back (ObjectInputStream) from a file on external storage, which"
            " other apps can write on older Android versions"
        )
        yield UNARCHIVE, m.start(), what, MEDIUM


RULES = (_crypto, _clipboard, _load_data, _unarchive)
WORDS = r"getInstance|newPlainText|loadData|ObjectInputStream"
