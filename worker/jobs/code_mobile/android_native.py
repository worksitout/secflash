"""Risky code in a native Android app's C and C++ library (src/main/jni, src/main/cpp), read as
text: text the Java side hands over (JNI GetStringUTFChars and the like) copied into a buffer of
fixed size with no length limit (strcpy, strcat, sprintf, memcpy by the text's own length), and a
secret written in the library (#define or a constant named for a key, password or token) that
what comes in is compared with. Only names are kept, never values. Test folders are skipped.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_patterns (own_follow.Source),
worker.jobs.code_rules.model. Used by: worker.jobs.code_mobile.
"""

import re
from collections.abc import Iterator

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import calls_of
from worker.jobs.code_rules.model import Place

NATIVE_COPY = "native_copy"
SHIPPED = "shipped_secret"
ENDINGS = (".c", ".cc", ".cpp", ".cxx")
_NATIVE_DIR = re.compile(r"/src/[^/]+/(?:jni|cpp)/")
_SKIP_DIR = re.compile(r"/(?:debug|androidTest|test|sharedTest)/")
MEDIUM = Severity.medium

# A value the Java side handed over: jstring and byte array contents read into a C pointer.
_HANDED = re.compile(
    r"(?<![\w.])(?P<name>[A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?"
    r"(?:\(\s*\*\s*env\s*\)\s*->|env\s*->)\s*Get(?:StringUTFChars|StringChars|ByteArrayElements)\s*\("
)
# A buffer of fixed size on the stack or in a struct: char code[20], char buf[MAX].
_BUFFER = re.compile(r"\b(?:unsigned\s+)?char\s+(?P<name>[A-Za-z_]\w*)\s*\[\s*[A-Za-z_0-9]+\s*\]")
# Copies with no limit: the whole source, however long it is.
_COPY = calls_of(r"strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat|memcpy|memmove")
# A constant named for a secret, written as text.
_SECRET_NAME = r"[A-Za-z_]*(?:KEY|SECRET|PASS(?:WORD)?|PWD|TOKEN|PIN)[A-Za-z_0-9]*"  # noqa: S105
_DEFINED = re.compile(
    rf"(?m)^[ \t]*#[ \t]*define[ \t]+(?P<name>{_SECRET_NAME})[ \t]+\"[^\"\n]{{4,}}\""
    rf"|\bconst\s+char\s*(?:\*\s*(?:const\s+)?)?(?P<cname>{_SECRET_NAME})\s*(?:\[\s*\])?\s*=\s*"
    r"\"[^\"\n]{4,}\"",
    re.I,
)
_COMPARE = calls_of(r"strcmp|strncmp|strcasecmp|strncasecmp|memcmp")


def _name(src: Source, a: int, b: int) -> str:
    m = re.fullmatch(r"\s*\(?\s*(?:\(\s*[\w\s*]+\)\s*)?&?\s*([A-Za-z_]\w*)\s*\)?\s*", src.bare[a:b])
    return m.group(1) if m else ""


def _copies(src: Source) -> Iterator[tuple[str, int, str]]:
    handed = {m.group("name") for m in _HANDED.finditer(src.bare)}
    buffers = {m.group("name") for m in _BUFFER.finditer(src.bare)}
    if not handed or not buffers:
        return
    for call in src.calls(_COPY):
        if len(call.args) < 2:
            continue
        func = re.match(r"\w+", src.bare[call.start :])
        what = func.group(0) if func else "a copy"
        dest = _name(src, *call.args[0])
        if dest not in buffers:
            continue
        if what in ("memcpy", "memmove"):
            # Copied by the source's own length: strlen(handed).
            size = src.bare[slice(*call.args[-1])]
            if not any(re.search(rf"strlen\s*\(\s*{re.escape(h)}\s*\)", size) for h in handed):
                continue
            source = _name(src, *call.args[1])
        elif what.endswith("printf"):
            rest = src.bare[call.args[1][0] : call.close]
            source = next(
                (h for h in handed if re.search(rf"(?<!\w){re.escape(h)}(?!\w)", rest)), ""
            )
        else:
            source = _name(src, *call.args[1])
        if source in handed:
            yield (
                NATIVE_COPY,
                call.start,
                f"{what} copies {source}, handed over from Java, into {dest}, a buffer of fixed "
                "size, with no length limit",
            )


def _secrets(src: Source) -> Iterator[tuple[str, int, str]]:
    compares = [src.bare[call.open : call.close] for call in src.calls(_COMPARE)]
    if not compares:
        return
    for m in _DEFINED.finditer(src.clean):
        name = m.group("name") or m.group("cname")
        if any(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", c) for c in compares):
            what = f"{name} is written in the app's native library and input is compared with it"
            yield SHIPPED, m.start(), what


def check_text(rel: str, text: str) -> list[Place]:
    if not rel.endswith(ENDINGS) or "JNIEnv" not in text:
        return []
    src = Source(rel, "objc", text)  # C's comments and strings, as Objective-C reads them
    out = [
        Place(kind, rel, src.line(offset), what, MEDIUM)
        for rule in (_copies, _secrets)
        for kind, offset, what in rule(src)
    ]
    return list(dict.fromkeys(out))


def check(repo: files.Repo, proj: Project) -> list[Place]:
    if not proj.android:
        return []
    out: list[Place] = []
    for rel in repo.paths:
        if not rel.endswith(ENDINGS) or not proj.owns(rel) or not _NATIVE_DIR.search(f"/{rel}"):
            continue
        if _SKIP_DIR.search(f"/{rel}"):
            continue
        text = repo.read(rel)
        if text:
            out += check_text(rel, text)
    return out
