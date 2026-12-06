"""Risky code in an iOS app's own Swift and Objective-C source (.swift, .m, .mm, .h), read as text
(no tool here reads these languages): which files are the app's own, and the readers the rules
share. Left out: test and UI-test targets, CocoaPods, Carthage and Swift package checkouts,
build output, generated files, folders of someone else's code (vendor and third-party folders,
a folder with its own licence file, a file that opens with another project's licence), and
everything between `#if DEBUG` and its `#else` or `#endif`. The rules are in ios_secrets
(storage, Keychain, logs), ios_rules (certificates, crypto, random numbers, SQL) and ios_web (web
views, links, the clipboard, unarchiving, Face ID). Only names are kept, never values.
Uses: re, worker.jobs.code_mobile (files, project, ios_read, ios_rules, ios_secrets, ios_web),
worker.jobs.code_patterns.own_follow (Source), worker.jobs.code_rules.model.
Used by: worker.jobs.code_mobile.
"""

import re

from worker.jobs.code_mobile import files, ios_rules, ios_secrets, ios_web
from worker.jobs.code_mobile.ios_read import without_debug
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_rules.model import Place

ENDINGS = {".swift": "swift", ".m": "objc", ".mm": "objc", ".h": "objc"}
# The language a person reads for each ending, and the name the pattern scan counts it under
# when it names languages it did not read (.h is "C/C++" there).
LANG_OF = {".swift": "Swift", ".m": "Objective-C", ".mm": "Objective-C", ".h": "Objective-C"}
COUNTED_AS = {".swift": "Swift", ".h": "C/C++"}

# Test targets as Xcode names them (AppTests/, AppUITests/), and test and mock files.
_TESTS = re.compile(
    r"/[^/]*(?:Tests?|Specs?)/|/[^/]*(?:Tests?|Spec|Mocks?|Stubs?|Fakes?)\.(?:swift|mm?|h)$"
    r"|/Preview Content/"
)
_THIRD_PARTY = re.compile(
    r"(?i)/(?:Pods|Carthage|\.build|DerivedData|SourcePackages|vendors?|third[ _-]?party[^/]*"
    r"|externals?|submodules)/"
)
_GENERATED = re.compile(
    r"(?i)(?:\.generated\.swift|\+Generated\.swift|\.pb\.swift|\.grpc\.swift|\.g\.swift"
    r"|/R\.generated\.swift)$|/Generated/"
)
_LICENCE_FILE = re.compile(r"(?i)/(?:LICEN[SC]E|COPYING)(?:\.\w+)?$")
_LICENCE_HEAD = re.compile(
    r"\A\s*(?:/\*(?:[^*]|\*(?!/))*?|(?://[^\n]*\n\s*)*?//[^\n]*?)"
    r"(?:Licensed under|Released under|MIT [Ll]icen[sc]e|Apache [Ll]icen[sc]e|BSD [Ll]icen[sc]e"
    r"|Software License Agreement|Permission is hereby granted)"
)


def _skipped(rel: str, licensed: set[str]) -> bool:
    path = f"/{rel}"
    if _TESTS.search(path) or _THIRD_PARTY.search(path) or _GENERATED.search(path):
        return True
    return files.is_test(rel) or any(path.startswith(f"/{d}/") for d in licensed)


def _licensed_folders(repo: files.Repo, proj: Project) -> set[str]:
    """Folders inside the project that hold their own licence file: someone else's code."""
    out = set()
    for rel in repo.paths:
        if proj.owns(rel) and _LICENCE_FILE.search(f"/{rel}"):
            folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
            if folder and folder != proj.root and proj.owns(folder + "/x"):
                out.add(folder)
    return out


def check_text(rel: str, text: str) -> list[Place]:
    lang = next((v for k, v in ENDINGS.items() if rel.endswith(k)), None)
    if lang is None or _LICENCE_HEAD.match(text):
        return []
    rules = [
        rule
        for rule, words in (*ios_secrets.RULES, *ios_rules.RULES, *ios_web.RULES)
        if any(w in text for w in words)
    ]
    if not rules:
        return []
    src = Source(rel, lang, without_debug(text))
    out = [
        Place(kind, rel, src.line(offset), what, severity)
        for rule in rules
        for kind, offset, what, severity in rule(src)
    ]
    return list(dict.fromkeys(out))


def sources(repo: files.Repo, proj: Project) -> list[str]:
    """The app's own Swift and Objective-C files in a project."""
    if not proj.ios:
        return []
    licensed = _licensed_folders(repo, proj)
    return [
        rel
        for rel in repo.paths
        if rel.endswith(tuple(ENDINGS)) and proj.owns(rel) and not _skipped(rel, licensed)
    ]


def check(repo: files.Repo, proj: Project, read: dict[str, int] | None = None) -> list[Place]:
    """The places found in the project's own source. `read` counts the files read per
    language (by the pattern scan's names, see COUNTED_AS, and Objective-C)."""
    out: list[Place] = []
    for rel in sources(repo, proj):
        text = repo.read(rel)
        if text is None:
            continue
        if read is not None:
            ending = rel[rel.rfind(".") :]
            for name in {LANG_OF[ending], COUNTED_AS.get(ending, "")} - {""}:
                read[name] = read.get(name, 0) + 1
        out += check_text(rel, text)
    return out
