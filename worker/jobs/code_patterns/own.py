"""SecFlash's own line rules for the code pattern scan (the "sfrules" tool): what no other tool
here has a rule for, read from the text of Python, JavaScript/TypeScript, Ruby and PHP files,
of Java and Kotlin server code (own_jvm.py), of C# server code (own_dotnet.py), of Rust server
code (own_rust.py), of shell scripts (own_shell.py), of Perl (own_perl.py), of C and C++
(own_c.py), of Dart, Scala and Lua (own_dart.py, own_scala.py, own_lua.py), of Swift, Groovy
and PowerShell (own_swift.py, own_groovy.py, own_powershell.py), of Solidity, VB.NET, F# and
Apex (own_solidity.py, own_vbfs.py, own_apex.py) and of ERB, Haml, Slim,
Blade, Twig, Jinja, Django, Razor and Phoenix views (own_views.py). A rule either sees a switch in
the code (the CSRF check off, token checks off) or sees request data in a dangerous call,
followed inside one file (own_follow.py), or across files with what a first pass over the
repo learnt (own_repo.py: a PHP include, a service class a controller calls). A followed value
keeps its lines as its flow (one line when the request is read inside the call itself), with
the names its first line reads (the key or field, never the code) and the route its handler is
declared for (flow_names). This file picks the rules for a file by its language and the words
in it, runs them over a repo's files within a time budget, and lets a rule module take a second
look at everything found (Laravel's models, a Rails app's defaults). Files are read as text,
never run.
Uses: re, time, .own_follow, .own_repo, .own_web, .own_writes, .own_settings, .own_jwt, .own_sql,
.own_jvm, .own_dotnet, .own_rust, .own_ids, .own_run, .own_config, .own_cross, .own_exposure,
.own_views, .own_redos, .own_shell, .own_perl, .own_c, .own_dart, .own_scala, .own_lua,
.own_swift, .own_groovy, .own_powershell, .own_solidity, .own_vbfs, .own_apex, .flow,
.flow_names, .own_jvm_words.
Used by: worker.jobs.code_patterns.tools (run_own).
"""

import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path

from worker.jobs.code_patterns import flow_names
from worker.jobs.code_patterns import own_jvm_words as jvm
from worker.jobs.code_patterns.files import script_language
from worker.jobs.code_patterns.flow import SINK, SOURCE, STEP, Flow, one_line
from worker.jobs.code_patterns.flow_names import route_of_file
from worker.jobs.code_patterns.own_follow import SOURCES, Found, Source
from worker.jobs.code_patterns.own_repo import Repo

TOOL = "sfrules"
ENDINGS = {
    ".py": "python",
    ".rb": "ruby",
    ".rake": "ruby",
    ".php": "php",
    ".java": "java",
    ".kt": "kotlin",
    ".cs": "csharp",
    ".rs": "rust",
    # C/C++, shell scripts and Perl (own_c.py, own_shell.py, own_perl.py).
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell",
    ".pl": "perl", ".pm": "perl", ".cgi": "perl", ".psgi": "perl",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".cxx": "c", ".hh": "c",
    ".hxx": "c", ".ino": "c",
    # Dart, Scala and Lua (own_dart.py, own_scala.py, own_lua.py).
    ".dart": "dart", ".scala": "scala", ".sc": "scala", ".lua": "lua",
    # Solidity, VB.NET, F# and Apex (own_solidity.py, own_vbfs.py, own_apex.py).
    ".sol": "solidity", ".vb": "vb", ".fs": "fsharp", ".fsx": "fsharp", ".cls": "apex",
    # Swift, Groovy and PowerShell (own_swift.py, own_groovy.py, own_powershell.py).
    ".swift": "swift", ".groovy": "groovy", ".gvy": "groovy", ".gsh": "groovy",
    "Jenkinsfile": "groovy", ".jenkinsfile": "groovy", ".ps1": "powershell",
    ".psm1": "powershell",
}  # fmt: skip
JS_ENDINGS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
BUDGET = 300  # seconds for one repo; the files not reached by then count as not read


def language_of(rel: str) -> str | None:
    """Which language's rules a file gets, by its ending; None for one no rule here reads.
    A view file (ERB, Blade, Twig) is its own language: x.blade.php is not PHP."""
    from worker.jobs.code_patterns import own_views

    if view := own_views.language_of(rel):
        return view
    if rel.endswith(tuple(own_views.ENDINGS)):
        return None  # a plain-text view
    for end, lang in ENDINGS.items():
        if rel.endswith(end):
            return lang
    return "js" if rel.endswith(JS_ENDINGS) else None


Check = Callable[[Source], Iterable[Found]]


@dataclass(frozen=True)
class Module:
    """One file of rules: its checks per language, the words a file must hold for any of them
    to matter, and an optional second pass over everything found in the repo."""

    checks: dict[str, tuple[Check, ...]]
    words: dict[str, str]
    after: Callable[[dict[str, list[Found]]], None] | None = None


def _modules() -> tuple[Module, ...]:
    from worker.jobs.code_patterns import (
        own_apex,
        own_c,
        own_config,
        own_cross,
        own_dart,
        own_dotnet,
        own_exposure,
        own_groovy,
        own_ids,
        own_jelly,
        own_jvm,
        own_jwt,
        own_lua,
        own_lwc,
        own_perl,
        own_powershell,
        own_redos,
        own_run,
        own_rust,
        own_scala,
        own_settings,
        own_shell,
        own_solidity,
        own_sql,
        own_swift,
        own_vbfs,
        own_web,
        own_writes,
    )

    return (
        own_shell.MODULE,
        own_perl.MODULE,
        own_c.MODULE,
        own_web.MODULE,
        own_writes.MODULE,
        own_settings.MODULE,
        own_jwt.MODULE,
        own_sql.MODULE,
        own_jvm.MODULE,
        own_dotnet.MODULE,
        own_rust.MODULE,
        own_dart.MODULE,
        own_scala.MODULE,
        own_lua.MODULE,
        own_swift.MODULE,
        own_groovy.MODULE,
        own_jelly.MODULE,
        own_lwc.MODULE,
        own_powershell.MODULE,
        own_ids.MODULE,
        own_run.MODULE,
        own_config.MODULE,
        own_cross.MODULE,
        own_exposure.MODULE,
        own_redos.MODULE,
        own_solidity.MODULE,
        own_vbfs.MODULE,
        own_apex.MODULE,
    )


def check_text(
    rel: str, text: str, lang: str | None = None, repo: Repo | None = None
) -> list[Found]:
    """What the rules find in one file's text. repo: what the first pass learnt about the whole
    repo (own_repo); without it nothing is followed across files."""
    from worker.jobs.code_patterns import own_views

    lang = lang or language_of(rel)
    if lang is None:
        return []
    if lang in own_views.VIEW_LANGS:
        return own_views.check(lang, rel, text, repo)
    todo = [
        check
        for module in _modules()
        if lang in module.words and re.search(module.words[lang], text)
        for check in module.checks.get(lang, ())
    ]
    if not todo:
        return []
    src = Source(rel, lang, text, repo)
    out: dict[tuple[str, str, int], Found] = {}
    for check in todo:
        for found in check(src):
            out.setdefault((found.at, found.rule, found.line), found)
    lines = text.splitlines()
    return [named(found, text, lines, lang) for found in out.values()]


def run(
    root: Path, files: list[str], config: Iterable[str] = (), budget: float = BUDGET
) -> tuple[list[tuple[str, Found]], set[str], bool]:
    """((file, what was found there) for every place, the files that weren't read, and whether
    the time budget ran out before the last file). config: settings files (Symfony's YAML, a
    committed .env, nginx and Apache files) read by the rules made for them."""
    from worker.jobs.code_patterns import own_repo

    by_file: dict[str, list[Found]] = {}
    unread: set[str] = set()
    stop_at = time.monotonic() + budget
    stopped = False
    repo = own_repo.build(root, files, min(budget, own_repo.BUDGET))
    seen: set[tuple[str, str, int]] = set()
    named = [(f, language_of(f) or script_language(root, f)) for f in files]
    for rel, lang in named + [(f, "yaml") for f in config]:
        if lang is None:
            continue
        if stopped or time.monotonic() > stop_at:
            stopped = True
            unread.add(rel)
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            unread.add(rel)
            continue
        found = check_text(rel, text, lang, repo) if lang != "yaml" else settings_file(rel, text)
        for f in found:
            # A path across files is placed where it ends; two callers of one call are one place.
            if (f.at or rel, f.rule, f.line) not in seen:
                seen.add((f.at or rel, f.rule, f.line))
                by_file.setdefault(f.at or rel, []).append(f)
    for module in _modules():
        if module.after:
            module.after(by_file)
    return [(rel, f) for rel, found in by_file.items() for f in found], unread, stopped


def settings_file(rel: str, text: str) -> list[Found]:
    """A settings file by its kind: a committed .env, an nginx or Apache file, Symfony's YAML."""
    from worker.jobs.code_patterns import own_settings

    name = rel.rsplit("/", 1)[-1]
    if name.startswith(".env"):
        return own_settings.dotenv(text, rel)
    if name == ".htaccess" or name.endswith(".conf"):
        return own_settings.server_conf(text)
    return own_settings.symfony_yaml(text)


def flow_of(rel: str, found: Found) -> Flow | None:
    """The two ends of a followed value, with what the origin line reads and the route it comes
    in through. Request data read inside the call itself is a path of one line: traced too."""
    if not found.origin:
        return None
    if found.origin_file:
        steps = [(SOURCE, found.origin_file, found.origin)]
        steps += [(STEP, f, n) for f, n in found.via]
        route = found.route or route_of_file(found.origin_file)
        return Flow((*steps, (SINK, rel, found.line)), 0, found.names, route)
    route = found.route or route_of_file(rel)
    if found.origin == found.line:
        return one_line(rel, found.line, found.names, route)
    return Flow(((SOURCE, rel, found.origin), (SINK, rel, found.line)), 0, found.names, route)


def line_names(line: str, lang: str) -> tuple[str, ...]:
    """What the line request data comes in on reads by name: the keys along each request read
    on it (request.form["host"], $_GET['page']), a Spring parameter's name (@RequestParam
    String q), else the variable the line assigns to (host = request.form)."""
    line = line[: flow_names.MAX_TEXT]
    params: list[str] = []
    if lang in ("java", "kotlin"):
        params = [m.group("jname") or m.group("kname") for m in jvm.PARAM.finditer(line)]
        reads = [m.start() for m in jvm.REQUEST.finditer(line)]
    else:
        source = SOURCES.get(lang)
        reads = [m.start() for m in source.finditer(line)] if source else []
    names = [n for at in reads for n in flow_names.keyed(line, at)]
    names += [p for p in params if p and flow_names.NAME.fullmatch(p)]
    return tuple(dict.fromkeys(names))[: flow_names.MAX_NAMES] or flow_names.assigned(line)


def named(found: Found, text: str, lines: list[str], lang: str) -> Found:
    """A followed value with the names its origin line reads and its handler's route."""
    if not found.origin or found.origin > len(lines):
        return found
    names = line_names(lines[found.origin - 1], lang)
    return replace(found, names=names, route=flow_names.route_above(text, found.origin, lang))
