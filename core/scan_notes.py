"""What a code scan could not read, as plain sentences, from its stored result: languages the
pattern checks don't read, files past the pattern file cap, files found with one kind of risky
pattern but left off its list, a data-flow run that stopped early,
folders without a lockfile, the caps of route reading, package use and the text readers, and
images the setup files name that the image cap or time left unread.
An empty list when everything was read. One wording for the scan page and the report.
Uses: nothing. Used by: app.routes.apps (results), app.services.report_groups,
worker.jobs.code_patterns (LANG_NAMES).
"""

from typing import Any

# The languages the pattern tools read, as a person would name them.
LANG_NAMES = {
    "python": "Python",
    "js": "JavaScript/TypeScript",
    "go": "Go",
    "sfc": "Vue/Svelte",
    "ruby": "Ruby",
    "php": "PHP",
    "elixir": "Elixir",
    "java": "Java/Kotlin",
    "csharp": "C#",
    "rust": "Rust",
    "dart": "Dart",
    "scala": "Scala",
    "lua": "Lua",
    "shell": "Shell",
    "perl": "Perl",
    "c": "C/C++",
    "solidity": "Solidity",
    "vb": "VB.NET",
    "fsharp": "F#",
    "clojure": "Clojure",
    "apex": "Apex",
    "swift": "Swift",
    "groovy": "Groovy",
    "powershell": "PowerShell",
    "crystal": "Crystal",
    "r": "R",
}
MAX_LANGS = 5  # languages named one per line; the rest share one line
MAX_FOLDERS = 3  # folders named in the lockfile line
# The readers of worker.jobs.code_text, by their name in the result, as a person would name them.
READER_NAMES = {
    "agent config": "AI agent config checks",
    "code rules": "checks for holes AI coding tools leave",
    "mobile app": "mobile app checks",
    "copied libraries": "check for copied JavaScript libraries",
    "model files": "AI model file check",
    "ci pipelines": "CI pipeline check",
    "mcp tool text": "MCP tool text check",
}


def _counts(value: Any) -> dict[str, int]:
    """A {name: count} mapping from stored data, keeping only whole counts above zero."""
    if not isinstance(value, dict):
        return {}
    return {str(k): n for k, n in value.items() if isinstance(n, int) and n > 0}


def _files(n: int) -> str:
    return f"{n:,} file{'' if n == 1 else 's'}"


def _was(n: int) -> str:
    return "was" if n == 1 else "were"


def in_sentence(title: str) -> str:
    """A title as it reads inside a sentence: "Weak hashing" -> "weak hashing", while a word in
    capitals keeps them ("SQL built from strings", "HTML output not escaped")."""
    return title[:1].lower() + title[1:] if title[1:2].islower() else title


def _category_notes(categories: Any) -> list[str]:
    """Files found with one kind of risky pattern but left off its list ({kind: {found, shown,
    title}}); an older result without a title names the kind by its key."""
    if not isinstance(categories, dict):
        return []
    out: list[str] = []
    for key, c in sorted(categories.items()):
        if not isinstance(c, dict):
            continue
        found, shown = c.get("found"), c.get("shown")
        if not (isinstance(found, int) and isinstance(shown, int)) or found <= shown:
            continue
        named = c.get("title")
        title = named if isinstance(named, str) else str(key)
        left = found - shown
        out.append(
            f"{_files(left)} with {in_sentence(title)} {_was(left)} found but not "
            f"listed: only the worst {shown:,} of {found:,} {'is' if shown == 1 else 'are'} "
            "shown as issues."
        )
    return out


def _pattern_notes(patterns: dict[str, Any]) -> list[str]:
    out: list[str] = []
    others = sorted(_counts(patterns.get("uncovered")).items(), key=lambda kv: (-kv[1], kv[0]))
    for name, n in others[:MAX_LANGS]:
        out.append(
            f"{n:,} {name} file{'' if n == 1 else 's'} {_was(n)} not checked for risky code "
            f"patterns: SecFlash's pattern checks don't read {name} yet."
        )
    rest = others[MAX_LANGS:]
    if rest:
        total = sum(n for _, n in rest)
        out.append(
            f"{_files(total)} in {len(rest)} more language{'' if len(rest) == 1 else 's'} "
            f"({', '.join(name for name, _ in rest)}) {_was(total)} not checked for risky code "
            "patterns either."
        )
    read = _counts(patterns.get("files"))
    for lang, n in sorted(_counts(patterns.get("cut")).items()):
        name = LANG_NAMES.get(lang, lang)
        done = read.get(lang, 0)
        if done:
            out.append(
                f"Only the first {done:,} {name} files were checked for risky code patterns; "
                f"the other {n:,} were left out."
            )
        else:
            out.append(
                f"{n:,} {name} file{'' if n == 1 else 's'} {_was(n)} left out of the risky "
                "code pattern checks."
            )
    out += _category_notes(patterns.get("categories"))
    opengrep = patterns.get("opengrep")
    stopped = str(opengrep.get("stopped") or "") if isinstance(opengrep, dict) else ""
    if stopped:
        out.append(
            f"The data-flow pattern checks stopped early at their {stopped}, so some files "
            "were not checked by them."
        )
    return out


def _lockfile_note(data: dict[str, Any]) -> list[str]:
    listed = data.get("not_checked")
    folders = [
        str(f.get("folder"))
        for f in (listed if isinstance(listed, list) else [])
        if isinstance(f, dict) and f.get("why") == "no lockfile" and f.get("folder")
    ]
    total = data.get("not_read_total")
    n = total if isinstance(total, int) and total > len(folders) else len(folders)
    if not n:
        return []
    names = ["the repo's top folder" if f == "." else f for f in folders[:MAX_FOLDERS]]
    more = f" and {n - len(names):,} more" if n > len(names) else ""
    where = f": {', '.join(names)}{more}" if names else ""
    if n == 1:
        return [
            "The packages in 1 folder were not checked for known holes, because it has no "
            f"lockfile{where}."
        ]
    return [
        f"The packages in {n:,} folders were not checked for known holes, because they have "
        f"no lockfile{where}."
    ]


def _other_notes(data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    routes = data.get("routes")
    if isinstance(routes, dict):
        left, read = routes.get("files_left_out"), routes.get("files")
        if isinstance(left, int) and left > 0 and isinstance(read, int):
            out.append(
                f"Only the first {read:,} route files were read for API endpoints; "
                f"the other {left:,} were left out."
            )
        dropped = routes.get("routes_left_out")
        kept = routes.get("endpoints")
        if isinstance(dropped, int) and dropped > 0 and isinstance(kept, list):
            out.append(
                f"Only the first {len(kept):,} API routes are listed; {dropped:,} more were "
                "left out."
            )
    use = data.get("package_use")
    if isinstance(use, dict) and use.get("capped") and isinstance(use.get("max_files"), int):
        out.append(
            f"Only the first {use['max_files']:,} source files were read to see which packages "
            "your code uses, so no package hole was marked as unused."
        )
    for reader, n in sorted(_counts(data.get("text_unread")).items()):
        what = READER_NAMES.get(reader, reader)
        out.append(
            f"{_files(n)} {_was(n)} not read by the {what}: too big, not readable or past "
            "the file limit."
        )
    return out + _image_note(data)


def _image_note(data: dict[str, Any]) -> list[str]:
    """Images the Dockerfiles and compose files name that were not read for known holes."""
    setup = data.get("setup")
    left = setup.get("images_left_out") if isinstance(setup, dict) else None
    if not isinstance(left, dict) or not isinstance(left.get("count"), int) or left["count"] < 1:
        return []
    n = left["count"]
    named = [str(i) for i in left.get("images") or [] if isinstance(i, str)][:MAX_FOLDERS]
    more = f" and {n - len(named):,} more" if n > len(named) else ""
    where = f" ({', '.join(named)}{more})" if named else ""
    why = left.get("why") if isinstance(left.get("why"), str) else ""
    return [
        f"{n:,} image{'' if n == 1 else 's'}{where} named in the Dockerfiles and compose files "
        f"{_was(n)} not read for known holes" + (f": {why}." if why else ".")
    ]


def code_scan_notes(data: dict[str, Any] | None) -> list[str]:
    """One sentence per thing the code scan could not read; [] when it read everything."""
    if not isinstance(data, dict):
        return []
    patterns = data.get("patterns")
    out = _pattern_notes(patterns) if isinstance(patterns, dict) else []
    return out + _lockfile_note(data) + _other_notes(data)


def result_notes(source: str, data: dict[str, Any] | None) -> list[str]:
    """The notes of one stored check result, by its source. Only the code scan has any."""
    return code_scan_notes(data) if source == "code_scan" else []
