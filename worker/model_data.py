"""The library call lists in worker/data/models: per language, which calls hand the app request
input (sources) and which are dangerous to pass it to (sinks), from CodeQL's model data files and
Pysa's taint stubs (both MIT, data only; worker/data/models/README.md). Read once per language.
Uses: the standard library. Used by: nothing in a scan yet; tests/test_model_data.py and
scripts/model_data_coverage.py read it (the "Data paths" view and wider rules are the plan).
"""

import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent / "data" / "models"
# The file each language reads. TypeScript shares JavaScript's lists and Kotlin Java's; "js" is
# the pattern scan's own name for both (worker/jobs/code_patterns/files.py).
LANGUAGES = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "javascript",
    "js": "javascript",
    "go": "go",
    "java": "java",
    "kotlin": "java",
    "ruby": "ruby",
    "csharp": "csharp",
    "rust": "rust",
}
# Every sink kind in the data, and the category of worker/jobs/code_patterns/rules.py it files
# under. A kind with no category here is not kept by scripts/build_model_data.py.
KINDS = {
    "sql": "sql",
    "shell": "shell",
    "path": "path",
    "ssrf": "ssrf",
    "xss": "xss",
    "redirect": "redirect",
    "deserialize": "exec",
    "code": "exec",
    "template": "template",
    "nosql": "nosql",
    "xxe": "xxe",
    "ldap": "other",
    "xpath": "other",
}
SOURCE_KIND = "remote"  # the one source kind kept: what a visitor sends


@dataclass(frozen=True)
class Entry:
    role: str  # "source" or "sink"
    kind: str  # SOURCE_KIND, or a key of KINDS
    upstream: str  # the kind as the upstream file names it
    package: str  # library, module or crate; "group:<name>" stands for several (packages())
    type: str  # class, or the upstream type name
    member: str  # function, method or attribute; a,b,c where upstream lists several
    signature: str  # Java and C#: the overload
    at: str  # which argument, or the return value
    path: str  # the upstream access path, where there is one
    subtypes: bool  # whether classes that inherit count too
    provenance: str  # "manual", or how upstream generated the row
    origin: str  # "codeql" or "pysa"
    file: str  # the upstream file the row comes from

    @property
    def names(self) -> tuple[str, ...]:
        """The member names one by one. A constructor (__init__, or a member left empty) goes
        by its class."""
        found = tuple(n for n in self.member.split(",") if n and n != "__init__")
        if found:
            return found
        last = self.type.rstrip("!").replace("::", ".").rsplit(".", 1)[-1]
        return (last,) if last else ()


@cache
def _document(lang: str) -> dict[str, Any]:
    name = LANGUAGES.get(lang)
    if name is None:
        raise KeyError(f"no library call list for {lang}")
    loaded: dict[str, Any] = json.loads((DATA_DIR / f"{name}.json").read_text(encoding="utf-8"))
    return loaded


@cache
def entries(lang: str) -> tuple[Entry, ...]:
    """Every source and sink of a language."""
    document = _document(lang)
    columns = document["columns"]
    files = document["files"]
    place = columns.index("file")
    out = []
    for row in document["rows"]:
        values = dict(zip(columns, row, strict=True))
        values["file"] = files[row[place]]
        out.append(Entry(**values))
    return tuple(out)


@cache
def sinks(lang: str, kind: str | None = None) -> tuple[Entry, ...]:
    """The dangerous calls of a language: all of them, or those of one kind (a key of KINDS)."""
    if kind is not None and kind not in KINDS:
        raise KeyError(f"no sink kind {kind}")
    return tuple(e for e in entries(lang) if e.role == "sink" and (kind is None or e.kind == kind))


@cache
def sources(lang: str) -> tuple[Entry, ...]:
    """The calls and attributes of a language that hand the app what a visitor sent."""
    return tuple(e for e in entries(lang) if e.role == "source")


def packages(lang: str, entry: Entry) -> tuple[str, ...]:
    """The packages an entry is about: its own, or the members of its group (Go)."""
    if entry.package.startswith("group:"):
        return tuple(_document(lang)["groups"].get(entry.package.removeprefix("group:"), ()))
    return (entry.package,)


def pin(lang: str = "python") -> dict[str, str]:
    """The upstream commits a data file was built from, and the hash of its list of sources."""
    document = _document(lang)
    return {
        "codeql": document["codeql"]["commit"],
        "pysa": document["pysa"]["commit"],
        "manifest_sha256": document["manifest_sha256"],
    }
