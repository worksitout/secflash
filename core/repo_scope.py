"""Repo scan scope: which files in a connected repo a code scan reports on. Patterns are a small,
gitignore-like glob syntax (one per line): `node_modules` matches that folder at any depth,
`/docs` only at the repo root, `*` stays inside one folder and `**` crosses folders. A pattern
also covers everything under a matching folder. Empty include = the whole repo; exclude wins.

Development files (dev container, end-to-end tests, dev compose files) are left out on top of the
app's own list (DEV_FILE_PATTERNS); helper-script folders at the root are named (HELPER_FOLDERS).
A vendor folder inside served files (public/assets/vendor) is in scope for copied libraries
although the default list leaves out vendor folders (served_vendor).

Uses: re, pathlib (stdlib only). Used by: app.services.app_update (persist), worker.jobs.code_scan,
worker.jobs.code_scope, worker.jobs.code_libs, worker.jobs.code_patterns.helpers,
core.confidence_facts.
"""

import re
from functools import lru_cache
from pathlib import Path

from core.scope import parse_patterns

IGNORE_FILE = ".secflashignore"
MAX_IGNORE_LINES = 200
MAX_IGNORE_BYTES = 64_000

# What a code scan skips unless the owner changes it: installed or vendored dependencies, build
# output, and tests with their fixtures (where fake keys and old pinned packages live on purpose).
DEFAULT_REPO_EXCLUDE = "\n".join(
    [
        "node_modules",
        "vendor",
        "dist",
        "build",
        "test",
        "tests",
        "__tests__",
        "fixtures",
        "testdata",
        "__fixtures__",
        "__mocks__",
        "*.test.*",
        "*.spec.*",
        # The same, as Ruby, Go, Python and Elixir name them.
        "spec",
        "fixture",
        "*_spec.*",
        "*_test.*",
    ]
)


# Development files: the editor's dev container, the end-to-end test stack and compose files or
# Dockerfiles named for development or tests. They are not what runs in production, so a code scan
# leaves them out the same way as an excluded folder, whatever the app's own list says. Leaked
# keys of a known kind, malware and exploited holes are still reported there (worker.jobs
# .code_scope). Naming one of them in the app's include list brings it back (dev_excludes).
_COMPOSE_DEV = [
    f"*compose{sep}{word}.{ext}"
    for sep in ".-_"
    for word in ("dev", "development", "test", "e2e", "local")
    for ext in ("yml", "yaml")
]
DEV_FILE_PATTERNS = [
    ".devcontainer",
    "playwright",
    "e2e",
    "cypress",
    *_COMPOSE_DEV,
    "Dockerfile.dev",
    "Dockerfile.test",
    "Dockerfile.e2e",
    "*.dev.dockerfile",
    "*.test.dockerfile",
]
# Folders of helper scripts at the repo root (release and maintenance tooling). Whether one runs
# in production can't be told from its name, so a finding there is kept and rated one step lower.
HELPER_FOLDERS = ("scripts", "tools", "hack", "contrib", "extra")
# Helper code the path alone doesn't give away, marked by the scan that has the repo in hand
# (worker.jobs.code_patterns.helpers; evidence helper_kind): what the folder is, and what a
# file in it is.
HELPER_KINDS = {
    "scripts": ("a folder of helper scripts", "a helper script"),
    "cli": ("a command-line tool", "part of a command-line tool"),
    "build": ("a folder of build scripts", "a build script"),
    "samples": ("a folder of code samples or exercises", "a code sample or exercise"),
    "copies": (
        "a folder of near-identical copies of one file",
        "one of several near-identical copies of one file",
    ),
}


def helper_words(kind: object) -> tuple[str, str]:
    """(what the folder is, what a file in it is) for a stored helper_kind; an unknown or missing
    one reads as a folder of helper scripts."""
    return HELPER_KINDS.get(kind if isinstance(kind, str) else "", HELPER_KINDS["scripts"])


def dev_excludes(include: list[str]) -> list[str]:
    """The development-file patterns to add to a scan's excludes. One the app's include list
    names itself is left out: the owner asked for that folder."""
    if not include:
        return list(DEV_FILE_PATTERNS)
    return [p for p in DEV_FILE_PATTERNS if not path_in_scope(p.replace("*", "x"), include, [])]


def helper_folder(path: str) -> str:
    """The helper-script folder at the repo root a file is in, "" when it is in none."""
    first, _, rest = path.replace("\\", "/").lstrip("/").partition("/")
    return first if rest and first in HELPER_FOLDERS else ""


def parse_repo_patterns(text: str | None) -> list[str]:
    """parse_patterns, minus gitignore features we don't support: `!` negation lines drop."""
    return [p for p in parse_patterns(text) if not p.startswith("!")]


@lru_cache(maxsize=512)
def _regex(pattern: str) -> re.Pattern[str]:
    anchored = pattern.startswith("/")
    body = pattern.strip("/")
    out = []
    i = 0
    while i < len(body):
        if body.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif body.startswith("**", i):
            out.append(".*")
            i += 2
        elif body[i] == "*":
            out.append("[^/]*")
            i += 1
        elif body[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(body[i]))
            i += 1
    # A name with no slash in it matches at any depth, like .gitignore; one with a slash in the
    # middle, or a leading slash, is relative to the repo root.
    prefix = "" if anchored or "/" in body else "(?:.*/)?"
    # Matching a folder covers everything below it.
    return re.compile(prefix + "".join(out) + "(?:/.*)?")


def path_in_scope(path: str, include: list[str], exclude: list[str]) -> bool:
    """True if a repo-relative file path is reported on: no exclude matches it and, when include
    is non-empty, some include does. Case-sensitive, like the Linux file system."""
    p = path.replace("\\", "/").lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    if not p:
        return True
    if any(_regex(pat).fullmatch(p) for pat in exclude):
        return False
    return not include or any(_regex(pat).fullmatch(p) for pat in include)


# Folders whose files a web server or framework hands out as they are (public/, static/, htdocs/).
_SERVED = r"/(?:public|static|assets|wwwroot|web|www|htdocs)/"
SERVED_FOLDER = re.compile(_SERVED)
# A vendor folder inside the files a site serves (public/assets/vendor/jquery): the copied
# libraries a visitor's browser loads, not a package manager's folder (Go modules, Composer).
SERVED_VENDOR = re.compile(_SERVED + r"(?:[^/]+/)*vendors?/")


def served_file(path: str) -> bool:
    """A file inside a folder of served files: anyone can download it from the site
    (client/public/.env)."""
    return bool(SERVED_FOLDER.search("/" + path.replace("\\", "/").lstrip("/").lower()))


# The default list's own line for package managers' vendor folders (DEFAULT_REPO_EXCLUDE).
_DEFAULT_VENDOR = "vendor"


def without_default_vendor(exclude: list[str]) -> list[str]:
    """The excludes with the default list's bare `vendor` line set aside. Every other line, one
    naming a path (client/public/assets/vendor) or a glob (**/vendor), stays."""
    return [e for e in exclude if e.strip().strip("/") != _DEFAULT_VENDOR]


def served_vendor(path: str, include: list[str], exclude: list[str]) -> bool:
    """A file in a vendor folder inside the served files that is in scope once the default
    `vendor` line is set aside. Any other exclude still wins: one naming that folder or file,
    or an excluded folder above it (test/public/vendor). Used by the copied-library check both to
    read the file and to report what it found there (worker.jobs.code_libs, code_scope)."""
    p = "/" + path.replace("\\", "/").lstrip("/").lower()
    if not SERVED_VENDOR.search(p):
        return False
    return path_in_scope(path, include, without_default_vendor(exclude))


def read_ignore_file(root: Path) -> list[str]:
    """Patterns from the repo's own .secflashignore at its root, if there is one. Read with a
    size cap; a symlink is not followed (it could point outside the clone)."""
    f = root / IGNORE_FILE
    if not f.is_file() or f.is_symlink():
        return []
    with f.open("rb") as fh:
        raw = fh.read(MAX_IGNORE_BYTES)
    return parse_repo_patterns(raw.decode("utf-8", "replace"))[:MAX_IGNORE_LINES]
