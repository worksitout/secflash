"""Helper code that the path alone doesn't give away, found with the cloned repo in hand: a
scripts/ folder of a package inside the repo (apps/web/scripts), a package that is a command-line
tool (its name ends in -cli, or it has a `bin` and no web server among its packages) and a
build-tool folder whose file reads its input from the command line; also code that is read, not
run: a folder of samples or exercises (codefixes, snippets, exercises) and numbered copies of one
file that differ in a few lines (a coding quiz's answer options: x_1.ts, x_2.ts, x_3_correct.ts).
A pattern finding there gets evidence helper_folder and helper_kind; code_scope then rates it one
step lower and its confidence is weak, like the helper folders at the repo root. Also a setup
script (it creates or drops the whole database): evidence setup_script, and rating.py never makes
it critical. Files are read as data, never run.
Uses: difflib, itertools, json, re, core.repo_scope.
Used by: worker.jobs.code_patterns (to_findings).
"""

import difflib
import itertools
import json
import re
from pathlib import Path
from typing import Any

from core.repo_scope import helper_folder

# What sits at the root of a package: a scripts/ folder next to one holds that package's helpers.
MANIFESTS = (
    "package.json", "pyproject.toml", "setup.py", "go.mod", "Cargo.toml", "composer.json",
    "Gemfile", "mix.exs",
)  # fmt: skip
BUILD_FOLDERS = {
    "compiler", "build-tools", "buildtools", "build-scripts", "build_scripts", "buildscripts",
    "tooling", "devtools", "dev-tools", "release", "releasing", "ci",
}  # fmt: skip
# A package that has one of these answers requests, whatever else it has.
SERVERS = {
    "express", "fastify", "koa", "hapi", "@hapi/hapi", "next", "nuxt", "@nestjs/core", "restify",
    "polka", "hono", "@remix-run/node", "@sveltejs/kit", "socket.io", "ws", "apollo-server",
}  # fmt: skip
CLI_NAME = re.compile(r"(^|[-_/])cli$")
# A script started by hand or by a build: a shebang, or its arguments read from the command line.
COMMAND_LINE = re.compile(
    rb"\A#!|\bprocess\.argv\b|\bparseArgs\s*\(|\bsys\.argv\b|\bargparse\b|\bos\.Args\b|\bARGV\b"
)
MAX_MANIFEST_BYTES = 512_000
HEAD_BYTES = 64_000
# Folders of code that is read, not run: answer options of a coding quiz, snippets, exercises.
SAMPLE_FOLDERS = {
    "codefixes", "code-fixes", "code_fixes", "snippets", "code-snippets", "code_snippets",
    "exercises", "katas",
}  # fmt: skip
# One file written several times over: login_1.ts, login_2.ts, login_3_correct.ts.
VARIANT = re.compile(r"^(?P<base>.+?)_(?P<n>\d{1,2})(?:_[A-Za-z]+)?(?P<ext>\.\w+)$")
SAME = 0.8  # share of lines two variants have in common to be copies of one file
MAX_VARIANT_BYTES = 64_000
MAX_SIBLINGS = 2000  # files in one folder looked through for variants
MAX_COMPARED = 5  # variants read next to a file
# SQL that creates or drops a whole database: only an installer or setup script does that.
SETUP_SQL = re.compile(rb"(?i)\b(?:CREATE|DROP)\s+DATABASE\b")
MAX_SCRIPT_BYTES = 512_000  # the pattern scan reads no bigger file (tools.MAX_FILE_BYTES)


def _package(root: Path, folder: str) -> dict[str, Any] | None:
    """The package.json of a folder as data; None when there is none or it can't be read."""
    path = root / folder / "package.json"
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _is_cli(package: dict[str, Any]) -> bool:
    if CLI_NAME.search(str(package.get("name") or "").lower()):
        return True
    needs = package.get("dependencies")
    serves = isinstance(needs, dict) and not SERVERS.isdisjoint(needs)
    return bool(package.get("bin")) and not serves


def _reads_command_line(root: Path, rel: str) -> bool:
    try:
        with (root / rel).open("rb") as fh:
            return bool(COMMAND_LINE.search(fh.read(HEAD_BYTES)))
    except OSError:
        return False


def _lines(path: Path) -> list[bytes] | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_VARIANT_BYTES:
            return None
        return [line.strip() for line in path.read_bytes().splitlines() if line.strip()]
    except OSError:
        return None


def copies(root: Path, rel: str) -> bool:
    """The file is one of several numbered variants of one file (x_1.ts, x_2.ts, x_3_correct.ts)
    that differ in a few lines: answer options or exercises, read rather than run. Variants that
    are different code (step_1.ts, step_2.ts) are not."""
    path = root / rel
    m = VARIANT.match(path.name)
    if not m:
        return False
    try:
        names = sorted(p.name for p in itertools.islice(path.parent.iterdir(), MAX_SIBLINGS))
    except OSError:
        return False
    others = [
        name
        for name in names
        if name != path.name
        and (v := VARIANT.match(name))
        and v["base"] == m["base"]
        and v["ext"] == m["ext"]
        and v["n"] != m["n"]
    ]
    mine = _lines(path) if others else None
    if not mine:
        return False
    for name in others[:MAX_COMPARED]:
        theirs = _lines(path.parent / name)
        if theirs and difflib.SequenceMatcher(None, mine, theirs, autojunk=False).ratio() >= SAME:
            return True
    return False


def helper_place(root: Path, rel: str) -> tuple[str, str] | None:
    """(folder, kind) when the file is helper code inside the repo: kind is a key of
    core.repo_scope.HELPER_KINDS. None for an ordinary file, and for one in a helper folder at
    the repo root (the path says that already)."""
    parts = rel.replace("\\", "/").split("/")[:-1]
    if not parts or helper_folder(rel):
        return None
    for depth in range(len(parts), 0, -1):
        if parts[depth - 1].lower() in SAMPLE_FOLDERS:
            return "/".join(parts[:depth]), "samples"
    if copies(root, rel):
        return "/".join(parts), "copies"
    for depth in range(len(parts), 0, -1):
        folder, name = "/".join(parts[:depth]), parts[depth - 1]
        parent = root.joinpath(*parts[: depth - 1])
        if depth > 1 and name == "scripts" and any((parent / m).is_file() for m in MANIFESTS):
            return folder, "scripts"
        package = _package(root, folder)
        if package is not None and _is_cli(package):
            return folder, "cli"
        if name in BUILD_FOLDERS and _reads_command_line(root, rel):
            return folder, "build"
    return None


def setup_script(root: Path, rel: str) -> bool:
    """A script that creates or drops the app's whole database: the installer someone runs once
    when setting the app up (DVWA's dvwa/includes/DBMS/MySQL.php), not a page a visitor uses."""
    try:
        path = root / rel
        if path.is_symlink() or not path.is_file():
            return False
        with path.open("rb") as fh:
            return bool(SETUP_SQL.search(fh.read(MAX_SCRIPT_BYTES)))
    except OSError:
        return False


def mark_setup(root: Path, evidences: list[dict[str, Any]], categories: frozenset[str]) -> None:
    """Add setup_script to the evidence of each finding of one of these categories in a setup
    script: rating.py never makes it critical."""
    seen: dict[str, bool] = {}
    for evidence in evidences:
        file = str(evidence.get("file") or "")
        if not file or evidence.get("category") not in categories:
            continue
        if file not in seen:
            seen[file] = setup_script(root, file)
        if seen[file]:
            evidence["setup_script"] = True


def mark_helpers(root: Path, evidences: list[dict[str, Any]]) -> None:
    """Add helper_folder and helper_kind to the evidence of each finding in such a file."""
    seen: dict[str, tuple[str, str] | None] = {}
    for evidence in evidences:
        file = str(evidence.get("file") or "")
        if file not in seen:
            seen[file] = helper_place(root, file) if file else None
        place = seen[file]
        if place:
            evidence["helper_folder"], evidence["helper_kind"] = place
