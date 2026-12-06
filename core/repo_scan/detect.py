"""Matches a repo's files to the service catalogue and the suggestions. detect() is pure: file paths
and contents in, detected service ids and covered suggestions out, nothing run and nothing fetched.

Only ids from our own lists and repo paths come out, so no env value, no unknown env name and no
file content can reach the database. wanted() says which paths count at all; env files need a
sample name (.env.example), so a real .env is never read. needs_content() says which of those are
opened: the rest count by their name alone. Lockfiles aren't read: they list packages of packages,
so one would claim a service the app doesn't use and hide a real gap. Parsing is text-only on
purpose (no YAML loader, nothing evaluated), and a broken file simply yields nothing.

Uses: core.repo_scan (catalogue, gaps). Used by: worker.jobs.repo_scan, tests.
"""

import fnmatch
import json
import re
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import fields
from typing import Any

from core.repo_scan.catalogue import SERVICES, Signals
from core.repo_scan.gaps import GAPS

MAX_SEEN_IN = 3

ENV_SAMPLE = re.compile(
    r"\.?env(?:\.[\w-]+)?\.(?:example|sample|template|dist)|(?:example|sample)\.env", re.I
)
REQUIREMENTS = re.compile(r"requirements[\w.-]*\.txt|requirements/[\w.-]+\.txt")
COMPOSE = re.compile(r"(?:docker-)?compose[\w.-]*\.ya?ml")
DOCKERFILE = re.compile(r"Dockerfile(?:\.[\w-]+)?|[\w.-]+\.[Dd]ockerfile")
WORKFLOW = re.compile(r"(?:.*/)?\.github/workflows/[^/]+\.ya?ml")

ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=", re.M)
PUBLIC_PREFIX = re.compile(r"^(?:NEXT_PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_|VITE_|PUBLIC_)")
PACKAGE_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([\w.-]+\.[a-z]+/\S+)\s+v\d", re.I | re.M)
DOCKER_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.I | re.M)
COMPOSE_IMAGE = re.compile(r"^\s*-?\s*image:\s*[\"']?([^\"'\s#]+)", re.M)
ACTION_USE = re.compile(r"\buses:\s*[\"']?([\w.-]+/[\w.-]+)", re.M)
TF_BLOCK = re.compile(r"^\s*(?:resource|data|provider)\s+\"([a-z0-9_]+)\"", re.M)
TF_SOURCE = re.compile(r"^\s*source\s*=\s*\"(?:[\w.-]+/)*([\w-]+)\"", re.M)
WORD = re.compile(r"[a-z0-9][a-z0-9_-]*")


def _signal_files() -> tuple[str, ...]:
    """Every file pattern our lists name: adding one to a list is enough to look for it."""
    lists = [s.signals for s in SERVICES] + [g.found_by for g in GAPS]
    return tuple(p for signals in lists for p in signals.files)


# One regex, since this runs on every path in the repo.
NAME_ONLY = re.compile(
    "|".join(fnmatch.translate(p) for f in _signal_files() for p in (f, f"*/{f}"))
)


def _matches_path(path: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(path, f"*/{pattern}")


def _kind(path: str) -> str | None:
    """Which reader a path's content goes to; None when the path isn't one we open."""
    name = path.rsplit("/", 1)[-1]
    tail = "/".join(path.rsplit("/", 2)[-2:])
    if name == "package.json":
        return "npm"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "go.mod":
        return "go"
    if name.endswith(".tf"):
        return "terraform"
    if REQUIREMENTS.fullmatch(name) or REQUIREMENTS.fullmatch(tail):
        return "requirements"
    if COMPOSE.fullmatch(name):
        return "compose"
    if DOCKERFILE.fullmatch(name):
        return "docker"
    if WORKFLOW.fullmatch(path):
        return "workflow"
    if ENV_SAMPLE.fullmatch(name):
        return "env"
    return None


def needs_content(path: str) -> bool:
    return _kind(path) is not None


def wanted(path: str) -> bool:
    return needs_content(path) or NAME_ONLY.match(path) is not None


# --- readers: each one yields (signal kind, name) -----------------------------------------------


def _python_name(requirement: str) -> str | None:
    found = PACKAGE_NAME.match(requirement)
    return re.sub(r"[-_.]+", "-", found.group(1)).lower() if found else None


def _read_npm(text: str) -> Iterator[tuple[str, str]]:
    doc = json.loads(text)
    if not isinstance(doc, dict):
        return
    for block in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = doc.get(block)
        if isinstance(deps, dict):
            yield from (("npm", str(name).lower()) for name in deps)


def _read_requirements(text: str) -> Iterator[tuple[str, str]]:
    for line in text.splitlines():
        name = None if line.lstrip().startswith(("-", "#")) else _python_name(line)
        if name:
            yield "pypi", name


def _dep_lists(doc: dict[str, Any]) -> Iterator[Any]:
    project = doc.get("project")
    if isinstance(project, dict):
        yield project.get("dependencies")
        extras = project.get("optional-dependencies")
        if isinstance(extras, dict):
            yield from extras.values()
    groups = doc.get("dependency-groups")
    if isinstance(groups, dict):
        yield from groups.values()


def _poetry_tables(doc: dict[str, Any]) -> Iterator[Any]:
    tool = doc.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if not isinstance(poetry, dict):
        return
    yield poetry.get("dependencies")
    yield poetry.get("dev-dependencies")
    groups = poetry.get("group")
    if isinstance(groups, dict):
        yield from (g.get("dependencies") for g in groups.values() if isinstance(g, dict))


def _read_pyproject(text: str) -> Iterator[tuple[str, str]]:
    doc = tomllib.loads(text)
    for deps in _dep_lists(doc):
        for dep in deps if isinstance(deps, list) else ():
            name = _python_name(dep) if isinstance(dep, str) else None
            if name:
                yield "pypi", name
    for table in _poetry_tables(doc):
        for dep in table if isinstance(table, dict) else ():
            name = _python_name(dep)
            if name:
                yield "pypi", name


def _read_go(text: str) -> Iterator[tuple[str, str]]:
    kept = "\n".join(line for line in text.splitlines() if "// indirect" not in line)
    yield from (("go", m.lower()) for m in GO_REQUIRE.findall(kept))


def image_name(ref: str) -> str:
    """postgres:16, docker.io/library/postgres and postgres@sha256:... are all "postgres"."""
    parts = ref.lower().split("@")[0].split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    return "/".join(parts).split(":")[0].removeprefix("library/")


def _read_docker(text: str) -> Iterator[tuple[str, str]]:
    yield from (("images", image_name(ref)) for ref in DOCKER_FROM.findall(text))


def _words(text: str) -> Iterator[tuple[str, str]]:
    yield from (("commands", word) for word in set(WORD.findall(text.lower())))


def _read_compose(text: str) -> Iterator[tuple[str, str]]:
    yield from (("images", image_name(ref)) for ref in COMPOSE_IMAGE.findall(text))
    yield from _words(text)


def _read_workflow(text: str) -> Iterator[tuple[str, str]]:
    yield from (("actions", action.lower()) for action in ACTION_USE.findall(text))
    yield from _words(text)


def _read_terraform(text: str) -> Iterator[tuple[str, str]]:
    yield from (("terraform", name) for name in TF_BLOCK.findall(text))
    yield from (("terraform", name) for name in TF_SOURCE.findall(text))


def _read_env(text: str) -> Iterator[tuple[str, str]]:
    """Names only: the regex stops at the equals sign, so a value is never picked up."""
    yield from (("env", PUBLIC_PREFIX.sub("", name)) for name in ENV_LINE.findall(text))


READERS = {
    "npm": _read_npm,
    "requirements": _read_requirements,
    "pyproject": _read_pyproject,
    "go": _read_go,
    "docker": _read_docker,
    "compose": _read_compose,
    "workflow": _read_workflow,
    "terraform": _read_terraform,
    "env": _read_env,
}

# --- matching -----------------------------------------------------------------------------------

Facts = dict[str, dict[str, set[str]]]


def _facts(files: Mapping[str, str]) -> Facts:
    """What the repo shows: per signal kind, each name and the paths it was seen in."""
    facts: Facts = defaultdict(lambda: defaultdict(set))
    for path, text in files.items():
        facts["files"][path].add(path)
        kind = _kind(path)
        if kind is None:
            continue
        try:
            for signal, name in READERS[kind](text):
                facts[signal][name].add(path)
        except (ValueError, RecursionError):
            continue  # a broken file shows nothing
    return facts


def _hit(kind: str, pattern: str, name: str) -> bool:
    if kind == "go":
        return name == pattern or name.startswith(f"{pattern}/")
    if kind == "terraform":
        return name == pattern or name.startswith(f"{pattern}_")
    if kind == "files":
        return _matches_path(name, pattern)
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


def _paths(signals: Signals, facts: Facts) -> set[str]:
    """The paths showing any of these signals."""
    out: set[str] = set()
    for field in fields(Signals):
        names = facts.get(field.name)
        if not names:
            continue
        for pattern in getattr(signals, field.name):
            if field.name == "commands":  # may be thousands of words, and never a prefix
                out |= names.get(pattern, set())
                continue
            for name, paths in names.items():
                if _hit(field.name, pattern, name):
                    out |= paths
    return out


def _short(paths: Iterable[str]) -> list[str]:
    return sorted(paths, key=lambda p: (p.count("/"), p))[:MAX_SEEN_IN]


def detect(files: Mapping[str, str]) -> dict[str, Any]:
    """The services a repo uses and the suggestions it covers. files: repo-relative path to
    content, "" for a file that counts by its name."""
    facts = _facts(files)
    services = []
    categories = set()
    for service in SERVICES:
        paths = _paths(service.signals, facts)
        if paths:
            services.append({"id": service.id, "seen_in": _short(paths)})
            categories.add(service.category)
    covered = [gap.id for gap in GAPS if gap.category in categories or _paths(gap.found_by, facts)]
    return {"services": services, "covered": covered, "files_read": len(files)}
