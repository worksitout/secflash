"""The package lists an agent can edit by hand: package.json, requirements*.txt and pyproject.toml
(PEP 621 dependencies, optional-dependencies, dependency-groups and Poetry's dependency tables).
For one of them it works out the packages that are new or changed since the last commit (git show
HEAD:./<file>), the way a bare npm install does, so the after-edit hook can check only those with
check_packages. Without git nothing is compared and nothing is checked. Versions are kept only
when pinned exactly; paths, URLs and git addresses are named as skipped, never checked.
Uses: tomllib, secflash_cli (install_parse, pip_parse, install_words). Used by:
secflash_cli.edit_hook, tests/test_agent_plugs.py.
"""

import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from secflash_cli.install_parse import git_head_file, package_json_changes
from secflash_cli.install_words import PYPI, Install, Pkg
from secflash_cli.pip_parse import PY_REQ, poetry_spec, py_spec, requirement_lines

GitShowFile = Callable[[Path, str], str | None]


def is_manifest(name: str) -> bool:
    lower = name.lower()
    return lower in ("package.json", "pyproject.toml") or (
        lower.startswith("requirements") and lower.endswith(".txt")
    )


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _req_specs(text: str) -> dict[str, str]:
    """name → the line that asks for it, for the package lines of a requirements file."""
    out: dict[str, str] = {}
    for line in requirement_lines(text):
        if line.startswith("-"):
            continue  # -r, -c, -e and index options: the files they name are edited on their own
        m = PY_REQ.match(line)
        out[_norm(m.group(1)) if m else line] = line
    return out


def _pep508(items: object, out: dict[str, str]) -> None:
    for item in items if isinstance(items, list) else []:
        if isinstance(item, str):
            m = PY_REQ.match(item.strip())
            out[_norm(m.group(1)) if m else item] = item.strip()


def _poetry(table: object, out: dict[str, str]) -> None:
    if not isinstance(table, dict):
        return
    for name, spec in table.items():
        if str(name).lower() == "python":
            continue
        if isinstance(spec, str):
            out[_norm(str(name))] = f"{name}@{spec}"
        elif (
            isinstance(spec, dict)
            and isinstance(spec.get("version"), str)
            and not ({"path", "git", "url"} & set(spec))
        ):
            out[_norm(str(name))] = f"{name}@{spec['version']}"
        else:
            out[_norm(str(name))] = f"{name} (not from the registry)"


def _pyproject_specs(text: str) -> dict[str, str]:
    try:
        doc: dict[str, Any] = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    out: dict[str, str] = {}
    project = doc.get("project") if isinstance(doc.get("project"), dict) else {}
    _pep508((project or {}).get("dependencies"), out)
    for extra in ((project or {}).get("optional-dependencies") or {}).values():
        _pep508(extra, out)
    groups = doc.get("dependency-groups")
    for group in groups.values() if isinstance(groups, dict) else []:
        _pep508(group, out)
    poetry = (doc.get("tool") or {}).get("poetry") if isinstance(doc.get("tool"), dict) else None
    if isinstance(poetry, dict):
        _poetry(poetry.get("dependencies"), out)
        _poetry(poetry.get("dev-dependencies"), out)
        for group in (poetry.get("group") or {}).values():
            if isinstance(group, dict):
                _poetry(group.get("dependencies"), out)
    return out


def _py_pkg(raw: str) -> Pkg | None:
    if raw.endswith("(not from the registry)"):
        return None
    if "@" in raw and not raw.lstrip().startswith("@") and " @ " not in raw:
        return poetry_spec(raw)  # name@spec from a Poetry table
    return py_spec(raw)


def changed_packages(path: Path, git_show: GitShowFile | None = None) -> Install | None:
    """The packages new or changed in this manifest since the last commit, or None when it isn't
    a manifest. found.notes says when nothing could be compared."""
    name = path.name
    if not is_manifest(name):
        return None
    show = git_show or git_head_file
    folder = path.parent
    if name.lower() == "package.json":
        return package_json_changes(folder, lambda where: show(where, name))
    found = Install(PYPI, name)
    try:
        now_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        found.notes.append(f"{name} couldn't be read, so nothing was checked.")
        return found
    before_text = show(folder, name)
    if before_text is None:
        found.notes.append(f"No git here, so {name} can't be compared with the last commit.")
        return found
    read = _pyproject_specs if name.lower() == "pyproject.toml" else _req_specs
    now, before = read(now_text), read(before_text)
    for key, raw in now.items():
        if before.get(key) != raw:
            found.add(_py_pkg(raw), raw)
    return found
