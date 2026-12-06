"""Reads the Python install commands: pip and pip3 install (also python -m pip), uv add, uv pip
install, uv tool install and uvx, poetry add, and pipx install, run and inject. A requirement keeps
its version only when it pins one exactly (x==1.2.3; poetry's x@1.2.3); extras and markers are
dropped. pip's -r files are read, nested up to MAX_DEPTH; a path, URL, wheel or git address is
skipped, never checked.
Uses: secflash_cli.install_words. Used by: secflash_cli.install_parse, secflash_cli.manifests,
tests/test_safe_installs.py.
"""

import re
from pathlib import Path

from secflash_cli.install_words import PYPI, Install, Pkg, flag_values, positionals

MAX_DEPTH = 5  # -r files inside -r files
# Flags whose value is the next word, so the value is not taken for a package.
PIP_VALUE_FLAGS = {
    "-i",
    "--index-url",
    "--extra-index-url",
    "-t",
    "--target",
    "--prefix",
    "-c",
    "--constraint",
    "--root",
    "-f",
    "--find-links",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    "--src",
    "--upgrade-strategy",
    "--progress-bar",
    "--log",
    "--cache-dir",
    "--trusted-host",
    "--proxy",
    "--timeout",
    "--retries",
    "--exists-action",
    "--cert",
    "--client-cert",
    "-C",
    "--config-settings",
    "--global-option",
    "--no-binary",
    "--only-binary",
    "--report",
    "--python",
    "--root-user-action",
    "-e",
    "--editable",
    "--group",
    "-p",
    "--index",
    "--default-index",
    "--index-strategy",
    "--keyring-provider",
    "--resolution",
    "--prerelease",
    "--exclude-newer",
    "--link-mode",
    "--refresh-package",
    "--reinstall-package",
    "--overrides",
    "--build-constraints",
    "--extra",
    "--torch-backend",
}
UV_ADD_VALUE_FLAGS = PIP_VALUE_FLAGS | {
    "--optional",
    "--package",
    "--script",
    "--branch",
    "--tag",
    "--rev",
    "--bounds",
    "-m",
    "--marker",
    "--directory",
    "--project",
    "--config-file",
    "--cache-dir",
}
POETRY_VALUE_FLAGS = {
    "-G",
    "--group",
    "-E",
    "--extras",
    "--source",
    "--python",
    "--platform",
    "--markers",
    "-C",
    "--directory",
    "-P",
    "--project",
}
PIPX_VALUE_FLAGS = {"--spec", "--python", "--pip-args", "--index-url", "--suffix", "--backend"}
PY_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
PY_EXACT = re.compile(r"^===?\s*([A-Za-z0-9._+!-]+)\s*$")


def py_spec(spec: str) -> Pkg | None:
    """name, name==1.2, name[extra]>=1; marker; None for a path, URL, wheel or git address."""
    s = spec.strip()
    if not s or "://" in s or s.startswith(("git+", ".", "/", "~", "\\")) or " @ " in s:
        return None
    if re.search(r"\.(whl|zip|tar\.gz|tgz)$", s, re.IGNORECASE) or "/" in s or "\\" in s:
        return None
    m = PY_REQ.match(s)
    if m is None:
        return None
    name, rest = m.group(1), m.group(3).split(";", 1)[0].strip()
    exact = PY_EXACT.match(rest)
    version = exact.group(1) if exact and "*" not in exact.group(1) else None
    return Pkg(name, version)


def requirement_lines(text: str) -> list[str]:
    """A requirements file's lines without comments, blank lines and line continuations; option
    lines (-r, -c, --index-url) are kept for the caller to read or skip."""
    out: list[str] = []
    for raw in text.replace("\\\n", " ").splitlines():
        line = re.split(r"(^|\s)#", raw, maxsplit=1)[0].strip()
        if line:
            out.append(line)
    return out


def _requirements(found: Install, path: Path, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        found.notes.append(f"{path.name}: -r files nested too deep; the rest wasn't read.")
        return
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        found.notes.append(f"{path} couldn't be read, so its packages weren't checked.")
        return
    for line in requirement_lines(text):
        if line.startswith(("-r", "--requirement")):
            target = re.sub(r"^(-r|--requirement)[=\s]*", "", line).strip()
            _requirements(found, path.parent / target, depth + 1)
        elif line.startswith("-"):
            continue  # -c, -e, --index-url and the like
        else:
            found.add(py_spec(line), line)


def pip_install(
    tool: str, args: list[str], cwd: Path, value_flags: set[str] = PIP_VALUE_FLAGS
) -> Install:
    """pip install (args after "install")."""
    found = Install(PYPI, tool)
    rest = args[1:] if args[:1] == ["install"] else args
    for i, a in enumerate(rest):
        target = ""
        if a in ("-r", "--requirement") and i + 1 < len(rest):
            target = rest[i + 1]
        elif a.startswith("--requirement="):
            target = a.split("=", 1)[1]
        elif a.startswith("-r") and len(a) > 2:
            target = a[2:]
        if target:
            _requirements(found, cwd / target)
    for spec in positionals(rest, value_flags | {"-r", "--requirement"}):
        found.add(py_spec(spec), spec)
    return found


def uv(args: list[str], cwd: Path) -> Install | None:
    sub = args[:1]
    if sub == ["add"]:
        return pip_install("uv add", ["install", *args[1:]], cwd, UV_ADD_VALUE_FLAGS)
    if args[:2] == ["pip", "install"]:
        return pip_install("uv pip", args[1:], cwd)
    if args[:2] in (["tool", "install"], ["tool", "run"]):
        flags = {"--from", *UV_ADD_VALUE_FLAGS}
        return first_positional(PYPI, "uv tool", args[2:], flags, "--from")
    return None


def first_positional(
    ecosystem: str, tool: str, args: list[str], value_flags: set[str], from_flag: str
) -> Install:
    found = Install(ecosystem, tool)
    named = flag_values(args, {from_flag}) or positionals(args, value_flags)[:1]
    for spec in named:
        found.add(py_spec(spec), spec)
    return found


def poetry_spec(spec: str) -> Pkg | None:
    """name, name@^1.2, name@1.2.3, name==1.2.3, name@latest."""
    if "@" in spec and not spec.startswith("@") and "://" not in spec:
        name, version = spec.split("@", 1)
        exact = re.fullmatch(r"=?=?\s*(\d[\w.+!-]*)", version.strip())
        found = py_spec(name)
        return Pkg(found.name, exact.group(1) if exact else None) if found else None
    return py_spec(spec)


def poetry(args: list[str]) -> Install:
    found = Install(PYPI, "poetry")
    for spec in positionals(args[1:], POETRY_VALUE_FLAGS):
        found.add(poetry_spec(spec), spec)
    return found


def pipx(args: list[str]) -> Install | None:
    sub, rest = (args[0], args[1:]) if args else ("", [])
    if sub in ("install", "run"):
        found = first_positional(PYPI, "pipx", rest, PIPX_VALUE_FLAGS, "--spec")
        if sub == "install":
            for spec in positionals(rest, PIPX_VALUE_FLAGS)[1:]:
                found.add(py_spec(spec), spec)
        return found
    if sub == "inject":
        found = Install(PYPI, "pipx")
        for spec in positionals(rest, PIPX_VALUE_FLAGS)[1:]:  # the first is the app's venv
            found.add(py_spec(spec), spec)
        return found
    return None
