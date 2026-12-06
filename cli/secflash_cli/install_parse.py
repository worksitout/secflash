"""Reads an install command and pulls out the packages it would add from npm or PyPI: npm, pnpm,
yarn, bun, npx (and bunx, pnpx, npm exec, pnpm dlx, yarn dlx), pip and pip3 (also python -m pip),
uv (add, pip install, tool install, uvx), poetry add and pipx. Versions are kept only when the
command names one exact version (x@1.2.3, x==1.2.3); a range or a tag checks the newest. A local
path, a URL, a git address or a wheel file isn't from the registry: it is named as skipped, never
checked. pip's -r files are read (pip_parse). A bare npm install, pnpm install, yarn
or bun install compares package.json with the last commit (git show HEAD:package.json) and checks
what is new or changed; without git it checks nothing and says so. Nothing here runs a command
but git show (an argv list, no shell).
The Python commands are read in secflash_cli.pip_parse.
Uses: secflash_cli (install_words, pip_parse). Used by: secflash_cli.safe, secflash_cli.hooks,
secflash_cli.manifests, tests/test_safe_installs.py.
"""

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from secflash_cli.install_words import NPM, PYPI, Install, Pkg, flag_values, positionals
from secflash_cli.pip_parse import (
    UV_ADD_VALUE_FLAGS,
    first_positional,
    pip_install,
    pipx,
    poetry,
    uv,
)

NPM_TOOLS = {"npm", "pnpm", "yarn", "bun", "npx", "bunx", "pnpx"}
PY_TOOLS = {"pip", "pip3", "uv", "uvx", "poetry", "pipx"}
TOOLS = NPM_TOOLS | PY_TOOLS
NPM_INSTALL = {
    "install",
    "i",
    "in",
    "ins",
    "inst",
    "insta",
    "instal",
    "isnt",
    "isnta",
    "isntal",
    "isntall",
    "add",
}
# Flags whose value is the next word, so the value is not taken for a package.
NPM_VALUE_FLAGS = {
    "--registry",
    "--prefix",
    "-w",
    "--workspace",
    "--tag",
    "--omit",
    "--include",
    "--cache",
    "--userconfig",
    "--globalconfig",
    "--loglevel",
    "-C",
    "--dir",
    "--filter",
    "--cwd",
    "--modules-folder",
    "--network-concurrency",
    "--mutex",
    "--save-prefix",
    "--backend",
    "--config",
    "--cafile",
    "--ca",
    "--otp",
    "--before",
    "--cpu",
    "--os",
    "--libc",
}
NPX_VALUE_FLAGS = {"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig"}
DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
GITHUB_SHORT = re.compile(r"^[\w.-]+/[\w.-]+(#.*)?$")


GitShow = Callable[[Path], str | None]


def git_head_package_json(cwd: Path) -> str | None:
    """package.json as the last commit has it: None when git or a repo isn't there, "" when the
    file is new since then (or there is no commit yet)."""
    return git_head_file(cwd, "package.json")


def git_head_file(cwd: Path, name: str) -> str | None:
    """A file in the folder cwd as the last commit has it: None when git or a repo isn't there,
    "" when the file is new since then (or there is no commit yet)."""
    git = shutil.which("git")
    if git is None:
        return None
    try:
        shown = subprocess.run(  # noqa: S603 (git's own path and a fixed argv, no shell)
            [git, "-C", str(cwd), "show", f"HEAD:./{name}"],
            capture_output=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if shown.returncode == 0:
        return shown.stdout.decode("utf-8", "replace")
    return None if b"not a git repository" in shown.stderr.lower() else ""


def tool_of(word: str) -> str:
    """npm from npm, npm.cmd, /usr/bin/npm or C:\\...\\pip3.12.exe."""
    base = re.split(r"[\\/]", word)[-1].lower()
    base = re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)
    return re.sub(r"^(pip3?)(\.\d+)?$", r"\1", base)


def parse(argv: list[str], cwd: Path, git_show: GitShow | None = None) -> Install | None:
    """The packages argv would install, or None when it installs nothing from npm or PyPI."""
    if not argv:
        return None
    tool, args = tool_of(argv[0]), argv[1:]
    if tool in ("python", "python3", "py") and args[:2] == ["-m", "pip"]:
        tool, args = "pip", args[2:]
    if tool in NPM_TOOLS:
        return _npm(tool, args, cwd, git_show)
    if tool in ("pip", "pip3"):
        return pip_install(tool, args, cwd) if args[:1] == ["install"] else None
    if tool == "uv":
        return uv(args, cwd)
    if tool == "uvx":
        return first_positional(PYPI, "uvx", args, {"--from", *UV_ADD_VALUE_FLAGS}, "--from")
    if tool == "poetry":
        return poetry(args) if args[:1] == ["add"] else None
    if tool == "pipx":
        return pipx(args)
    return None


# npm


def npm_spec(spec: str) -> Pkg | None:
    """x, x@1.2.3, @scope/x@^2, alias@npm:real@1.0.0; None for a path, URL, git or tarball."""
    s = spec.strip()
    if s.startswith("npm:"):
        s = s[4:]
    if not s or s.startswith((".", "/", "~", "file:", "link:", "workspace:", "portal:", "patch:")):
        return None
    if "://" in s or s.startswith(("git+", "git@", "github:", "gitlab:", "bitbucket:", "gist:")):
        return None
    if s.endswith((".tgz", ".tar.gz")) or (not s.startswith("@") and GITHUB_SHORT.match(s)):
        return None
    at = s.find("@", 1)
    name, version = (s, "") if at == -1 else (s[:at], s[at + 1 :])
    if version.startswith("npm:"):
        return npm_spec(version)
    if not registry_range(version):
        return None
    if not re.fullmatch(r"(@[a-z0-9][\w.~-]*/)?[a-z0-9][\w.~-]*", name, re.IGNORECASE):
        return None
    exact = version.removeprefix("=").strip()
    return Pkg(name, exact.removeprefix("v") if EXACT_NPM.match(exact) else None)


def registry_range(spec: str) -> bool:
    """Whether a package.json version (or the part after @) asks the registry: a version, range
    or tag, not a path, URL, git address or workspace link."""
    s = spec.strip()
    if s.startswith(("file:", "link:", "workspace:", "portal:", "patch:", "git", "github:")):
        return False
    return "://" not in s and "/" not in s


def _split_sub(words: list[str], value_flags: set[str]) -> tuple[str, list[str]]:
    """(the subcommand, the other words): the first word that is neither a flag nor a flag's
    value."""
    skip = False
    for i, w in enumerate(words):
        if skip:
            skip = False
        elif w.startswith("-"):
            skip = w in value_flags
        else:
            return w, words[:i] + words[i + 1 :]
    return "", list(words)


def _npm(tool: str, args: list[str], cwd: Path, git_show: GitShow | None) -> Install | None:
    if tool in ("npx", "bunx", "pnpx"):
        return _npx(tool, args)
    words = list(args)
    if tool == "yarn" and words[:1] == ["global"]:
        words = words[1:]
    sub, rest = _split_sub(words, NPM_VALUE_FLAGS)
    if tool == "npm" and sub in ("exec", "x"):
        return _npx("npm exec", rest)
    if (tool, sub) in (("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x")):
        return _npx(f"{tool} {sub}", rest)
    installs = {
        "npm": NPM_INSTALL,
        "pnpm": {"add", "install", "i"},
        "yarn": {"add", "install", ""},
        "bun": {"add", "a", "install", "i"},
    }[tool]
    if sub not in installs:
        return None
    found = Install(NPM, tool)
    specs = positionals(rest, NPM_VALUE_FLAGS)
    if not specs and sub != "add" and sub != "a":
        return _bare(found, cwd, git_show)
    for spec in specs:
        found.add(npm_spec(spec), spec)
    return found


def _npx(tool: str, args: list[str]) -> Install:
    found = Install(NPM, tool)
    for spec in flag_values(args, {"-p", "--package"}):
        found.add(npm_spec(spec), spec)
    if not found.packages and not found.skipped:
        first = positionals(args, NPX_VALUE_FLAGS)[:1]
        for spec in first:
            found.add(npm_spec(spec), spec)
    return found


def _deps(doc: object) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(doc, dict):
        for section in DEP_SECTIONS:
            listed = doc.get(section)
            if isinstance(listed, dict):
                out.update({str(k): str(v) for k, v in listed.items()})
    return out


def package_json_changes(cwd: Path, git_show: GitShow | None = None) -> Install:
    """The npm packages new or changed in cwd/package.json since the last commit (the reading a
    bare npm install gets; also the after-edit hook's, secflash_cli.manifests)."""
    return _bare(Install(NPM, "package.json"), cwd, git_show)


def _bare(found: Install, cwd: Path, git_show: GitShow | None) -> Install:
    path = cwd / "package.json"
    try:
        now = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        found.notes.append("No package.json here, so there is nothing new to check.")
        return found
    except (OSError, ValueError):
        found.notes.append("package.json couldn't be read, so nothing was checked.")
        return found
    before_text = (git_show or git_head_package_json)(cwd)
    if before_text is None:
        found.notes.append(
            "No git here, so package.json can't be compared with the last commit: nothing was "
            "checked. Name the packages (npm install x) to check them."
        )
        return found
    try:
        before = _deps(json.loads(before_text)) if before_text.strip() else {}
    except ValueError:
        before = {}
    changed = {n: v for n, v in _deps(now).items() if before.get(n) != v}
    if not changed:
        found.notes.append("package.json has no new or changed packages since the last commit.")
    for name, spec in changed.items():
        if spec.startswith("npm:"):
            found.add(npm_spec(spec), f"{name}@{spec}")
            continue
        version = spec.removeprefix("=").strip()
        exact = EXACT_NPM.match(version)
        pkg = Pkg(name, version.removeprefix("v") if exact else None)
        found.add(pkg if registry_range(spec) else None, f"{name}@{spec}")
    return found


# PyPI
