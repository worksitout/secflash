"""The shapes the install-command readers share: a package (name, exact version or none), what
one command would install from one registry, and the helpers that tell a command's words from
its flags and their values.
Uses: the standard library. Used by: secflash_cli.install_parse, secflash_cli.pip_parse.
"""

from dataclasses import dataclass, field

NPM, PYPI = "npm", "PyPI"


@dataclass(frozen=True)
class Pkg:
    name: str
    version: str | None = None


@dataclass
class Install:
    """What one command would add from one registry."""

    ecosystem: str
    tool: str
    packages: list[Pkg] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # not from the registry: never checked
    notes: list[str] = field(default_factory=list)

    def add(self, pkg: Pkg | None, raw: str) -> None:
        if pkg is None:
            self.skipped.append(raw)
        elif pkg not in self.packages:
            self.packages.append(pkg)


def positionals(args: list[str], value_flags: set[str]) -> list[str]:
    out: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a == "--":
            continue
        elif a.startswith("-"):
            skip = a in value_flags
        else:
            out.append(a)
    return out


def flag_values(args: list[str], names: set[str]) -> list[str]:
    out: list[str] = []
    for i, a in enumerate(args):
        if a in names and i + 1 < len(args):
            out.append(args[i + 1])
        for n in names:
            if n.startswith("--") and a.startswith(n + "="):
                out.append(a.split("=", 1)[1])
    return out
