"""secflash safe <tool> <args>: checks the packages an install command names with SecFlash's
check_packages tool, prints the warnings, and runs the real command only when it is allowed.
Block stops it; Ask asks y/N in a terminal and stops without one; --i-know (before the tool)
runs it anyway. When SecFlash can't be asked (not logged in, unreachable, the token may not call
check_packages) it warns and runs the command unchecked, unless SECFLASH_STRICT=1. The real
command runs with subprocess and an argv list, never through a shell.
Exit codes: the real command's own when it ran; 2 wrong usage; 20 blocked by SecFlash; 21 asked
and not confirmed (or no terminal to ask in); 22 not checked and SECFLASH_STRICT=1; 127 the tool
isn't installed.
Uses: httpx, secflash_cli (creds, install_parse, mcp). Used by: secflash_cli.main,
secflash_cli.hooks (check_installs), tests/test_safe_installs.py.
"""

import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlsplit

import httpx

from secflash_cli import creds as creds_mod
from secflash_cli.install_parse import Install, parse
from secflash_cli.mcp import McpClient, McpError, mask

BLOCKED, NOT_CONFIRMED, STRICT_STOP, NO_TOOL, USAGE = 20, 21, 22, 127, 2
ALLOW, ASK, BLOCK = "allow", "ask", "block"
_ORDER = {ALLOW: 0, ASK: 1, BLOCK: 2}
MAX_PER_CALL = 25  # check_packages' limit; a longer list takes more calls
TOOL = "check_packages"


@dataclass
class Checked:
    """SecFlash's answer for every package of one command."""

    verdict: str = ALLOW
    lines: list[str] = field(default_factory=list)  # for a person: one per package with a warning
    reasons: list[str] = field(default_factory=list)  # for an agent: "name: why" per warning
    count: int = 0  # packages checked
    unreachable: str = ""  # why SecFlash couldn't be asked; the verdict is then allow


def strict(env: Mapping[str, str]) -> bool:
    return env.get("SECFLASH_STRICT", "").strip().lower() in ("1", "true", "yes", "on")


def endpoint(url: str) -> str:
    base = url.strip().rstrip("/").removesuffix("/api/mcp")
    parts = urlsplit(base)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise McpError(f"SecFlash's address {url!r} isn't a web address. Run secflash login.")
    return f"{base}/api/mcp"


def _worse(a: str, b: str) -> str:
    return a if _ORDER.get(a, 0) >= _ORDER.get(b, 0) else b


def check_installs(
    installs: list[Install],
    env: Mapping[str, str],
    *,
    http: httpx.Client | None = None,
    store: creds_mod.Store | None = None,
    timeout: float = 30.0,
) -> Checked:
    """Ask SecFlash about every package in these commands, one call per registry (and per 25)."""
    out = Checked()
    wanted = [i for i in installs if i.packages]
    if not wanted:
        return out
    found = creds_mod.resolve(env, store)
    if found is None:
        out.unreachable = "SecFlash isn't set up here (run secflash login)."
        return out
    try:
        client = McpClient(endpoint(found.url), found.token, http or httpx.Client(timeout=timeout))
        for install in wanted:
            pkgs = [
                {"name": p.name, **({"version": p.version} if p.version else {})}
                for p in install.packages
            ]
            for i in range(0, len(pkgs), MAX_PER_CALL):
                args = {"ecosystem": install.ecosystem, "packages": pkgs[i : i + MAX_PER_CALL]}
                res = client.call(TOOL, args)
                if not res.ok or not isinstance(res.data, dict):
                    out.unreachable = f"SecFlash refused the check: {res.text or 'no answer'}"
                    return Checked(unreachable=out.unreachable)
                _read(out, res.data)
    except McpError as exc:
        return Checked(unreachable=mask(str(exc), found.token))
    return out


def _read(out: Checked, data: dict[str, Any]) -> None:
    for pkg in data.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        out.count += 1
        name = str(pkg.get("name") or "?")
        said = str(pkg.get("verdict") or ALLOW)
        out.verdict = _worse(out.verdict, said)
        for r in pkg.get("reasons") or []:
            if not isinstance(r, dict):
                continue
            kind = str(r.get("verdict") or ALLOW)
            text = _plain(str(r.get("text") or ""))
            label = {BLOCK: "block", ASK: "ask"}.get(kind, "note")
            out.lines.append(f"  {label:<6} {name}: {text}")
            if kind != ALLOW:
                out.reasons.append(f"{name}: {text}")


def _plain(text: str) -> str:
    """Registry-derived text, made safe for a terminal: no control characters."""
    return "".join(ch if ch.isprintable() else " " for ch in text)[:400]


@dataclass
class Io:
    out: TextIO = sys.stderr
    isatty: Callable[[], bool] = field(default=lambda: sys.stdin.isatty())
    ask: Callable[[str], str] = input

    def say(self, text: str) -> None:
        print(text, file=self.out)


Runner = Callable[[list[str]], int]


def run_real(argv: list[str]) -> int:
    exe = shutil.which(argv[0])
    if exe is None:
        print(f"secflash: {argv[0]} isn't installed or isn't on PATH.", file=sys.stderr)
        return NO_TOOL
    return subprocess.run([exe, *argv[1:]], check=False).returncode  # noqa: S603 (no shell)


def run_safe(
    argv: list[str],
    env: Mapping[str, str],
    *,
    io: Io | None = None,
    http: httpx.Client | None = None,
    store: creds_mod.Store | None = None,
    runner: Runner = run_real,
    cwd: Path | None = None,
) -> int:
    io = io or Io()
    i_know = False
    while argv and argv[0].startswith("--"):
        flag, argv = argv[0], argv[1:]
        if flag == "--i-know":
            i_know = True
        else:
            io.say(
                f"secflash safe: unknown flag {flag}. Use: secflash safe [--i-know] npm install x"
            )
            return USAGE
    if not argv:
        io.say("Use: secflash safe [--i-know] <npm|pnpm|yarn|bun|npx|pip|pip3|uv|poetry|pipx> ...")
        return USAGE
    found = parse(argv, cwd or Path.cwd())
    if found is None:
        return runner(argv)  # not an install: nothing to check
    for note in found.notes:
        io.say(f"SecFlash: {note}")
    if found.skipped:
        io.say(f"SecFlash: not from the registry, so not checked: {', '.join(found.skipped)}")
    if not found.packages:
        return runner(argv)
    checked = check_installs([found], env, http=http, store=store)
    if checked.unreachable:
        if strict(env):
            io.say(f"SecFlash: {checked.unreachable} Not installed: SECFLASH_STRICT is set.")
            return STRICT_STOP
        io.say(f"SecFlash: {checked.unreachable} Installing without the check.")
        return runner(argv)
    plural = "s" if checked.count != 1 else ""
    if not checked.lines:
        io.say(
            f"SecFlash checked {checked.count} {found.ecosystem} package{plural}: nothing found."
        )
        return runner(argv)
    io.say(f"SecFlash checked {checked.count} {found.ecosystem} package{plural}:")
    for line in checked.lines:
        io.say(line)
    if checked.verdict == ALLOW:
        return runner(argv)
    if i_know:
        io.say("Going ahead: --i-know.")
        return runner(argv)
    if checked.verdict == BLOCK:
        io.say("Not installed. To install it anyway: secflash safe --i-know " + " ".join(argv))
        return BLOCKED
    if not io.isatty():
        io.say("No terminal to ask in, so it wasn't installed. Add --i-know to install anyway.")
        return NOT_CONFIRMED
    try:
        yes = io.ask("Install anyway? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        yes = False
    if not yes:
        io.say("Not installed.")
        return NOT_CONFIRMED
    return runner(argv)
