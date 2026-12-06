"""secflash setup shell | <agent>: plugs SecFlash in, and --remove takes it out; with no name it
lists the agents. shell: prints (or with --write adds to the shell's start file) a block of shell
functions between two marker lines, so npm, pnpm, yarn, bun, npx, pip, pip3, uv, poetry and pipx
install-type calls go through `secflash safe`; nothing outside the markers is touched. An agent
(claude-code, cursor, codex, gemini-cli, copilot, devin): merge SecFlash's hook entries (HOOKS:
before each command and after each edit) into that agent's hooks file (TARGETS: the project's, or
with --user the person's own), beside the hooks already there, keeping every other key; run
twice, it changes nothing; --remove takes out only SecFlash's entries. Each prints what changed.
cline and windsurf (RULE_ONLY) have no command hooks SecFlash can use: setup says what to do.
Uses: the standard library. Used by: secflash_cli.main, tests/test_install_hooks.py,
tests/test_agent_plugs.py.
"""

import json
import os
import shutil
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

BEGIN = "# >>> secflash safe installs >>>"
END = "# <<< secflash safe installs <<<"
OURS = "secflash hook "  # every SecFlash hook command starts with this
USAGE = 2

# Per tool, the first words that make it an install (shell case patterns). Anything else runs
# the tool straight away; npx always goes through the check.
_SUBS = {
    "npm": "i|in|ins|inst|insta|instal|install|isnt|isntall|add|exec|x",
    "pnpm": "add|i|install|dlx",
    "yarn": '""|add|install|global|dlx',
    "bun": "add|a|i|install|x",
    "pip": "install",
    "pip3": "install",
    "uv": "add|pip|tool",
    "poetry": "add",
    "pipx": "install|run|inject",
}
BASH_BLOCK = "\n".join(
    [
        BEGIN,
        "# Added by `secflash setup shell`; `secflash setup shell --remove` takes it out.",
        *(
            f'{tool}() {{ case "$1" in {subs}) command secflash safe {tool} "$@" ;; '
            f'*) command {tool} "$@" ;; esac; }}'
            for tool, subs in _SUBS.items()
        ),
        'npx() { command secflash safe npx "$@"; }',
        END,
        "",
    ]
)

_PS_TOOLS = {
    "npm": "'i','in','ins','inst','insta','instal','install','isnt','isntall','add','exec','x'",
    "pnpm": "'add','i','install','dlx'",
    "yarn": "'add','install','global','dlx'",
    "bun": "'add','a','i','install','x'",
    "pip": "'install'",
    "pip3": "'install'",
    "uv": "'add','pip','tool'",
    "poetry": "'add'",
    "pipx": "'install','run','inject'",
}
# yarn with no words is an install too.
_PS_BARE = {"yarn"}
_PS_LINES = [
    f"function {tool} {{ if ({'$args.Count -eq 0 -or ' if tool in _PS_BARE else ''}"
    f"($args.Count -gt 0 -and $args[0] -in @({subs}))) {{ secflash safe {tool} @args }} "
    f"else {{ & (Get-Command {tool} -CommandType Application | Select-Object -First 1) @args }} }}"
    for tool, subs in _PS_TOOLS.items()
]
POWERSHELL_BLOCK = "\n".join(
    [
        BEGIN,
        "# Added by `secflash setup shell`; `secflash setup shell --remove` takes it out.",
        *_PS_LINES,
        "function npx { secflash safe npx @args }",
        END,
        "",
    ]
)

# Claude Code: matcher on the tool name. Cursor: matcher is a regular expression on the command.
CURSOR_MATCHER = (
    r"\b(npm|pnpm|pnpx|yarn|bun|bunx|npx|pip3?|uvx?|poetry|pipx)\b|-m\s+pip\b|secflash\s+safe"
)


@dataclass(frozen=True)
class Hook:
    event: str
    matcher: str  # "" for none
    command: str


@dataclass(frozen=True)
class Target:
    """Where and how a client keeps its hooks. nested: event → [{matcher, hooks: [handler]}]
    (Claude Code, Codex, Gemini CLI, Devin); flat: event → [handler with its matcher] (Cursor,
    Copilot). wrapped: the events sit under "hooks" (all but Devin's hooks.v1.json)."""

    name: str
    project: str
    user: str | None  # under the home folder; None when the docs give no user file for hooks
    nested: bool
    wrapped: bool = True
    version: bool = False  # "version": 1 at the top (Cursor, Copilot)
    note: str = ""  # printed after adding


def _cmd(event: str, client: str) -> str:
    return f"secflash hook {event} --client {client}"


HOOKS: dict[str, list[Hook]] = {
    "claude-code": [
        # On Windows Claude Code also runs commands with its PowerShell tool.
        Hook("PreToolUse", "Bash|PowerShell", _cmd("pre-bash", "claude-code")),
        Hook("PostToolUse", "Edit|Write|MultiEdit", _cmd("post-edit", "claude-code")),
    ],
    "cursor": [
        Hook("beforeShellExecution", CURSOR_MATCHER, _cmd("pre-bash", "cursor")),
        Hook("afterFileEdit", "", _cmd("post-edit", "cursor")),
        Hook("stop", "", _cmd("stop", "cursor")),
    ],
    "codex": [
        Hook("PreToolUse", "^Bash$", _cmd("pre-bash", "codex")),
        Hook("PostToolUse", "^apply_patch$", _cmd("post-edit", "codex")),
    ],
    "gemini-cli": [
        Hook("BeforeTool", "^run_shell_command$", _cmd("pre-bash", "gemini-cli")),
        Hook("AfterTool", "^(write_file|replace)$", _cmd("post-edit", "gemini-cli")),
    ],
    "copilot": [
        Hook("preToolUse", "^(bash|powershell)$", _cmd("pre-bash", "copilot")),
        Hook("postToolUse", "^(edit|create)$", _cmd("post-edit", "copilot")),
    ],
    "devin": [
        Hook("PreToolUse", "^exec$", _cmd("pre-bash", "devin")),
        Hook("PostToolUse", "^(edit|write|apply_patch)$", _cmd("post-edit", "devin")),
    ],
}
TARGETS: dict[str, Target] = {
    "claude-code": Target("Claude Code", ".claude/settings.json", ".claude/settings.json", True),
    "cursor": Target("Cursor", ".cursor/hooks.json", ".cursor/hooks.json", False, version=True),
    "codex": Target(
        "Codex",
        ".codex/hooks.json",
        ".codex/hooks.json",
        True,
        note="Codex runs a project's hooks only when the project is trusted, and each new hook "
        "only after you review it: run /hooks in Codex and trust SecFlash's two.",
    ),
    "gemini-cli": Target(
        "Gemini CLI",
        ".gemini/settings.json",
        ".gemini/settings.json",
        True,
        note="Gemini CLI asks before it runs a new project hook; /hooks panel lists them.",
    ),
    "copilot": Target(
        "GitHub Copilot",
        ".github/hooks/secflash.json",
        ".copilot/hooks/secflash.json",
        False,
        version=True,
        note="Copilot CLI and Copilot's cloud agent read .github/hooks/ (the cloud agent runs "
        "only the before-command hook, and needs the secflash command and its login there).",
    ),
    "devin": Target(
        "Devin Desktop and Devin CLI",
        ".devin/hooks.v1.json",
        None,
        True,
        wrapped=False,
        note="Hooks don't run while the workspace is in Restricted Mode.",
    ),
}
# Clients whose docs give no command hook SecFlash can use: the rule and the MCP tools instead.
RULE_ONLY: dict[str, str] = {
    "cline": "Cline's documented hooks are JavaScript plugins for its CLI and SDK, not commands. "
    "Connect SecFlash's MCP server in Cline and add the Check as you write prompt "
    "(SecFlash, MCP, Agent prompts) as a rule file in .clinerules/.",
    "windsurf": "Windsurf's hooks page now leads to Devin Desktop's. In Devin Desktop, run: "
    "secflash setup devin. In Windsurf, connect SecFlash's MCP server and add the Check as you "
    "write prompt (SecFlash, MCP, Agent prompts) as a rule in .windsurf/rules/.",
}
TIMEOUT_S = 35  # the clients' own limit for the hook; ours is 10 s (pre-bash) or 28 s (post-edit)


def settings_path(client: str, user: bool, cwd: Path, home: Path) -> Path:
    target = TARGETS[client]
    if user:
        if target.user is None:
            raise ValueError(f"{target.name} has no user-wide hooks file SecFlash can write to.")
        return home / target.user
    return cwd / target.project


def _ours(entry: object) -> bool:
    return isinstance(entry, dict) and str(entry.get("command", "")).startswith(OURS)


def handler(client: str, h: Hook) -> dict[str, Any]:
    """One hook entry in the client's own fields."""
    if client == "copilot":
        return {
            "type": "command",
            "command": h.command,
            "matcher": h.matcher,
            "timeoutSec": TIMEOUT_S,
        }
    if client == "gemini-cli":
        name = "secflash-" + h.command.split()[2]
        return {"name": name, "type": "command", "command": h.command, "timeout": TIMEOUT_S * 1000}
    if client == "cursor":  # docs: "timeout", in seconds (a hung server must not hold each edit)
        return {
            "command": h.command,
            "timeout": TIMEOUT_S,
            **({"matcher": h.matcher} if h.matcher else {}),
        }
    return {"type": "command", "command": h.command, "timeout": TIMEOUT_S}


def _container(client: str, doc: dict[str, Any], create: bool) -> dict[str, Any] | None:
    if not TARGETS[client].wrapped:
        return doc
    hooks = doc.setdefault("hooks", {}) if create else doc.get("hooks")
    if hooks is None:
        return None
    if not isinstance(hooks, dict):
        raise ValueError('"hooks" in this file isn\'t an object; fix it by hand first.')
    return hooks


def _commands(entry: object, nested: bool) -> list[str]:
    if not isinstance(entry, dict):
        return []
    if not nested:
        return [str(entry["command"])] if _ours(entry) else []
    inner = entry.get("hooks")
    return [str(x["command"]) for x in inner if _ours(x)] if isinstance(inner, list) else []


def _add_timeout(client: str, h: Hook, entries: list[Any], nested: bool) -> bool:
    """Cursor and Devin hooks written before they got a timeout: add it, touching nothing else."""
    if client not in ("cursor", "devin"):
        return False
    done = False
    for e in entries:
        for x in (e.get("hooks") if nested and isinstance(e, dict) else [e]) or []:
            if _ours(x) and x.get("command") == h.command and "timeout" not in x:
                x["timeout"] = TIMEOUT_S
                done = True
    return done


def _fix_matcher(h: Hook, entries: list[Any], nested: bool) -> bool:
    """A SecFlash hook written with an older matcher (Claude Code's "Bash" before PowerShell was
    added): give it today's, touching nothing else. A group that also holds someone else's hook
    is left as it is."""
    if not h.matcher:
        return False
    done = False
    for e in entries:
        if not isinstance(e, dict):
            continue
        inner = e.get("hooks") if nested else [e]
        if not isinstance(inner, list) or not inner:
            continue
        ours = all(_ours(x) and x.get("command") == h.command for x in inner)
        if ours and e.get("matcher") != h.matcher:
            e["matcher"] = h.matcher
            done = True
    return done


def merge(client: str, doc: dict[str, Any]) -> list[str]:
    """Add SecFlash's hooks to the settings document in place; what was added, in words."""
    target = TARGETS[client]
    hooks = _container(client, doc, create=True)
    assert hooks is not None
    if target.version:
        doc.setdefault("version", 1)
    added: list[str] = []
    for h in HOOKS[client]:
        entries = hooks.setdefault(h.event, [])
        if not isinstance(entries, list):
            raise ValueError(f'"{h.event}" in this file isn\'t a list; fix it by hand first.')
        if any(h.command in _commands(e, target.nested) for e in entries):
            if _add_timeout(client, h, entries, target.nested):
                added.append(f"{h.event}: timeout {TIMEOUT_S} s for {h.command}")
            if _fix_matcher(h, entries, target.nested):
                added.append(f"{h.event}: matcher {h.matcher} for {h.command}")
            continue
        if target.nested:
            group: dict[str, Any] = {"matcher": h.matcher} if h.matcher else {}
            entries.append({**group, "hooks": [handler(client, h)]})
        else:
            entries.append(handler(client, h))
        added.append(f"{h.event}: {h.command}")
    return added


def remove(client: str, doc: dict[str, Any]) -> list[str]:
    """Take SecFlash's hooks out of the document in place; what was removed, in words."""
    target = TARGETS[client]
    try:
        hooks = _container(client, doc, create=False)
    except ValueError:
        return []
    if hooks is None:
        return []
    removed: list[str] = []
    for event in list(hooks):
        entries = hooks[event]
        if not isinstance(entries, list):
            continue
        kept: list[Any] = []
        for e in entries:
            if not target.nested:
                if _ours(e):
                    removed.append(f"{event}: {e['command']}")
                    continue
                kept.append(e)
                continue
            inner = e.get("hooks") if isinstance(e, dict) else None
            if not isinstance(inner, list):
                kept.append(e)
                continue
            mine = [x for x in inner if _ours(x)]
            removed += [f"{event}: {x['command']}" for x in mine]
            rest = [x for x in inner if not _ours(x)]
            if rest:
                kept.append({**e, "hooks": rest})
            elif not mine:
                kept.append(e)
        if not any(_commands(e, target.nested) for e in entries) and kept == entries:
            continue  # not SecFlash's event: left exactly as it was
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]
    if target.wrapped and not hooks:
        del doc["hooks"]
    return removed


def setup_agent(
    client: str, args: list[str], out: TextIO, cwd: Path | None = None, home: Path | None = None
) -> int:
    user, undo = "--user" in args, "--remove" in args
    try:
        path = settings_path(client, user, cwd or Path.cwd(), home or Path.home())
    except ValueError as exc:
        print(f"secflash setup: {exc} Run it in the project folder, without --user.", file=out)
        return USAGE
    try:
        doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, ValueError) as exc:
        print(f"secflash setup: {path} isn't valid JSON ({exc}); nothing was changed.", file=out)
        return USAGE
    if not isinstance(doc, dict):
        print(f"secflash setup: {path} isn't a JSON object; nothing was changed.", file=out)
        return USAGE
    try:
        changed = remove(client, doc) if undo else merge(client, doc)
    except ValueError as exc:
        print(f"secflash setup: {path}: {exc} Nothing was changed.", file=out)
        return USAGE
    if not changed:
        print(
            f"{path}: nothing to {'remove' if undo else 'add'}; it is already as it should be.",
            file=out,
        )
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    verb = "Removed from" if undo else "Added to"
    print(f"{verb} {path}:", file=out)
    for line in changed:
        print(f"  {line}", file=out)
    if not undo:
        if TARGETS[client].note:
            print(TARGETS[client].note, file=out)
        print(
            "Restart the agent so it reads the new hooks. Undo: the same command with --remove.",
            file=out,
        )
    return 0


def list_clients(out: TextIO) -> None:
    print("secflash setup <agent> [--user] [--remove] adds SecFlash's hooks to:", file=out)
    for client, target in TARGETS.items():
        where = target.project + (f" (--user: ~/{target.user})" if target.user else "")
        print(f"  {client:<12} {target.name}: {where}", file=out)
    print("No hooks SecFlash can use; the rule and the MCP tools instead:", file=out)
    for client, text in RULE_ONLY.items():
        print(f"  {client:<12} {text}", file=out)
    print(
        "secflash setup shell [--write|--remove] checks your own installs in the terminal.",
        file=out,
    )


def shell_of(args: list[str], env: Mapping[str, str]) -> str:
    for a in args:
        if a.startswith("--shell="):
            return a.split("=", 1)[1]
    if "--shell" in args[:-1]:
        return args[args.index("--shell") + 1]
    if os.name == "nt" and not env.get("SHELL"):
        return "powershell"
    return "zsh" if env.get("SHELL", "").endswith("zsh") else "bash"


def start_file(shell: str, home: Path) -> Path:
    if shell == "powershell":
        modern = home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1"
        legacy = home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1"
        return modern if modern.exists() or not legacy.exists() else legacy
    return home / (".zshrc" if shell == "zsh" else ".bashrc")


def _on_path(names: tuple[str, ...], env: Mapping[str, str]) -> bool:
    return any(shutil.which(n, path=env.get("PATH")) for n in names)


def start_files(
    shell: str, home: Path, env: Mapping[str, str], on_path: Callable[..., bool] = _on_path
) -> list[Path]:
    """Every start file the block belongs in. PowerShell 7 (pwsh) reads Documents/PowerShell,
    Windows PowerShell 5.1 (powershell.exe) reads Documents/WindowsPowerShell: each gets the block
    when its program is on PATH or its profile already exists; with neither found, the one
    `start_file` picks."""
    if shell != "powershell":
        return [start_file(shell, home)]
    docs = home / "Documents"
    name = "Microsoft.PowerShell_profile.ps1"
    seven, five = docs / "PowerShell" / name, docs / "WindowsPowerShell" / name
    found = []
    if seven.exists() or on_path(("pwsh", "pwsh.exe"), env):
        found.append(seven)
    if five.exists() or on_path(("powershell", "powershell.exe"), env):
        found.append(five)
    return found or [start_file(shell, home)]


def without_block(text: str) -> tuple[str, bool]:
    """The text with SecFlash's marked block taken out (only the lines from BEGIN to END)."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    inside = found = False
    for line in lines:
        if line.strip() == BEGIN:
            inside = found = True
            continue
        if inside:
            if line.strip() == END:
                inside = False
            continue
        out.append(line)
    return "".join(out), found


def setup_shell(
    args: list[str],
    env: Mapping[str, str],
    out: TextIO,
    home: Path | None = None,
    on_path: Callable[..., bool] = _on_path,
) -> int:
    shell = shell_of(args, env)
    if shell not in ("bash", "zsh", "powershell"):
        print("secflash setup shell: --shell bash, zsh or powershell.", file=out)
        return USAGE
    block = POWERSHELL_BLOCK if shell == "powershell" else BASH_BLOCK
    target = None
    for a in args:
        if a.startswith("--file="):
            target = Path(a.split("=", 1)[1])
    paths = [target] if target else start_files(shell, home or Path.home(), env, on_path)
    if "--remove" in args:
        for path in paths:
            text = path.read_text(encoding="utf-8") if path.exists() else ""
            rest, found = without_block(text)
            if not found:
                print(f"{path}: no SecFlash block to remove.", file=out)
                continue
            path.write_text(rest, encoding="utf-8")
            print(f"Removed the SecFlash block from {path}. Open a new terminal.", file=out)
        return 0
    if "--write" not in args:
        print(block, end="", file=out)
        where = " and ".join(str(p) for p in paths)
        print(f"# Add the lines above to {where}, or run: secflash setup shell --write", file=out)
        return 0
    for path in paths:
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        rest, found = without_block(text)
        if rest and not rest.endswith("\n"):
            rest += "\n"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rest + block, encoding="utf-8")
        verb = "Updated" if found else "Added"
        print(f"{verb} the SecFlash block in {path}. Open a new terminal.", file=out)
    return 0


def run_setup(argv: list[str], env: Mapping[str, str], out: TextIO = sys.stdout) -> int:
    what, rest = (argv[0], argv[1:]) if argv else ("", [])
    if what == "shell":
        return setup_shell(rest, env, out)
    if what in HOOKS:
        return setup_agent(what, rest, out)
    if what in RULE_ONLY:
        print(RULE_ONLY[what], file=out)
        return 0
    list_clients(out)
    return 0 if not what else USAGE
