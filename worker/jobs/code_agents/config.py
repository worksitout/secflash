"""Which repo files are AI agent config files, and the MCP servers one lists. The names come from
each client's own docs (read 2026-11-10): Claude Code .mcp.json, Cursor .cursor/mcp.json, VS Code
.vscode/mcp.json (key "servers", comments allowed), Roo Code .roo/mcp.json and mcp_settings.json,
Gemini CLI .gemini/settings.json, Codex .codex/config.toml (table mcp_servers), Devin and Windsurf
mcp_config.json, Claude Desktop claude_desktop_config.json, Cline cline_mcp_settings.json. Pure
text in, servers out: nothing is started and no address is contacted.
Uses: json, tomllib. Used by: worker.jobs.code_agents.
"""

import json
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

BASENAMES = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        "mcp_settings.json",
        "claude_desktop_config.json",
        "cline_mcp_settings.json",
    }
)
TAILS = (".gemini/settings.json", ".codex/config.toml")
SERVER_KEYS = ("mcpServers", "servers", "mcp_servers")
URL_KEYS = ("url", "httpUrl", "serverUrl")
HEADER_KEYS = ("headers", "http_headers")
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


@dataclass(frozen=True)
class Server:
    name: str
    words: tuple[str, ...] = ()  # the command and its arguments, in order
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    urls: tuple[str, ...] = ()


def is_agent_config(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in BASENAMES or any(rel == t or rel.endswith("/" + t) for t in TAILS)


def _plain_json(text: str) -> str:
    """JSON without // and /* */ comments and trailing commas, which VS Code's files may have.
    Strings are left as they are."""
    out: list[str] = []
    code: list[str] = []
    i, n = 0, len(text)

    def flush() -> None:
        out.append(_TRAILING_COMMA.sub(r"\1", "".join(code)))
        code.clear()

    while i < n:
        if text[i] == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            flush()
            out.append(text[i : end + 1])
            i = end + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            code.append(text[i])
            i += 1
    flush()
    return "".join(out)


def _strings(value: Any) -> dict[str, str]:
    found = value.items() if isinstance(value, dict) else ()
    return {str(k): v for k, v in found if isinstance(v, str)}


def _server(name: str, raw: dict[str, Any]) -> Server:
    command, args = raw.get("command"), raw.get("args")
    words = [command] if isinstance(command, str) else command if isinstance(command, list) else []
    words = [*words, *(args if isinstance(args, list) else [])]
    headers: dict[str, str] = {}
    for key in HEADER_KEYS:
        headers |= _strings(raw.get(key))
    return Server(
        name=name,
        words=tuple(w for w in words if isinstance(w, str)),
        env=_strings(raw.get("env")),
        headers=headers,
        urls=tuple(raw[k] for k in URL_KEYS if isinstance(raw.get(k), str)),
    )


def parse(rel: str, text: str) -> list[Server] | None:
    """The servers a config file lists; [] when it lists none, None when it can't be read."""
    try:
        doc = tomllib.loads(text) if rel.endswith(".toml") else json.loads(_plain_json(text))
    except (ValueError, RecursionError):
        return None
    out: list[Server] = []
    if not isinstance(doc, dict):
        return out
    for key in SERVER_KEYS:
        listed = doc.get(key)
        for name, raw in listed.items() if isinstance(listed, dict) else ():
            if isinstance(raw, dict):
                out.append(_server(str(name), raw))
    return out
