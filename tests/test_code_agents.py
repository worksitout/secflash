"""Tests for AI agent config files in the code scan: which repo files count, reading each client's
format (comments in VS Code's file, Codex's TOML), the three checks (a key written in the file, a
server with no fixed version, plain http to a host that isn't local), one issue per kind per file
with its lines, that no key value is ever stored, and that a file it couldn't read closes nothing.
Sample repos are written into a temp folder, with keys put together at run time so no key-shaped
text sits in this repo.

Uses: worker.jobs.code_agents, core.codes. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.codes import resolve
from worker.jobs import code_agents
from worker.jobs.code_agents import checks, config
from worker.jobs.code_agents.config import Server

REPO, SHA = "me/shop", "abc123def4567890"
GITHUB_KEY = "ghp_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8"  # the shape gitleaks knows
OWN_TOKEN = "q7Zp2LmX9aVtR4cYw8Ns" + "3fGh6JkD"  # no vendor's shape


def _write(root: Path, rel: str, doc: object) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    text = doc if isinstance(doc, str) else json.dumps(doc, indent=2)
    path.write_text(text, encoding="utf-8")


def _risky() -> dict[str, object]:
    return {
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": GITHUB_KEY},
            },
            "search": {
                "type": "http",
                "url": "http://mcp.search.example/mcp",
                "headers": {"Authorization": f"Bearer {OWN_TOKEN}"},
            },
            "files": {"command": "uvx", "args": ["mcp-server-files@latest", "--root", "."]},
        }
    }


# --- which files, and reading them ----------------------------------------------------------


@pytest.mark.parametrize(
    "rel",
    [
        ".mcp.json",
        "mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".roo/mcp.json",
        "apps/web/.mcp.json",
        ".gemini/settings.json",
        ".codex/config.toml",
        ".devin/mcp_config.json",
        "claude_desktop_config.json",
        "docs/cline_mcp_settings.json",
    ],
)
def test_agent_config_files_are_known_by_name(rel: str) -> None:
    assert config.is_agent_config(rel)


@pytest.mark.parametrize(
    "rel", ["package.json", ".vscode/settings.json", "config.toml", "src/mcp.ts", "mcp.json.bak"]
)
def test_other_files_are_left_alone(rel: str) -> None:
    assert not config.is_agent_config(rel)


def test_vs_code_file_with_comments_and_trailing_commas() -> None:
    text = """{
  // prompts for the key instead of holding it
  "inputs": [{ "type": "promptString", "id": "api-key", "password": true }],
  "servers": {
    /* local */
    "docs": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "docs-server@2.1.0", "--note", "a // b, }"],
      "env": { "API_KEY": "${input:api-key}", },
    },
  },
}"""
    (server,) = config.parse(".vscode/mcp.json", text) or []
    assert server.name == "docs" and server.env == {"API_KEY": "${input:api-key}"}
    assert server.words == ("npx", "-y", "docs-server@2.1.0", "--note", "a // b, }")


def test_codex_toml_and_a_command_given_as_a_list() -> None:
    toml = (
        '[mcp_servers.context]\ncommand = "npx"\nargs = ["-y", "context-server"]\n\n'
        '[mcp_servers.remote]\nurl = "http://tools.example/mcp"\n'
        '[mcp_servers.remote.http_headers]\nX-Api-Key = "abc"\n'
    )
    servers = {s.name: s for s in config.parse(".codex/config.toml", toml) or []}
    assert servers["context"].words == ("npx", "-y", "context-server")
    assert servers["remote"].urls == ("http://tools.example/mcp",)
    assert servers["remote"].headers == {"X-Api-Key": "abc"}
    listed = config.parse("mcp.json", '{"mcpServers": {"a": {"command": ["bunx", "pkg"]}}}')
    assert listed is not None and listed[0].words == ("bunx", "pkg")


def test_a_file_that_is_not_a_config_or_does_not_parse() -> None:
    assert config.parse("mcp.json", "{not json") is None
    assert config.parse(".codex/config.toml", "[broken") is None
    assert config.parse(".gemini/settings.json", '{"theme": "dark"}') == []
    assert config.parse("mcp.json", "[1, 2]") == []


# --- the three checks -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("words", "package"),
    [
        (
            ("npx", "-y", "@modelcontextprotocol/server-github"),
            "@modelcontextprotocol/server-github",
        ),
        (("npx", "some-server@latest"), "some-server@latest"),
        (("npx", "some-server@2"), "some-server@2"),  # a range, not a version
        (("npx", "-y", "--package=tool-box", "run-it"), "tool-box"),
        (("cmd", "/c", "npx", "-y", "win-server"), "win-server"),
        (("C:\\Program Files\\nodejs\\npx.cmd", "-y", "win-server"), "win-server"),
        (("pnpm", "dlx", "some-server"), "some-server"),
        (("bunx", "some-server"), "some-server"),
        (("uvx", "mcp-server-git"), "mcp-server-git"),
        (("uvx", "--from", "tool-kit>=1.0", "serve"), "tool-kit>=1.0"),
        (("uv", "tool", "run", "--python", "3.12", "mcp-server-git"), "mcp-server-git"),
        (("pipx", "run", "some-server"), "some-server"),
        (("env", "DEBUG=1", "npx", "some-server"), "some-server"),
    ],
)
def test_a_package_with_no_fixed_version_is_named(words: tuple[str, ...], package: str) -> None:
    assert checks.unpinned(Server("s", words)) == package


@pytest.mark.parametrize(
    "words",
    [
        ("npx", "-y", "@modelcontextprotocol/server-github@2025.4.8"),
        ("npx", "some-server@1.4.2"),
        ("uvx", "mcp-server-git==2025.1.14"),
        ("uvx", "ruff@0.3.0"),
        ("uvx", "--from", "tool-kit==1.2.0", "serve"),
        ("npx", "./tools/server.js"),  # the repo's own file
        ("npx", "-y", "${SERVER_PACKAGE}"),
        ("uvx", "--from", "git+https://example.com/x/y", "serve"),  # not a registry package
        ("node", "server.js"),
        ("docker", "run", "-i", "ghcr.io/x/y"),
        ("npx", "-c", "echo hi"),
        (),
    ],
)
def test_pinned_local_and_other_commands_are_not_reported(words: tuple[str, ...]) -> None:
    assert checks.unpinned(Server("s", words)) is None


@pytest.mark.parametrize(
    ("address", "host"),
    [
        ("http://mcp.search.example/mcp", "mcp.search.example"),
        ("http://93.184.216.34:8080/sse", "93.184.216.34"),
        ("HTTP://Tools.Example/mcp", "tools.example"),
    ],
)
def test_plain_http_to_another_machine(address: str, host: str) -> None:
    assert checks.plain_http(Server("s", urls=(address,))) == [(host, address)]
    assert checks.plain_http(Server("s", words=("npx", "mcp-remote@1.0.0", address))) == [
        (host, address)
    ]


@pytest.mark.parametrize(
    "address",
    [
        "https://mcp.search.example/mcp",
        "http://localhost:3000/mcp",
        "http://127.0.0.1:8931/sse",
        "http://[::1]:8931/sse",
        "http://host.docker.internal:9000",
        "http://tools:8080/mcp",  # a service name on the same network
        "http://nas.local/mcp",
        "http://192.168.1.20:8000/mcp",
        "http://10.2.3.4/mcp",
        "http://${MCP_HOST}/mcp",
        "ws://remote.example/mcp",
    ],
)
def test_https_and_local_addresses_are_fine(address: str) -> None:
    assert checks.plain_http(Server("s", urls=(address,))) == []


def test_a_literal_key_is_found_and_a_reference_is_not() -> None:
    server = Server(
        "s",
        words=("node", "s.js", "--api-key", OWN_TOKEN, f"--token={OWN_TOKEN}", "--port", "8080"),
        env={
            "SERVICE_TOKEN": OWN_TOKEN,
            "FROM_SHELL": "${SERVICE_TOKEN}",
            "CURSOR_TOKEN": "${env:SERVICE_TOKEN}",
            "ASKED_TOKEN": "${input:service-token}",
            "GEMINI_TOKEN": "$SERVICE_TOKEN",
            "STAND_IN_API_KEY": "your-api-key-goes-here",
            "LOG_LEVEL": OWN_TOKEN,  # long, but nothing says it is a key
            "SHORT_TOKEN": "abc",
            "DATABASE_URL": "postgres://app:s3cr3t-w0rd@db.example:5432/app",
            "SAFE_DATABASE_URL": "postgres://app:${DB_PASSWORD}@db.example:5432/app",
        },
        headers={"Authorization": f"Bearer {OWN_TOKEN}", "X-Client": "secflash-tests-client"},
        urls=("https://user:hunter2-pass@tools.example/mcp",),
    )
    assert [where for where, _ in checks.literal_secrets(server)] == [
        "env SERVICE_TOKEN",
        "env DATABASE_URL",
        "header Authorization",
        "argument --api-key",
        "argument --token",
        "address",
    ]


# --- the scan -------------------------------------------------------------------------------


def test_one_issue_per_kind_per_file_and_no_value_is_stored(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", _risky())
    res = code_agents.scan(tmp_path, REPO, SHA, [], [])
    assert res.status == "ran: 1 file, 3 found" and not res.unread
    found = {f.check_id: f for f in res.findings}
    assert set(found) == {"code.agent.secret", "code.agent.unpinned", "code.agent.http"}
    assert [resolve(c).code for c in sorted(found)] == ["SF-SEC-720", "SF-SEC-718", "SF-SEC-719"]
    assert all(f.severity == "medium" and f.fix for f in res.findings)
    secret = found["code.agent.secret"]
    assert secret.title == "Key written in an agent config file: .mcp.json (2 places)"
    assert secret.location == "me/shop/.mcp.json#secret"
    # The same key seen by gitleaks' rule and as an env value is one place, named both ways.
    assert secret.evidence["found"] == [
        "server github: env GITHUB_PERSONAL_ACCESS_TOKEN (github-pat)",
        "server search: header Authorization",
    ]
    assert secret.evidence["lines"] == [10, 17]
    assert secret.evidence["link"] == f"https://github.com/{REPO}/blob/{SHA}/.mcp.json#L10"
    unpinned = found["code.agent.unpinned"]
    assert unpinned.evidence["found"] == [
        "server github: @modelcontextprotocol/server-github",
        "server files: mcp-server-files@latest",
    ]
    assert found["code.agent.http"].evidence["found"] == ["server search: mcp.search.example"]
    stored = json.dumps([f.model_dump() for f in res.findings])
    assert GITHUB_KEY not in stored and OWN_TOKEN not in stored
    assert GITHUB_KEY[:8] not in stored and OWN_TOKEN[:8] not in stored  # not even masked


def test_a_careful_file_passes_all_three(tmp_path: Path) -> None:
    careful = {
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${env:GITHUB_TOKEN}"},
            },
            "search": {
                "url": "https://mcp.search.example/mcp",
                "headers": {"Authorization": "Bearer ${env:SEARCH_TOKEN}"},
            },
        }
    }
    _write(tmp_path, ".cursor/mcp.json", careful)
    res = code_agents.scan(tmp_path, REPO, SHA, [], [])
    assert res.status == "ran: 1 file, 0 found"
    assert {(f.check_id, f.severity) for f in res.findings} == {
        ("code.agent.secret", "ok"),
        ("code.agent.unpinned", "ok"),
        ("code.agent.http", "ok"),
    }


def test_no_agent_files_passes_nothing(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", {"name": "shop"})
    _write(tmp_path, ".gemini/settings.json", {"theme": "dark"})  # no servers in it
    res = code_agents.scan(tmp_path, REPO, SHA, [], [])
    assert res.findings == [] and not res.unread
    assert res.status == "ran: 0 files, 0 found"
    (tmp_path / ".gemini" / "settings.json").unlink()
    assert code_agents.scan(tmp_path, REPO, SHA, [], []).status == "no agent config files"


def test_a_file_it_could_not_read_closes_nothing(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", "{ broken")
    _write(tmp_path, ".cursor/mcp.json", {"mcpServers": {"a": {"command": "node", "args": []}}})
    res = code_agents.scan(tmp_path, REPO, SHA, [], [])
    assert res.unread == {".mcp.json"} and res.status == "ran: 1 file, 1 not readable, 0 found"
    assert res.findings == []  # no pass either: one file wasn't looked at
    assert res.keep_open("code.agent.secret", {"file": ".mcp.json"})
    assert not res.keep_open("code.agent.secret", {"file": ".cursor/mcp.json"})
    assert not res.keep_open("code.secret.github-pat", {"file": ".mcp.json"})  # not ours


def test_scope_installed_packages_and_symlinks(tmp_path: Path) -> None:
    for rel in (".mcp.json", "examples/mcp.json", "node_modules/pkg/.mcp.json"):
        _write(tmp_path, rel, _risky())
    assert code_agents.find_files(tmp_path, [], []) == [".mcp.json", "examples/mcp.json"]
    assert code_agents.find_files(tmp_path, [], ["examples"]) == [".mcp.json"]
    outside = tmp_path.parent / f"{tmp_path.name}-outside.json"
    outside.write_text(json.dumps(_risky()), encoding="utf-8")
    try:
        (tmp_path / "apps").mkdir()
        (tmp_path / "apps" / "mcp.json").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not allowed here")
    res = code_agents.scan(tmp_path, REPO, SHA, [], ["examples"])
    assert res.unread == {"apps/mcp.json"}
    assert {f.evidence["file"] for f in res.findings} == {".mcp.json"}


def test_too_many_files_leaves_the_rest_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(code_agents, "MAX_FILES", 1)
    for rel in ("a/mcp.json", "b/mcp.json"):
        _write(tmp_path, rel, _risky())
    res = code_agents.scan(tmp_path, REPO, SHA, [], [])
    assert res.unread == {"b/mcp.json"}
    assert {f.evidence["file"] for f in res.findings} == {"a/mcp.json"}
