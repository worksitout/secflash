"""Tests for the safe-install hook, setup and login of the secflash CLI, against a fake SecFlash
(httpx MockTransport; no network, no database): the agent hook for Claude Code and Cursor by
piping JSON (deny, ask, nothing to say, chains and wrappers, a bare install after cd, fail open,
strict, the time limit), `secflash setup` for both agents and the shell (other keys and lines
kept, run twice changes nothing, --remove undoes it) and `secflash login` (password store or a
user-only file, environment variables win, the token never printed).
Uses: httpx, secflash_cli, tests.cli_fakes. Used by: pytest.
"""

import io
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from secflash_cli import creds, hooks, setup_cmds
from secflash_cli.main import dispatch
from tests.cli_fakes import ENV, MADE_UP, NEW, TOKEN, URL, FakeSecFlash

# The agent hook.


def hook(
    client: str,
    data: dict[str, Any],
    fake: FakeSecFlash,
    env: dict[str, str] | None = None,
    limit: float = hooks.LIMIT_S,
) -> str:
    out = io.StringIO()
    code = hooks.run_hook(
        ["pre-bash", "--client", client],
        ENV if env is None else env,
        stdin=io.StringIO(json.dumps(data)),
        out=out,
        http=fake.http(),
        limit=limit,
    )
    assert code == 0
    return out.getvalue().strip()


def claude(command: str, cwd: str = ".") -> dict[str, Any]:
    return {
        "session_id": "s",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": cwd,
    }


def cursor(command: str, cwd: str = ".") -> dict[str, Any]:
    return {"hook_event_name": "beforeShellExecution", "command": command, "cwd": cwd}


def test_claude_code_hook_denies_asks_or_stays_silent() -> None:
    fake = FakeSecFlash({"reakt": MADE_UP, "fresh-thing": NEW})
    out = json.loads(hook("claude-code", claude("npm install reakt"), fake))["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "deny"
    assert "looks made up" in out["permissionDecisionReason"]
    assert "real package name" in out["permissionDecisionReason"]
    out = json.loads(hook("claude-code", claude("pip install x && npm i fresh-thing"), fake))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert [c["ecosystem"] for c in fake.calls[-2:]] == ["PyPI", "npm"]
    assert hook("claude-code", claude("npm i react"), fake) == ""
    calls = len(fake.calls)
    assert hook("claude-code", claude("git status; ls | grep x"), fake) == ""
    assert len(fake.calls) == calls  # nothing to check, nothing asked


def test_claude_code_hook_reads_the_powershell_tool_too() -> None:
    """Claude Code on Windows runs commands with its PowerShell tool as well as Bash."""
    fake = FakeSecFlash({"reakt": MADE_UP})
    data = {**claude("npm install reakt; Write-Output done"), "tool_name": "PowerShell"}
    out = json.loads(hook("claude-code", data, fake))["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "looks made up" in out["permissionDecisionReason"]


def test_cursor_hook_answers_in_its_own_format() -> None:
    fake = FakeSecFlash({"reakt": MADE_UP, "fresh-thing": NEW})
    out = json.loads(hook("cursor", cursor("cd web && npm install reakt"), fake))
    assert out["permission"] == "deny" and "looks made up" in out["agent_message"]
    assert out["user_message"] == out["agent_message"]
    assert json.loads(hook("cursor", cursor("yarn add fresh-thing"), fake))["permission"] == "ask"
    assert json.loads(hook("cursor", cursor("npm i react"), fake)) == {"permission": "allow"}
    assert json.loads(hook("cursor", cursor("npm test"), fake)) == {"permission": "allow"}


def test_wrapped_and_chained_commands_are_found() -> None:
    fake = FakeSecFlash({"reakt": MADE_UP})
    for command in (
        "sudo -E npm install -g reakt",
        "CI=1 npm i reakt",
        "secflash safe --i-know npm i reakt",
        "echo start\nnpm i reakt",
        "(cd app; bun add reakt)",
        "npm run build | tee log && npx reakt",
    ):
        out = json.loads(hook("claude-code", claude(command), fake))
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny", command


def test_redirections_are_not_taken_for_packages() -> None:
    assert hooks.segments("npm i react > log.txt 2>&1 && pip install x <in.txt") == [
        ["npm", "i", "react"],
        ["pip", "install", "x"],
    ]
    assert hooks.segments("npm i 'a b") == [["npm", "i", "'a", "b"]]  # an unclosed quote


def test_a_bare_install_after_cd_reads_that_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "package.json").write_text(json.dumps({"dependencies": {"reakt": "1.0.0"}}))
    seen: list[Path] = []

    def fake_git(where: Path) -> str:
        seen.append(where)
        return json.dumps({"dependencies": {}})

    monkeypatch.setattr("secflash_cli.install_parse.git_head_package_json", fake_git)
    fake = FakeSecFlash({"reakt": MADE_UP})
    out = json.loads(hook("cursor", cursor("cd app && npm install", str(tmp_path)), fake))
    assert out["permission"] == "deny" and seen == [app.resolve()]


def test_the_hook_fails_open_unless_strict() -> None:
    fake = FakeSecFlash()
    fake.status = 502
    out = json.loads(hook("claude-code", claude("npm i react"), fake))
    assert set(out) == {"systemMessage"} and "not checked" in out["systemMessage"]
    out = json.loads(hook("cursor", cursor("npm i react"), fake))
    assert out["permission"] == "allow" and "not checked" in out["user_message"]
    strict = ENV | {"SECFLASH_STRICT": "1"}
    out = json.loads(hook("claude-code", claude("npm i react"), fake, strict))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert json.loads(hook("cursor", cursor("npm i react"), fake, strict))["permission"] == "deny"
    assert TOKEN not in json.dumps(out)


def test_the_hook_answers_within_its_time_limit() -> None:
    fake = FakeSecFlash()
    fake.delay = 1.5
    started = time.monotonic()
    out = json.loads(hook("cursor", cursor("npm i react"), fake, limit=0.3))
    assert time.monotonic() - started < 3
    assert out["permission"] == "allow" and "No answer in time" in out["user_message"]


def test_the_hook_refuses_wrong_usage() -> None:
    assert hooks.run_hook(["pre-bash", "--client", "vim"], ENV, stdin=io.StringIO("{}")) == 2


# setup


def test_setup_claude_code_merges_beside_existing_hooks(tmp_path: Path) -> None:
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    mine: dict[str, Any] = {
        "permissions": {"deny": ["Bash(git push --force *)"]},
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.py"}]}
            ],
            "PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt"}]}],
        },
    }
    path.write_text(json.dumps(mine), encoding="utf-8")
    out = io.StringIO()
    assert setup_cmds.setup_agent("claude-code", [], out, cwd=tmp_path, home=tmp_path / "h") == 0
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["permissions"] == mine["permissions"]
    post = doc["hooks"]["PostToolUse"]
    assert post[0] == mine["hooks"]["PostToolUse"][0] and len(post) == 2
    assert post[1]["hooks"][0]["command"] == "secflash hook post-edit --client claude-code"
    pre = doc["hooks"]["PreToolUse"]
    assert pre[0] == mine["hooks"]["PreToolUse"][0] and len(pre) == 2
    assert pre[1]["hooks"][0]["command"] == "secflash hook pre-bash --client claude-code"
    assert "Added to" in out.getvalue()
    # Twice changes nothing.
    again = io.StringIO()
    setup_cmds.setup_agent("claude-code", [], again, cwd=tmp_path, home=tmp_path / "h")
    assert (
        json.loads(path.read_text(encoding="utf-8")) == doc and "nothing to add" in again.getvalue()
    )
    # --remove gives back exactly what was there.
    setup_cmds.setup_agent(
        "claude-code", ["--remove"], io.StringIO(), cwd=tmp_path, home=tmp_path / "h"
    )
    assert json.loads(path.read_text(encoding="utf-8")) == mine


def test_setup_claude_code_matches_the_powershell_tool(tmp_path: Path) -> None:
    """The before-command hook matches Bash and PowerShell; one written with the older "Bash"
    matcher gets the new one, and a group that also holds someone else's hook is left alone."""
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    pre_bash = "secflash hook pre-bash --client claude-code"
    mixed = {
        "matcher": "Bash",
        "hooks": [
            {"type": "command", "command": "guard.py"},
            {"type": "command", "command": pre_bash, "timeout": 35},
        ],
    }
    old: dict[str, Any] = {"hooks": {"PreToolUse": [mixed]}}
    path.write_text(json.dumps(old), encoding="utf-8")
    setup_cmds.setup_agent("claude-code", [], io.StringIO(), cwd=tmp_path, home=tmp_path / "h")
    assert json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"] == [mixed]
    old["hooks"]["PreToolUse"] = [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": pre_bash, "timeout": 35}]}
    ]
    path.write_text(json.dumps(old), encoding="utf-8")
    out = io.StringIO()
    assert setup_cmds.setup_agent("claude-code", [], out, cwd=tmp_path, home=tmp_path / "h") == 0
    (pre,) = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
    assert pre["matcher"] == "Bash|PowerShell" and pre["hooks"][0]["command"] == pre_bash
    assert "matcher Bash|PowerShell" in out.getvalue()
    assert all(re.fullmatch(pre["matcher"], tool) for tool in ("Bash", "PowerShell"))
    again = io.StringIO()
    setup_cmds.setup_agent("claude-code", [], again, cwd=tmp_path, home=tmp_path / "h")
    assert "nothing to add" in again.getvalue()


def test_setup_cursor_user_file_and_remove(tmp_path: Path) -> None:
    home = tmp_path / "home"
    out = io.StringIO()
    assert setup_cmds.setup_agent("cursor", ["--user"], out, cwd=tmp_path, home=home) == 0
    path = home / ".cursor" / "hooks.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    (entry,) = doc["hooks"]["beforeShellExecution"]
    assert doc["hooks"]["afterFileEdit"] == [
        {"command": "secflash hook post-edit --client cursor", "timeout": 35}
    ]
    assert doc["version"] == 1 and entry["command"] == "secflash hook pre-bash --client cursor"
    assert re.search(entry["matcher"], "npm install x") and re.search(
        entry["matcher"], "python -m pip install x"
    )
    assert not re.search(entry["matcher"], "git status")
    setup_cmds.setup_agent("cursor", ["--user", "--remove"], io.StringIO(), cwd=tmp_path, home=home)
    assert json.loads(path.read_text(encoding="utf-8")) == {"version": 1}


def test_setup_refuses_a_broken_settings_file(tmp_path: Path) -> None:
    path = tmp_path / ".cursor" / "hooks.json"
    path.parent.mkdir()
    path.write_text("{not json", encoding="utf-8")
    out = io.StringIO()
    assert setup_cmds.setup_agent("cursor", [], out, cwd=tmp_path, home=tmp_path) == 2
    assert (
        path.read_text(encoding="utf-8") == "{not json" and "nothing was changed" in out.getvalue()
    )


def test_setup_shell_writes_one_block_and_removes_only_it(tmp_path: Path) -> None:
    rc = tmp_path / ".bashrc"
    rc.write_text("export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\n", encoding="utf-8")
    env = {"SHELL": "/bin/bash"}
    printed = io.StringIO()
    assert setup_cmds.setup_shell([], env, printed, home=tmp_path) == 0
    assert setup_cmds.BEGIN in printed.getvalue() and rc.read_text().count("secflash") == 0
    for _ in range(2):
        assert setup_cmds.setup_shell(["--write"], env, io.StringIO(), home=tmp_path) == 0
    text = rc.read_text(encoding="utf-8")
    assert text.startswith("export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\n")
    assert text.count(setup_cmds.BEGIN) == 1 and 'command secflash safe npm "$@"' in text
    setup_cmds.setup_shell(["--remove"], env, io.StringIO(), home=tmp_path)
    assert rc.read_text(encoding="utf-8") == "export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\n"


def test_setup_shell_powershell_profile(tmp_path: Path) -> None:
    out = io.StringIO()
    target = tmp_path / "profile.ps1"
    setup_cmds.setup_shell(["--shell", "powershell", "--write", f"--file={target}"], {}, out)
    text = target.read_text(encoding="utf-8")
    assert "function npm {" in text and "secflash safe npm @args" in text


def _ps_profiles(home: Path) -> tuple[Path, Path]:
    docs = home / "Documents"
    name = "Microsoft.PowerShell_profile.ps1"
    return docs / "PowerShell" / name, docs / "WindowsPowerShell" / name


def test_setup_shell_powershell_writes_both_profiles_and_removes_both(tmp_path: Path) -> None:
    seven, five = _ps_profiles(tmp_path)
    args = ["--shell", "powershell", "--write"]
    for _ in range(2):  # idempotent
        rc = setup_cmds.setup_shell(
            args, {}, io.StringIO(), home=tmp_path, on_path=lambda n, e: True
        )
        assert rc == 0
    for p in (seven, five):
        assert p.read_text(encoding="utf-8").count(setup_cmds.BEGIN) == 1
    # Only Windows PowerShell 5.1 on this machine: only its profile.
    other = tmp_path / "o"
    only_five = lambda names, env: "powershell.exe" in names  # noqa: E731
    setup_cmds.setup_shell(args, {}, io.StringIO(), home=other, on_path=only_five)
    s7, s5 = _ps_profiles(other)
    assert s5.exists() and not s7.exists()
    # Neither program found: the one profile it always wrote (PowerShell 7's).
    third = tmp_path / "t"
    setup_cmds.setup_shell(args, {}, io.StringIO(), home=third, on_path=lambda n, e: False)
    t7, t5 = _ps_profiles(third)
    assert t7.exists() and not t5.exists()
    out = io.StringIO()
    setup_cmds.setup_shell(
        ["--shell", "powershell", "--remove"], {}, out, home=tmp_path, on_path=lambda n, e: True
    )
    for p in (seven, five):
        assert setup_cmds.BEGIN not in p.read_text(encoding="utf-8")
    assert out.getvalue().count("Removed the SecFlash block") == 2


# login


class MemoryStore:
    def __init__(self) -> None:
        self.saved: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        return self.saved.get(key)

    def set(self, key: str, value: str) -> None:
        self.saved[key] = value


class Tty(io.StringIO):
    """stdin at a terminal: the token is typed (ask_secret), not read from the pipe."""

    def isatty(self) -> bool:
        return True


def _home(tmp_path: Path) -> dict[str, str]:
    return {"APPDATA": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path), "HOME": str(tmp_path)}


def test_login_saves_the_token_in_the_password_store(tmp_path: Path) -> None:
    env, store, out = _home(tmp_path), MemoryStore(), io.StringIO()
    ok = httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})
        )
    )
    code = creds.run_login(
        ["--url", URL + "/", "--token"],
        env,
        ask=lambda _: "",
        ask_secret=lambda _: TOKEN,
        store=store,
        http=ok,
        out=out,
        stdin=Tty(),
    )
    assert code == 0 and store.saved == {"token": TOKEN}
    saved = json.loads(creds.config_path(env).read_text(encoding="utf-8"))
    assert (
        saved == {"url": URL} and TOKEN not in out.getvalue() and "password store" in out.getvalue()
    )
    found = creds.resolve(env, store)
    assert found is not None and (found.url, found.token) == (URL, TOKEN)
    # The environment wins.
    other = creds.resolve(env | {"SECFLASH_TOKEN": "sfm_other"}, store)
    assert other is not None and other.token == "sfm_other"


def test_login_without_a_password_store_uses_a_private_file(tmp_path: Path) -> None:
    env, out = _home(tmp_path), io.StringIO()
    down = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503, text="x")))
    code = creds.run_login(
        ["--token"],
        env,
        ask=lambda _: URL,
        ask_secret=lambda _: TOKEN,
        store=None,
        http=down,
        out=out,
        stdin=Tty(),
    )
    assert code == 0 and "readable only by you" in out.getvalue() and TOKEN not in out.getvalue()
    path = creds.config_path(env)
    assert json.loads(path.read_text(encoding="utf-8"))["token"] == TOKEN
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    bad = creds.run_login(
        ["--token", "--url", URL],
        env,
        ask=lambda _: URL,
        ask_secret=lambda _: "not-a-token",
        store=None,
        out=io.StringIO(),
        stdin=Tty(),
    )
    assert bad == 2


def test_the_secflash_command_dispatches(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert dispatch(["setup", "nope"], {}) == 2
    assert dispatch(["hook", "nope"], {}) == 2
    assert dispatch(["safe"], {}) == 2
