"""Tests for the agent plugs of the secflash CLI, against a fake SecFlash (httpx MockTransport; no
network, no database): the after-edit hook for every supported client by piping its JSON
(findings, clean, skipped files, unreachable, strict, the 30 a minute refusal, a package list
compared with the last commit), Cursor's stop hook carrying the findings back, the before-command
hook in the new clients' formats, and `secflash setup` for every client (other keys kept, run
twice changes nothing, --remove gives the file back) and with no name (the list).
Uses: httpx, secflash_cli, tests.cli_fakes. Used by: pytest.
"""

import io
import json
from pathlib import Path
from typing import Any

import pytest

from secflash_cli import clients, edit_hook, hooks, manifests, setup_cmds
from tests.cli_fakes import ENV, MADE_UP, NEW, TOKEN, FakeSecFlash

SQL = {
    "line": 3,
    "code": "SF-SEC-704",
    "severity": "critical",
    "what": "SQL built from request data.",
    "fix": "Use a parameterised query.",
}
KEY = {
    "line": 1,
    "code": "SF-SEC-101",
    "severity": "high",
    "what": "A Stripe key sk_l****abcd is in the code.",
    "fix": "Move it to an environment variable.",
}


@pytest.fixture(autouse=True)
def _no_git(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No subprocess: no repo root (paths are read from the hook's folder), no last commit."""
    monkeypatch.setattr(edit_hook, "repo_root", lambda folder: None)
    monkeypatch.setattr(manifests, "git_head_file", lambda folder, name: None)


def run(
    event: str,
    client: str,
    data: dict[str, Any],
    fake: FakeSecFlash,
    env: dict[str, str] | None = None,
) -> tuple[str, str, int]:
    out, err = io.StringIO(), io.StringIO()
    code = hooks.run_hook(
        [event, "--client", client],
        ENV if env is None else env,
        stdin=io.StringIO(json.dumps(data)),
        out=out,
        err=err,
        http=fake.http(),
    )
    return out.getvalue().strip(), err.getvalue().strip(), code


def edit_input(client: str, root: Path, rel: str) -> dict[str, Any]:
    """The after-edit JSON each client sends for one written file."""
    full = str(root / rel)
    if client == "claude-code":
        return {
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": full, "content": "x"},
            "cwd": str(root),
        }
    if client == "cursor":
        return {
            "hook_event_name": "afterFileEdit",
            "conversation_id": "conv-1",
            "workspace_roots": [str(root)],
            "file_path": full,
            "edits": [{"old_string": "a", "new_string": "b"}],
        }
    if client == "codex":
        patch = f"*** Begin Patch\n*** Update File: {rel}\n@@\n-a\n+b\n*** End Patch\n"
        return {
            "hook_event_name": "PostToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch},
            "cwd": str(root),
        }
    if client == "gemini-cli":
        return {
            "hook_event_name": "AfterTool",
            "tool_name": "write_file",
            "tool_input": {"file_path": full, "content": "x"},
            "cwd": str(root),
        }
    if client == "copilot":
        return {"toolName": "edit", "toolArgs": json.dumps({"path": full}), "cwd": str(root)}
    return {"tool_name": "edit", "tool_input": {"file_path": full}, "cwd": str(root)}  # devin


def feedback_of(client: str, out: str) -> str:
    """The text the agent gets back, read from each client's own answer."""
    doc = json.loads(out)
    if client == "claude-code":
        assert doc["decision"] == "block"
        return str(doc["reason"])
    if client == "copilot":
        return str(doc["additionalContext"])
    return str(doc["hookSpecificOutput"]["additionalContext"])


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


HOOKED = ["claude-code", "codex", "gemini-cli", "copilot", "devin"]


@pytest.mark.parametrize("client", HOOKED)
def test_findings_go_back_to_the_agent(client: str, tmp_path: Path) -> None:
    write(tmp_path, "src/db.py", "q = f\"select * from t where id={request.args['id']}\"\n")
    fake = FakeSecFlash()
    fake.findings = {"src/db.py": [SQL, KEY]}
    out, err, code = run("post-edit", client, edit_input(client, tmp_path, "src/db.py"), fake)
    assert code == 0 and err == ""
    text = feedback_of(client, out)
    assert "src/db.py" in text and "line 3, SF-SEC-704, critical" in text
    assert "Fix: Use a parameterised query." in text and "sk_l****abcd" in text
    assert "checks the file again on the next save" in text
    (sent,) = fake.files
    assert sent["path"] == "src/db.py" and sent["content"].startswith("q = f")
    assert TOKEN not in out


@pytest.mark.parametrize("client", HOOKED)
def test_a_clean_file_says_nothing(client: str, tmp_path: Path) -> None:
    write(tmp_path, "app.ts", "export const x = 1\n")
    fake = FakeSecFlash()
    out, err, code = run("post-edit", client, edit_input(client, tmp_path, "app.ts"), fake)
    assert code == 0 and err == "" and len(fake.files) == 1
    assert out in ("", "{}")


def test_the_app_id_is_sent_when_set(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "x = 1\n")
    fake = FakeSecFlash()
    env = ENV | {"SECFLASH_APP_ID": "7"}
    run("post-edit", "claude-code", edit_input("claude-code", tmp_path, "a.py"), fake, env)
    assert fake.files[0]["app_id"] == 7


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        ("README.md", "# not code\n"),
        ("node_modules/x/index.js", "x\n"),
        ("dist/app.js", "x\n"),
        ("public/lib.min.js", "x\n"),
        ("logo.py", "a\0b"),
        ("big.js", "x" * 600_000),
    ],
    ids=["not-code", "node_modules", "dist", "minified", "binary", "too-big"],
)
def test_files_the_check_does_not_read_are_skipped(rel: str, text: str, tmp_path: Path) -> None:
    write(tmp_path, rel, text)
    fake = FakeSecFlash()
    out, _, _ = run("post-edit", "claude-code", edit_input("claude-code", tmp_path, rel), fake)
    assert out == "" and fake.files == []


def test_a_missing_file_or_other_tool_is_ignored(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    data = edit_input("claude-code", tmp_path, "gone.py")
    assert run("post-edit", "claude-code", data, fake)[0] == ""
    other = {"tool_name": "Read", "tool_input": {}, "cwd": str(tmp_path)}
    assert run("post-edit", "claude-code", other, fake)[0] == "" and fake.files == []


def test_unreachable_warns_and_strict_tells_the_agent(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "x = 1\n")
    fake = FakeSecFlash()
    fake.status = 502
    data = edit_input("claude-code", tmp_path, "a.py")
    out, _, code = run("post-edit", "claude-code", data, fake)
    doc = json.loads(out)
    assert code == 0 and set(doc) == {"systemMessage"} and "a.py was not checked" in out
    out, _, _ = run("post-edit", "claude-code", data, fake, ENV | {"SECFLASH_STRICT": "1"})
    assert "SECFLASH_STRICT is set" in json.loads(out)["reason"]
    # Gemini CLI: the warning goes to the person.
    out, _, _ = run("post-edit", "gemini-cli", edit_input("gemini-cli", tmp_path, "a.py"), fake)
    assert set(json.loads(out)) == {"systemMessage"}
    # Codex: one line on stderr, nothing for the agent.
    out, err, _ = run("post-edit", "codex", edit_input("codex", tmp_path, "a.py"), fake)
    assert out == "" and "was not checked" in err and TOKEN not in err


def test_not_logged_in_warns(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "x = 1\n")
    env = {"APPDATA": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path), "HOME": str(tmp_path)}
    out, _, _ = run(
        "post-edit", "claude-code", edit_input("claude-code", tmp_path, "a.py"), FakeSecFlash(), env
    )
    assert "secflash login" in json.loads(out)["systemMessage"]


def test_the_rate_limit_is_one_line_and_never_blocks(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "x = 1\n")
    fake = FakeSecFlash()
    fake.file_error = "This token checked files 30 times in the last minute. Wait a moment."
    strict = ENV | {"SECFLASH_STRICT": "1"}
    out, _, _ = run(
        "post-edit", "claude-code", edit_input("claude-code", tmp_path, "a.py"), fake, strict
    )
    doc = json.loads(out)
    assert set(doc) == {"systemMessage"} and "30 files a minute" in doc["systemMessage"]


def test_a_package_list_checks_only_new_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = {"dependencies": {"react": "18.3.1"}}
    write(tmp_path, "package.json", json.dumps({"dependencies": {"react": "18.3.1", "reakt": "1"}}))
    monkeypatch.setattr(manifests, "git_head_file", lambda f, n: json.dumps(before))
    fake = FakeSecFlash({"reakt": MADE_UP})
    out, _, _ = run(
        "post-edit", "claude-code", edit_input("claude-code", tmp_path, "package.json"), fake
    )
    reason = json.loads(out)["reason"]
    assert "reakt: This package does not exist" in reason and "real package name" in reason
    assert fake.calls == [{"ecosystem": "npm", "packages": [{"name": "reakt"}]}]
    assert fake.files == []  # package.json isn't sent to check_file


def test_requirements_and_pyproject_compare_with_the_last_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    heads = {
        "requirements-dev.txt": "requests==2.32.3\n# tools\npytest>=8\n",
        "pyproject.toml": '[project]\nname = "x"\ndependencies = ["httpx>=0.27"]\n',
    }
    monkeypatch.setattr(manifests, "git_head_file", lambda f, n: heads[n])
    write(tmp_path, "requirements-dev.txt", "requests==2.32.3\npytest>=8\nfresh-thing==0.0.1\n")
    write(
        tmp_path,
        "pyproject.toml",
        '[project]\nname = "x"\ndependencies = ["httpx>=0.27", "fresh-thing"]\n'
        '[dependency-groups]\ndev = ["ruff==0.8.0"]\n'
        '[tool.poetry.dependencies]\npython = "^3.12"\nlocal = { path = "../local" }\n',
    )
    fake = FakeSecFlash({"fresh-thing": NEW})
    out, _, _ = run(
        "post-edit", "codex", edit_input("codex", tmp_path, "requirements-dev.txt"), fake
    )
    text = feedback_of("codex", out)
    assert "fresh-thing" in text and "Ask the person" in text
    assert fake.calls[-1]["packages"] == [{"name": "fresh-thing", "version": "0.0.1"}]
    found = manifests.changed_packages(tmp_path / "pyproject.toml")
    assert found is not None
    assert [(p.name, p.version) for p in found.packages] == [
        ("fresh-thing", None),
        ("ruff", "0.8.0"),
    ]
    assert found.skipped == ["local (not from the registry)"]


def test_a_package_list_without_git_checks_nothing(tmp_path: Path) -> None:
    write(tmp_path, "requirements.txt", "reakt\n")
    fake = FakeSecFlash({"reakt": MADE_UP})
    out, _, _ = run(
        "post-edit", "claude-code", edit_input("claude-code", tmp_path, "requirements.txt"), fake
    )
    assert out == "" and fake.calls == []


def test_cursor_findings_wait_for_the_stop_hook(tmp_path: Path) -> None:
    env = ENV | {"SECFLASH_STATE_DIR": str(tmp_path / "state")}
    write(tmp_path, "src/db.py", "x\n")
    fake = FakeSecFlash()
    fake.findings = {"src/db.py": [SQL]}
    data = edit_input("cursor", tmp_path, "src/db.py")
    out, err, _ = run("post-edit", "cursor", data, fake, env)
    assert out == "" and err == ""
    stop = {"hook_event_name": "stop", "conversation_id": "conv-1", "status": "completed"}
    # Another conversation gets nothing.
    assert run("stop", "cursor", stop | {"conversation_id": "other"}, fake, env)[0] == "{}"
    # Stopped by the person: nothing sent, the findings keep.
    assert run("stop", "cursor", stop | {"status": "aborted"}, fake, env)[0] == "{}"
    message = json.loads(run("stop", "cursor", stop, fake, env)[0])["followup_message"]
    assert "line 3, SF-SEC-704" in message and "src/db.py" in message
    # Sent once.
    assert run("stop", "cursor", stop, fake, env)[0] == "{}"
    # Fixed before the agent stopped: nothing to send.
    run("post-edit", "cursor", data, fake, env)
    fake.findings = {}
    run("post-edit", "cursor", data, fake, env)
    assert run("stop", "cursor", stop, fake, env)[0] == "{}"


def test_the_codex_patch_names_every_written_file() -> None:
    patch = (
        "*** Begin Patch\n*** Add File: a.py\n+x\n*** Update File: b.py\n*** Move to: c.py\n"
        "@@\n-a\n+b\n*** Delete File: d.py\n*** End Patch"
    )
    data = {"tool_name": "apply_patch", "tool_input": {"command": patch}}
    assert clients.edited_paths("codex", data) == ["a.py", "b.py", "c.py"]
    assert clients.edited_paths("codex", {"tool_input": {"command": "ls"}}) == []


# Before a command, in the new clients' formats.


def pre(client: str, command: str) -> dict[str, Any]:
    if client == "copilot":
        return {"toolName": "bash", "toolArgs": {"command": command}, "cwd": "."}
    return {"tool_name": "x", "tool_input": {"command": command}, "cwd": "."}


def test_before_command_answers_per_client() -> None:
    fake = FakeSecFlash({"reakt": MADE_UP, "fresh-thing": NEW})
    out, _, code = run("pre-bash", "codex", pre("codex", "npm i reakt"), fake)
    hso = json.loads(out)["hookSpecificOutput"]
    assert code == 0 and hso["permissionDecision"] == "deny"
    # No "ask" in Codex, Gemini CLI or Devin: refused, telling the agent to ask the person.
    out, _, _ = run("pre-bash", "codex", pre("codex", "npm i fresh-thing"), fake)
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "tell the person why" in reason
    out, _, _ = run("pre-bash", "gemini-cli", pre("gemini-cli", "npm i reakt"), fake)
    assert json.loads(out)["decision"] == "deny" and "looks made up" in json.loads(out)["reason"]
    out, err, code = run("pre-bash", "devin", pre("devin", "npm i reakt"), fake)
    assert code == 2 and json.loads(out)["decision"] == "block" and "looks made up" in err
    out, _, _ = run("pre-bash", "copilot", pre("copilot", "npm i fresh-thing"), fake)
    assert json.loads(out)["permissionDecision"] == "ask"
    out, _, _ = run("pre-bash", "copilot", pre("copilot", "npm i reakt"), fake)
    assert json.loads(out)["permissionDecision"] == "deny"
    # Nothing to say.
    assert run("pre-bash", "codex", pre("codex", "npm i react"), fake)[:2] == ("", "")
    assert run("pre-bash", "copilot", pre("copilot", "git status"), fake)[0] == "{}"
    assert run("pre-bash", "devin", pre("devin", "npm i react"), fake)[2] == 0


def test_wrong_usage_is_refused() -> None:
    fake = FakeSecFlash()
    assert run("post-edit", "vim", {}, fake)[2] == 2
    assert run("stop", "claude-code", {}, fake)[2] == 2


# secflash setup, for every client.

FILES = {
    "claude-code": ".claude/settings.json",
    "cursor": ".cursor/hooks.json",
    "codex": ".codex/hooks.json",
    "gemini-cli": ".gemini/settings.json",
    "copilot": ".github/hooks/secflash.json",
    "devin": ".devin/hooks.v1.json",
}


def existing(client: str) -> dict[str, Any]:
    """A hooks file with the person's own hook and another key in it."""
    if client in ("cursor", "copilot"):
        return {"version": 1, "hooks": {"stop": [{"command": "./notify.sh"}]}, "keep": True}
    group = {"matcher": "x", "hooks": [{"type": "command", "command": "./mine.sh"}]}
    if client == "devin":
        return {"PreToolUse": [group]}
    return {"hooks": {"PreToolUse": [group]}, "model": "keep-me"}


def commands(client: str, doc: dict[str, Any]) -> list[str]:
    events = doc if client == "devin" else doc.get("hooks", {})
    out: list[str] = []
    for entries in events.values():
        for e in entries:
            out += [h["command"] for h in e.get("hooks", [e])]
    return out


@pytest.mark.parametrize("client", list(FILES))
def test_setup_merges_keeps_and_removes(client: str, tmp_path: Path) -> None:
    path = tmp_path / FILES[client]
    path.parent.mkdir(parents=True)
    mine = existing(client)
    path.write_text(json.dumps(mine), encoding="utf-8")
    out = io.StringIO()
    assert setup_cmds.setup_agent(client, [], out, cwd=tmp_path, home=tmp_path / "h") == 0
    doc = json.loads(path.read_text(encoding="utf-8"))
    ours = [c for c in commands(client, doc) if c.startswith("secflash hook ")]
    assert f"secflash hook pre-bash --client {client}" in ours
    assert f"secflash hook post-edit --client {client}" in ours
    assert [c for c in commands(client, doc) if not c.startswith("secflash")] == commands(
        client, mine
    )
    for key in mine:
        if key not in ("hooks", "PreToolUse"):
            assert doc[key] == mine[key]
    assert "Added to" in out.getvalue() and "post-edit" in out.getvalue()
    # Twice changes nothing.
    again = io.StringIO()
    setup_cmds.setup_agent(client, [], again, cwd=tmp_path, home=tmp_path / "h")
    assert json.loads(path.read_text(encoding="utf-8")) == doc
    assert "nothing to add" in again.getvalue()
    # --remove gives back what was there.
    setup_cmds.setup_agent(client, ["--remove"], io.StringIO(), cwd=tmp_path, home=tmp_path / "h")
    assert json.loads(path.read_text(encoding="utf-8")) == mine


def test_setup_writes_each_clients_own_fields(tmp_path: Path) -> None:
    for client in FILES:
        setup_cmds.setup_agent(client, [], io.StringIO(), cwd=tmp_path, home=tmp_path / "h")
    gemini = json.loads((tmp_path / FILES["gemini-cli"]).read_text(encoding="utf-8"))
    (after,) = gemini["hooks"]["AfterTool"]
    assert after["matcher"] == "^(write_file|replace)$"
    assert after["hooks"][0]["timeout"] == 35_000 and after["hooks"][0]["name"]
    copilot = json.loads((tmp_path / FILES["copilot"]).read_text(encoding="utf-8"))
    assert copilot["version"] == 1 and copilot["hooks"]["postToolUse"][0]["timeoutSec"] == 35
    cursor = json.loads((tmp_path / FILES["cursor"]).read_text(encoding="utf-8"))
    assert cursor["hooks"]["stop"] == [
        {"command": "secflash hook stop --client cursor", "timeout": 35}
    ]
    assert cursor["hooks"]["afterFileEdit"][0]["timeout"] == 35
    devin = json.loads((tmp_path / FILES["devin"]).read_text(encoding="utf-8"))
    assert "hooks" not in devin and devin["PostToolUse"][0]["matcher"]
    assert devin["PostToolUse"][0]["hooks"][0]["timeout"] == 35  # docs: seconds
    codex = json.loads((tmp_path / FILES["codex"]).read_text(encoding="utf-8"))
    assert codex["hooks"]["PostToolUse"][0]["matcher"] == "^apply_patch$"


def test_setup_user_files_and_their_limits(tmp_path: Path) -> None:
    home = tmp_path / "home"
    out = io.StringIO()
    assert setup_cmds.setup_agent("codex", ["--user"], out, cwd=tmp_path, home=home) == 0
    assert (home / ".codex" / "hooks.json").exists() and "/hooks" in out.getvalue()
    refused = io.StringIO()
    assert setup_cmds.setup_agent("devin", ["--user"], refused, cwd=tmp_path, home=home) == 2
    assert "without --user" in refused.getvalue()


def test_setup_lists_the_clients_and_the_rule_only_ones() -> None:
    out = io.StringIO()
    assert setup_cmds.run_setup([], {}, out) == 0
    text = out.getvalue()
    for client in [*FILES, "cline", "windsurf"]:
        assert client in text
    one = io.StringIO()
    assert setup_cmds.run_setup(["cline"], {}, one) == 0 and ".clinerules" in one.getvalue()


def test_setup_adds_a_timeout_to_older_cursor_and_devin_hooks(tmp_path: Path) -> None:
    """Hook files written before the timeout was set get it added, nothing else changed."""
    for client, flat in (("cursor", True), ("devin", False)):
        setup_cmds.setup_agent(client, [], io.StringIO(), cwd=tmp_path, home=tmp_path / "h")
        path = tmp_path / FILES[client]
        doc = json.loads(path.read_text(encoding="utf-8"))
        top = doc["hooks"] if client == "cursor" else doc
        for entries in top.values():
            for e in entries:
                for x in [e] if flat else e["hooks"]:
                    del x["timeout"]
        path.write_text(json.dumps(doc), encoding="utf-8")
        setup_cmds.setup_agent(client, [], io.StringIO(), cwd=tmp_path, home=tmp_path / "h")
        fixed = json.loads(path.read_text(encoding="utf-8"))
        top = fixed["hooks"] if client == "cursor" else fixed
        for entries in top.values():
            for e in entries:
                assert all(x["timeout"] == 35 for x in ([e] if flat else e["hooks"]))
        again = io.StringIO()
        setup_cmds.setup_agent(client, [], again, cwd=tmp_path, home=tmp_path / "h")
        assert "nothing to add" in again.getvalue()
