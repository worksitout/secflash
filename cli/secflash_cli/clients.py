"""Each coding agent's hook format, as its own docs give it: where the shell command and the
edited files are in the JSON a hook reads on stdin, and how a hook answers (stdout, stderr and
exit code). Before a command: Claude Code PreToolUse, Cursor beforeShellExecution, Codex
PreToolUse, Gemini CLI BeforeTool, Copilot preToolUse, Devin PreToolUse. After an edit: Claude
Code PostToolUse (decision "block" with the reason), Codex, Gemini CLI, Copilot and Devin
additionalContext beside the tool result; Cursor's afterFileEdit can't answer the agent, so
its findings wait for the stop hook's followup_message (secflash_cli.edit_hook).
Codex, Gemini CLI and Devin have no "ask" answer before a command: an Ask there is a refusal
that tells the agent to ask the person.
Uses: the standard library. Used by: secflash_cli.hooks, secflash_cli.edit_hook,
tests/test_agent_plugs.py.
"""

import json
import re
from dataclasses import dataclass
from typing import Any

CLIENTS = ("claude-code", "cursor", "codex", "gemini-cli", "copilot", "devin")
ALLOW, ASK, BLOCK, WARN = "allow", "ask", "block", "warn"
# Clients whose before-command hook has no "ask" answer.
NO_ASK = {"codex", "gemini-cli", "devin"}
ASK_INSTEAD = (
    " SecFlash asks first about this install, and this agent can't ask the person from a hook: "
    "tell the person why, and leave the install to them if they agree."
)
PATCH_FILE = re.compile(r"^\*\*\* (?:Add File|Update File|Move to): (.+?)\s*$", re.MULTILINE)
PATH_KEYS = ("file_path", "path", "filePath", "target_file")


@dataclass
class Answer:
    """What a hook prints and returns."""

    out: str = ""
    err: str = ""
    code: int = 0


def _dict(value: object) -> dict[str, Any]:
    if isinstance(value, str):  # Copilot's toolArgs may come as a JSON string
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def tool_input(data: dict[str, Any]) -> dict[str, Any]:
    """The tool's arguments: tool_input (Claude Code, Codex, Gemini CLI, Devin, Copilot's
    snake_case form) or toolArgs (Copilot's camelCase form)."""
    return _dict(data.get("tool_input")) or _dict(data.get("toolArgs"))


def command_of(client: str, data: dict[str, Any]) -> str:
    if client == "cursor":
        return str(data.get("command") or "")
    return str(tool_input(data).get("command") or "")


def cwd_of(client: str, data: dict[str, Any]) -> str:
    if client == "cursor":
        roots = data.get("workspace_roots")
        if isinstance(roots, list) and roots and not data.get("cwd"):
            return str(roots[0])
    return str(data.get("cwd") or "")


def patch_paths(text: str) -> list[str]:
    """The files an apply_patch text adds, changes or moves to (not the ones it deletes)."""
    return [m.strip() for m in PATCH_FILE.findall(text)] if "*** Begin Patch" in text else []


def edited_paths(client: str, data: dict[str, Any]) -> list[str]:
    """The files the tool just wrote, as the hook input names them (absolute or relative to the
    hook's cwd)."""
    if client == "cursor":
        return [str(data["file_path"])] if data.get("file_path") else []
    args = tool_input(data)
    for key in PATH_KEYS:
        if isinstance(args.get(key), str) and args[key]:
            return [args[key]]
    for key in ("command", "patch", "input"):  # Codex and Devin apply_patch
        if isinstance(args.get(key), str):
            found = patch_paths(args[key])
            if found:
                return list(dict.fromkeys(found))
    return []


def pre_answer(client: str, decision: str, reason: str) -> Answer:
    """The before-command hook's answer. decision: allow, ask, block or warn (an allow with one
    warning line)."""
    if client in NO_ASK and decision == ASK:
        decision, reason = BLOCK, reason + ASK_INSTEAD
    if client == "cursor":
        permission = {BLOCK: "deny", ASK: "ask"}.get(decision, "allow")
        cursor: dict[str, Any] = {"permission": permission}
        if reason:
            cursor["user_message"] = cursor["agent_message"] = reason
        return Answer(json.dumps(cursor))
    if client == "copilot":
        if decision in (BLOCK, ASK):
            copilot = {
                "permissionDecision": "deny" if decision == BLOCK else "ask",
                "permissionDecisionReason": reason,
            }
            return Answer(json.dumps(copilot))
        return Answer("{}", reason if decision == WARN else "")
    if client == "gemini-cli":
        if decision == BLOCK:
            return Answer(json.dumps({"decision": "deny", "reason": reason}))
        return Answer(json.dumps({"systemMessage": reason}) if decision == WARN and reason else "")
    if client == "devin":
        if decision == BLOCK:
            return Answer(json.dumps({"decision": "block", "reason": reason}), reason, 2)
        return Answer("", reason if decision == WARN else "")
    # Claude Code and Codex: the same PreToolUse shape.
    if decision in (BLOCK, ASK):
        out: dict[str, Any] = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny" if decision == BLOCK else "ask",
                "permissionDecisionReason": reason,
            }
        }
        return Answer(json.dumps(out))
    if decision == WARN and reason:
        if client == "claude-code":
            return Answer(json.dumps({"systemMessage": reason}))
        return Answer("", reason)
    return Answer()


def post_answer(client: str, feedback: str, warning: str) -> Answer:
    """The after-edit hook's answer: feedback for the agent (it must deal with it), a warning
    line for the person; both may be empty. Cursor's afterFileEdit answers nothing (its feedback
    goes through the stop hook)."""
    if client == "claude-code":
        out: dict[str, Any] = {}
        if feedback:
            out |= {"decision": "block", "reason": feedback}
        if warning:
            out["systemMessage"] = warning
        return Answer(json.dumps(out) if out else "")
    if client == "cursor":
        return Answer("", warning)
    if client == "copilot":
        return Answer(json.dumps({"additionalContext": feedback} if feedback else {}), warning)
    if client == "gemini-cli":
        gemini: dict[str, Any] = {}
        if feedback:
            gemini["hookSpecificOutput"] = {
                "hookEventName": "AfterTool",
                "additionalContext": feedback,
            }
        if warning:
            gemini["systemMessage"] = warning
        return Answer(json.dumps(gemini) if gemini else "")
    # Codex and Devin: PostToolUse additionalContext.
    if feedback:
        context = {"hookEventName": "PostToolUse", "additionalContext": feedback}
        return Answer(json.dumps({"hookSpecificOutput": context}), warning)
    return Answer("", warning)
