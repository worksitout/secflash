"""Instructions people give their own coding agent (Claude Code, Cursor, Codex and the like), run
against their own app through SecFlash's MCP tools: the pen-test chain (steps 1 to 3, the
specialists 4a to 4f, then 5 and 6) and "check as you write", one standing rule with check_file and
check_package. Each role's text is one Markdown file in the slots of the agent instruction template
(scripts/check_prompt.py), the seven hard rules word for word in every pen-test role, a Not
your job slot, and a json hand-over whose schema is in handover_schemas.json (handover.py). Its slot
comments take filter texts (compose.py); served as is, they are taken out. A chain can carry setup
blocks: the files that make a client follow the role by itself (the secflash command's Claude Code
hooks, which check each edit themselves, or without the command a hook that only reminds Claude;
a Cursor rule, an AGENTS.md paragraph, a git pre-commit hook), built here. The prompt
library (single prompts outside the chain, library/<group>/*.md) is loaded by library.py: LIBRARY.
Uses: the .md and .py files beside it, compose, library. Used by: app.mcp_server (one MCP prompt per
role and per library prompt), app.routes.mcp_tokens (the catalogue's chains, shown on MCP, Connect),
app.agent_roles.served (the Agent prompts page), tests/test_agent_roles.py, test_agent_library.py.
"""

import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from app.agent_roles import library
from app.agent_roles.compose import strip_slots

HERE = Path(__file__).parent
# A file's own header (what it is, who uses it) is an HTML comment at the top; it is for people
# editing the file, not part of what the agent is given.
HEADER = re.compile(r"\A\s*<!--.*?-->\s*", re.DOTALL)


@dataclass(frozen=True)
class Role:
    id: str  # also the MCP prompt name
    step: str  # "1" to "6", the specialists "4a" to "4f"
    title: str
    job: str
    hands_on: str
    file: str
    prompt: str = ""  # its id in the filter texts (modules/*.md headings); "" takes none
    # A form step: the agent fills a fixed form from tool results and the person's answers. The
    # SecFlash tool that would return the form pre-filled is not built yet.
    form: bool = False


@dataclass(frozen=True)
class Setup:
    """One ready-to-use file for a client: where it goes, one line on how, and its text."""

    id: str
    client: str
    file: str
    how: str
    text: str


@dataclass(frozen=True)
class Chain:
    id: str
    label: str
    roles: tuple[Role, ...]
    intro: str
    docs_path: str
    docs_label: str
    setup: tuple[str, ...] = ()  # ids of the setup blocks (setup_blocks) this chain offers


def _spec(step: str, slug: str, title: str, job: str, prompt: str) -> Role:
    """One specialist, 4a to 4f: same hand-over, own area."""
    return Role(
        f"pentest_{step}_{slug}",
        step,
        title,
        job,
        "Candidates with what was sent and what came back, for the Verifier.",
        f"pentest/{step}-{slug}.md",
        prompt,
    )


PENTEST = Chain(
    id="pentest",
    label="Pen test chain",
    roles=(
        Role(
            "pentest_1_scope",
            "1",
            "Scope keeper",
            "Fills the scope form with you: what the test may touch, the test account that is the "
            "admin, the features SecFlash detected, how hard to push. Gets your yes first.",
            "The scope note, with the filters line every later step reads.",
            "pentest/1-scope.md",
            "scope",
            form=True,
        ),
        Role(
            "pentest_2_map",
            "2",
            "Mapper",
            "Fills the map form from SecFlash's records: entry points, sign-in, protections, open "
            "issues and a threat model you correct.",
            "The map: every entry point with what it takes, who may use it and where it was seen.",
            "pentest/2-map.md",
            "map",
            form=True,
        ),
        Role(
            "pentest_3_plan",
            "3",
            "Planner",
            "Turns the map into items you approve, each with the safest method that would show it "
            "and one specialist.",
            "The plan, with each specialist marked run or skipped.",
            "pentest/3-plan.md",
            "plan",
        ),
        _spec(
            "4a",
            "access",
            "Access control",
            "Shows whether one identity can read or change what belongs to another.",
            "access",
        ),
        _spec(
            "4b",
            "signin",
            "Sign-in and sessions",
            "Shows whether sign-in, sessions or tokens can be skipped, kept too long or forged.",
            "signin",
        ),
        _spec(
            "4c",
            "input",
            "Input and browser",
            "Shows whether outside input reaches a query, command, page or fetch.",
            "input",
        ),
        _spec(
            "4d",
            "logic",
            "Business rules and flows",
            "Shows whether a rule the app means to keep breaks when a step is skipped, repeated "
            "or changed.",
            "logic",
        ),
        _spec(
            "4e",
            "leaks",
            "What leaks",
            "Finds what the app, its files and its errors give away.",
            "leaks",
        ),
        _spec(
            "4f",
            "mobile",
            "Mobile app",
            "Reads an Android or iOS build for weak settings and stored secrets. Only for a "
            "mobile app.",
            "mobile",
        ),
        Role(
            "pentest_5_verify",
            "5",
            "Verifier",
            "Tests at most three candidates per conversation against their records and its own "
            "re-check: confirmed, unconfirmed or dropped.",
            "Each candidate's checks and verdict, and the run audit.",
            "pentest/5-verify.md",
            "verify",
        ),
        Role(
            "pentest_6_report",
            "6",
            "Reporter",
            "Fills the report form from confirmed findings only.",
            "The report, and one fix line per finding for your coding agent.",
            "pentest/6-report.md",
            "report",
            form=True,
        ),
    ),
    intro="Run the prompts in order, each in its own conversation: 1 to 3, then each specialist "
    "the plan marks run (4a to 4f), then 5 and 6. Each one ends with a hand-over block in JSON: "
    "paste it into the next prompt.",
    docs_path="/docs/pen-test-chain",
    docs_label="How to run the chain",
)

WRITE = Chain(
    id="write",
    label="Check as you write",
    roles=(
        Role(
            "write_check",
            "1",
            "Check as you write",
            "After every file it writes or changes, your agent sends the file to SecFlash, fixes "
            "what comes back and sends it again until it is clean. It checks each package before "
            "adding it.",
            "One JSON line: what was fixed, updated and left. Each problem is fixed in the same "
            "edit, or named to you.",
            "write/check.md",
        ),
    ),
    intro="Give this prompt to your coding agent once, as a standing rule, and add the file for "
    "your tool below so it follows the rule by itself.",
    docs_path="/docs/check-as-you-write",
    docs_label="How it works",
    setup=("claude_code", "claude_code_reminder", "cursor", "agents_md", "git_hook"),
)

CHAINS: tuple[Chain, ...] = (PENTEST, WRITE)
# The prompt library, by group (fix, packages, monitoring, write, compliance).
LIBRARY = library.prompts()
GROUP_LABELS = {
    "fix": "Fix a finding",
    "packages": "Packages",
    "monitoring": "Monitoring",
    "write": "Check as you write",
    "compliance": "Compliance",
}
# The context the Claude Code hook adds after each edit: plain facts, as Claude Code's hook docs
# advise (an instruction-shaped reminder can be taken for a prompt injection). No apostrophe: the
# hook's command puts it inside single quotes.
HOOK_CONTEXT = (
    "This project checks every source file it changes with the SecFlash check_file tool (path "
    "from the repo root and the whole file as saved), fixes what it finds and checks again until "
    "findings is empty, before the next step."
)
# The secflash command's hooks for Claude Code (cli/secflash_cli/setup_cmds.py HOOKS).
POST_EDIT = "secflash hook post-edit --client claude-code"
PRE_BASH = "secflash hook pre-bash --client claude-code"


@cache
def _read(name: str) -> str:
    return HEADER.sub("", (HERE / name).read_text(encoding="utf-8")).strip()


def role_text(chain: Chain, role: Role) -> str:
    """What the agent is given for one role: its file, with no header and no slot comments."""
    return f"{strip_slots(_read(role.file))}\n"


def claude_hook() -> str:
    """Claude Code's settings with the secflash command's two hooks, as `secflash setup
    claude-code` writes them (cli/secflash_cli/setup_cmds.py): after each Edit or Write it checks
    the file and hands the findings back to Claude; before each Bash or PowerShell command it
    checks the packages an install would add."""
    settings = {
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Edit|Write|MultiEdit",
                    "hooks": [{"type": "command", "command": POST_EDIT, "timeout": 35}],
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "Bash|PowerShell",
                    "hooks": [{"type": "command", "command": PRE_BASH, "timeout": 35}],
                }
            ],
        }
    }
    return json.dumps(settings, indent=2) + "\n"


def claude_reminder_hook() -> str:
    """The fallback without the secflash command: one PostToolUse hook on Edit and Write that
    only adds HOOK_CONTEXT next to the tool result (hookSpecificOutput.additionalContext, printed
    as one JSON object), so Claude calls check_file itself."""
    output = {
        "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": HOOK_CONTEXT}
    }
    command = "echo '" + json.dumps(output, separators=(",", ":")) + "'"
    settings = {
        "hooks": {
            "PostToolUse": [
                {"matcher": "Edit|Write", "hooks": [{"type": "command", "command": command}]}
            ]
        }
    }
    return json.dumps(settings, indent=2) + "\n"


def setup_blocks(chain: Chain) -> list[Setup]:
    """The chain's ready-to-use files, built from its (single) role's text."""
    if not chain.setup:
        return []
    rule = role_text(chain, chain.roles[0])
    blocks = {
        "claude_code": Setup(
            "claude_code",
            "Claude Code",
            ".claude/settings.json",
            "Install the secflash command once (with Python 3.12: pip install secflash-cli), "
            "run secflash login, then secflash setup claude-code, "
            "which adds these two hooks beside yours. Or merge this into the project's "
            ".claude/settings.json by hand. After each edit SecFlash checks the file and hands "
            "what it finds back to Claude Code; before each install it checks the packages. "
            "Other agents: secflash setup lists them.",
            claude_hook(),
        ),
        "claude_code_reminder": Setup(
            "claude_code_reminder",
            "Claude Code, without the command",
            ".claude/settings.json",
            "Paste the prompt above into CLAUDE.md, and merge this into the project's "
            ".claude/settings.json: after each edit it reminds Claude Code to call check_file.",
            claude_reminder_hook(),
        ),
        "cursor": Setup(
            "cursor",
            "Cursor",
            ".cursor/rules/secflash.mdc",
            "Save it in the repo as .cursor/rules/secflash.mdc. It applies to every chat. With "
            "the secflash command, secflash setup cursor also checks each file Cursor writes.",
            "---\ndescription: Check each file with SecFlash after editing it\nalwaysApply: true"
            f"\n---\n\n{rule}",
        ),
        "agents_md": Setup(
            "agents_md",
            "Codex and other agents",
            "AGENTS.md",
            "Add it to AGENTS.md at the repo root, for agents that read that file.",
            rule,
        ),
        "git_hook": Setup(
            "git_hook",
            "No agent",
            ".git/hooks/pre-commit",
            "Save it as .git/hooks/pre-commit and make it executable. It needs Python 3, and "
            "SECFLASH_URL and SECFLASH_TOKEN (a token that allows check_file) set in your shell.",
            (HERE / "write" / "precommit_hook.py").read_text(encoding="utf-8"),
        ),
    }
    return [blocks[i] for i in chain.setup]


def chains_out() -> list[dict[str, Any]]:
    """The chains for the dashboard's catalogue, each role with its full text, in run order, and
    the chain's setup files."""
    return [
        {
            "id": c.id,
            "label": c.label,
            "intro": c.intro,
            "docs_path": c.docs_path,
            "docs_label": c.docs_label,
            "setup": [
                {"id": b.id, "client": b.client, "file": b.file, "how": b.how, "text": b.text}
                for b in setup_blocks(c)
            ],
            "roles": [
                {
                    "id": r.id,
                    "step": r.step,
                    "title": r.title,
                    "job": r.job,
                    "hands_on": r.hands_on,
                    "text": role_text(c, r),
                }
                for r in c.roles
            ],
        }
        for c in CHAINS
    ]
