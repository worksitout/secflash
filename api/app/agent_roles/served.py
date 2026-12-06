"""Every agent prompt this install serves over MCP, for the dashboard's Agent prompts page: the
pen-test chain's 11 steps, check as you write and the prompt library, each with its group, step,
one-line job, whether it needs SecFlash, filter tags, tasks (titled from tasks_index.json), the
SecFlash tools it names, its hand-over example and its text exactly as app.mcp_server serves it,
by the same MCP prompt name.
Uses: app.agent_roles (CHAINS, LIBRARY, role_text), compose, handover, library, tasks_index.json
(written by scripts/library_mockup_data.py), app.services.mcp_permissions (the tool names).
Used by: app.routes.agent_prompts, scripts/library_mockup_data.py (chain_tags), tests.
"""

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

from app import agent_roles
from app.agent_roles import compose, handover, library
from app.services import mcp_permissions as perms

INDEX = Path(__file__).parent / "tasks_index.json"
# The page's groups, in its order (the agreed prompt library design).
GROUPS: tuple[tuple[str, str], ...] = (
    ("pentest", "Pen-test chain"),
    ("fix", "Fix"),
    ("packages", "Packages"),
    ("monitoring", "Monitoring"),
    ("write", "Check as you write"),
    ("compliance", "Compliance"),
)
# Module groups to library tag groups; access and push modules do not tag a chain step (a step
# works with any access), the shared chain block tags nothing.
TAG_GROUP = {"feature": "features", "stack": "stack", "compliance": "compliance"}
# The check-as-you-write role has no front matter: its tags.
WRITE_CHECK_TAGS = (
    "target:code",
    "target:web",
    "target:api",
    "target:mobile",
    "access:source",
    "push:look",
)
# A json hand-over sits under this heading in every prompt.
HANDOVER_HEADING = "Hand-over"


def chain_tags(prompt: str, skips: list[str] | tuple[str, ...]) -> list[str]:
    """A pen-test step's tags: the targets it runs for, any access, look only, and the feature,
    stack and compliance values whose filter texts it takes (compose's prompt id)."""
    tags = [f"target:{t}" for t in library.TAGS["target"] if t not in skips]
    seen: list[str] = []
    for m in compose.modules():
        group = TAG_GROUP.get(m.group)
        if group and prompt in m.lines:
            seen += [f"{group}:{v}" for v in m.values if f"{group}:{v}" not in seen]
    order = {f"{g}:{v}": i for i, (g, vs) in enumerate(library.TAGS.items()) for v in vs}
    return tags + ["access:none", "push:look"] + sorted(seen, key=lambda t: order.get(t, 999))


@cache
def _index() -> dict[str, Any]:
    if not INDEX.is_file():
        return {"tasks": {}, "chain_tasks": {}, "target_skips": {}}
    data: dict[str, Any] = json.loads(INDEX.read_text(encoding="utf-8"))
    return data


@cache
def _tool_names() -> tuple[str, ...]:
    names = set(perms.TOOLS) | set(perms.DANGER_TOOLS)
    for p in agent_roles.LIBRARY:
        names |= set(p.needs)
    return tuple(sorted(names))


def _named_tools(text: str) -> list[str]:
    return [t for t in _tool_names() if re.search(rf"\b{t}\b", text)]


def handover_example(text: str) -> str:
    """The first json block under the prompt's Hand-over heading; "" when there is none."""
    lines: list[str] = []
    inside, fenced = False, False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("## "):
            inside = line[3:].strip() == HANDOVER_HEADING
            continue
        if inside:
            lines.append(line)
    found = handover.blocks("\n".join(lines))
    return found[0].strip() if found else ""


def first_sentence(text: str) -> str:
    """A library prompt's job in one line: the first sentence of its first paragraph, without a
    leading "...finding...: " lead-in."""
    para: list[str] = []
    for line in text.splitlines():
        if line.startswith("#") or (not line.strip() and not para):
            continue
        if not line.strip():
            break
        para.append(line.strip())
    flat = " ".join(para)
    m = re.match(r"^(.+?[.!?])(\s|$)", flat)
    job = m.group(1) if m else flat
    colon = job.find(": ")
    if colon > 0 and "finding" in job[:colon]:
        job = job[colon + 2 : colon + 3].upper() + job[colon + 3 :]
    return job


def needs_secflash(prompt_id: str, pentest: bool) -> bool:
    """Whether the prompt only works with SecFlash: every pen-test step, and the library prompts in
    library.NEEDS_SECFLASH. The rest work on their own."""
    return pentest or prompt_id in library.NEEDS_SECFLASH


def _tasks(ids: list[str] | tuple[str, ...]) -> list[dict[str, str]]:
    titles: dict[str, str] = _index()["tasks"]
    return [{"id": t, "title": titles.get(t, t)} for t in ids]


def _chain_prompt(chain: agent_roles.Chain, role: agent_roles.Role) -> dict[str, Any]:
    text = agent_roles.role_text(chain, role)
    pentest = chain is agent_roles.PENTEST
    skips = _index()["target_skips"].get(role.id, [])
    return {
        "id": role.id,
        "title": role.title if pentest else "Check as you write, any stack",
        "group": "pentest" if pentest else "write",
        "step": role.step if pentest else None,
        "job": role.job,
        "hands_on": role.hands_on,
        "needs_secflash": needs_secflash(role.id, pentest),
        "tags": chain_tags(role.prompt, skips) if pentest else list(WRITE_CHECK_TAGS),
        "tasks": _tasks(_index()["chain_tasks"].get(role.id, [])),
        "needs": _named_tools(text),
        "handover_example": handover_example(text),
        # The files the setup blocks write, each once (two Claude Code blocks share one file).
        "setup": list(dict.fromkeys(b.file for b in agent_roles.setup_blocks(chain))),
        "file": f"api/app/agent_roles/{role.file}",
        "text": text,
    }


def _library_prompt(item: library.LibraryPrompt) -> dict[str, Any]:
    text = library.text(item)
    return {
        "id": item.id,
        "title": item.title,
        "group": item.group,
        "step": None,
        "job": first_sentence(text),
        "hands_on": "",
        "needs_secflash": needs_secflash(item.id, False),
        "tags": list(item.tags),
        "tasks": _tasks(item.tasks),
        "needs": list(item.needs),
        "handover_example": handover_example(text),
        "setup": [],
        "file": f"api/app/agent_roles/{item.file}",
        "text": text,
    }


def prompts_out() -> dict[str, Any]:
    """The page's groups and every served prompt, by group in GROUPS order, then in the order the
    MCP server lists them."""
    found = [_chain_prompt(c, r) for c in agent_roles.CHAINS for r in c.roles]
    found += [_library_prompt(p) for p in agent_roles.LIBRARY]
    at = {g: i for i, (g, _) in enumerate(GROUPS)}
    found.sort(key=lambda p: at[p["group"]])  # stable: keeps the MCP order inside a group
    return {"groups": [{"id": g, "label": label} for g, label in GROUPS], "prompts": found}
