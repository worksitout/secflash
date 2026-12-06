"""Tests for the prompt library (app.agent_roles.library): every prompt has valid front matter (its
id from its group and file name, tags that are filter values of the agents page, tasks that exist
in its task index and are marked there with its id, tools that exist), passes
scripts/check_prompt.py in library mode with no high flag (35 binding lines at most, up to 5,000
words), has the seven hard rules word for word, Not your job right after Your job, and a json
hand-over example that fits its schema and names every key of it. The texts stay honest: every
snake_case name outside code, fences and examples is a real tool, parameter, check, returned field,
hand-over key or prompt; every tool call uses its tool's parameters and allowed values, and only
tools the front matter lists; no email address, key-shaped string, non-ASCII character or banned
phrase; compliance prompts never call anything compliant. The MCP server serves each one, and the
agents plan page lists each one. Needs no database.
Uses: app.agent_roles, app.mcp_server, app.mcptools (scans, danger), core.checks, scripts/
check_prompt.py, tests/test_agent_roles.py (its field sources and tool list). Used by: pytest.
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from app.agent_roles import LIBRARY, handover, library
from app.mcp_server import build_server
from app.mcptools.danger import ATTACK_CHECKS
from app.mcptools.scans import SCAN_CHECKS
from core.checks import CHECKS
from tests.test_agent_roles import (
    ARG,
    BANNED,
    CALL,
    EMAIL,
    FIELD_SOURCES,
    HANDOVER_WORDS,
    KEY_SHAPES,
    SNAKE,
    _allowed,
    _tools,
    check_prompt,
)

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "docs" / "plan"
# The agents page, its filters and its task index are internal pages; a copy of the repo without
# them skips the three tests that read them.
needs_plan = pytest.mark.skipif(not PLAN.is_dir(), reason="needs the internal agents pages")
# Alert kinds are named where the alerts are built; what get_scans returns for compare_to, a
# preview's parent_compare and a group's score basis, where those are built.
SERVICES = ROOT / "api" / "app" / "services"
LIBRARY_FIELD_SOURCES = [
    *FIELD_SOURCES,
    *(SERVICES / f for f in ("alerts.py", "report_compare.py", "preview_compare.py")),
    SERVICES / "score_basis.py",
]
IDS = [p.id for p in LIBRARY]


def _file(item: library.LibraryPrompt) -> Path:
    return library.DIR.parent / item.file


def _text(item: library.LibraryPrompt) -> str:
    return library.text(item)


def _secs(item: library.LibraryPrompt) -> dict[str, list[tuple[str, bool]]]:
    return dict(check_prompt.sections(_text(item)))


def _prose(text: str) -> str:
    """The text without fenced blocks, inline code and its Examples slot."""
    text = re.sub(r"(?ms)^## Examples\n.*?(?=^## )", "", text)
    text = re.sub(r"(?ms)^```.*?^```", "", text)
    return re.sub(r"`[^`\n]*`", " ", text)


def _task_ids() -> dict[str, dict[str, Any]]:
    """The task index as {id: row}, read from agent-tasks.js (a JSON array after the header)."""
    raw = (PLAN / "agent-tasks.js").read_text(encoding="utf-8")
    body = raw[raw.index("[") : raw.rindex("]") + 1]
    return {row["id"]: row for row in json.loads(body)}


def _known() -> set[str]:
    tools = _tools()
    quoted: set[str] = set()
    for path in LIBRARY_FIELD_SOURCES:
        quoted |= set(re.findall(r"[\"']([a-z][a-z0-9_]*)[\"']", path.read_text(encoding="utf-8")))
    params = {p for props in tools.values() for p in props}
    prompts = {p.name for p in build_server()._prompt_manager.list_prompts()}
    return set(tools) | params | set(CHECKS) | quoted | prompts | HANDOVER_WORDS


def test_the_library_has_twenty_to_sixty_prompts_with_unique_ids_from_their_files() -> None:
    assert 20 <= len(LIBRARY) <= 60
    assert len(set(IDS)) == len(IDS)
    for item in LIBRARY:
        group, name = item.file.split("/")[1:]
        assert item.group == group and group in library.GROUPS, item.id
        assert item.id == f"{group}_{name.removesuffix('.md').replace('-', '_')}", item.id
        assert item.title and item.handover in handover.schemas()["steps"], item.id
        raw = _file(item).read_text(encoding="utf-8")
        assert raw.startswith("---\n") and "<!--" in raw.split("---\n", 2)[2][:20], item.id


@needs_plan
def test_every_tag_is_a_filter_value_of_the_plan_page() -> None:
    filters = (PLAN / "agents-filters.js").read_text(encoding="utf-8")
    for values in library.TAGS.values():
        for value in values:
            assert f"id: '{value}'" in filters, value
    for item in LIBRARY:
        assert item.tags, item.id
        for tag in item.tags:
            group, _, value = tag.partition(":")
            assert value in library.TAGS.get(group, ()), (item.id, tag)
        groups = {t.split(":")[0] for t in item.tags}
        assert {"target", "push"} <= groups, item.id


@needs_plan
def test_every_task_exists_and_the_task_index_names_the_prompt() -> None:
    tasks = _task_ids()
    covered: dict[str, set[str]] = {}
    for item in LIBRARY:
        assert item.tasks, item.id
        for tid in item.tasks:
            assert tid in tasks, (item.id, tid)
            covered.setdefault(tid, set()).add(item.id)
    for tid, row in tasks.items():
        listed = set(row.get("prompts", []))
        assert listed == covered.get(tid, set()), tid


def test_every_tool_the_texts_call_is_real_and_listed_in_needs() -> None:
    tools = _tools()
    for item in LIBRARY:
        assert set(item.needs) <= set(tools), (item.id, set(item.needs) - set(tools))
        text = _text(item)
        called = {name for name, _ in CALL.findall(text) if name in tools}
        assert called <= set(item.needs), (item.id, called - set(item.needs))
        for need in item.needs:
            assert re.search(rf"\b{need}\b", text), (item.id, need)


@pytest.mark.parametrize("item", LIBRARY, ids=IDS)
def test_every_prompt_passes_check_prompt_in_library_mode(item: library.LibraryPrompt) -> None:
    text = check_prompt.load(_file(item), item.handover)
    report, flags = check_prompt.check(text, item.handover, check_prompt.read_rules(None)[0], True)
    assert not [m for sev, m in flags if sev == "high"], (item.id, flags)
    binding = int(report[0].split()[2])
    assert binding <= check_prompt.CAP, item.id
    assert 800 <= len(text.split()) <= check_prompt.LIBRARY_WORDS, item.id


@pytest.mark.parametrize("item", LIBRARY, ids=IDS)
def test_the_hard_rules_are_word_for_word_and_not_your_job_follows_your_job(
    item: library.LibraryPrompt,
) -> None:
    secs = _secs(item)
    rules = [
        m.group(2).strip()
        for line, fenced in secs["Hard rules"]
        if not fenced
        for m in [check_prompt.NUMBERED.match(line.strip())]
        if m
    ]
    assert rules == check_prompt.HARD_RULES, item.id
    names = [n for n, _ in check_prompt.sections(_text(item)) if n]
    assert names[names.index("Your job") + 1] == "Not your job", item.id
    dont = [line for line, _ in secs["Not your job"] if check_prompt.LIST_LINE.match(line)]
    assert 2 <= len(dont) <= 5 and all(line.startswith("- Do not ") for line in dont), item.id


@pytest.mark.parametrize("item", LIBRARY, ids=IDS)
def test_the_hand_over_example_fits_its_schema_and_names_every_key(
    item: library.LibraryPrompt,
) -> None:
    (block,) = handover.blocks("\n".join(line for line, _ in _secs(item)["Hand-over"]))
    value = json.loads(block)
    assert handover.check(item.handover, value) == [], item.id
    assert value["step"] == item.handover
    if "prompt" in value:
        assert value["prompt"] == item.id
    keys = {
        p.replace("[]", "").split(".")[-1]
        for p in handover.keys(handover.step(item.handover)["schema"])
    }
    text = _text(item)
    missing = sorted(k for k in keys if not re.search(rf"\b{k}\b", text))
    assert not missing, (item.id, missing)


def test_every_name_in_the_prose_is_a_real_tool_parameter_check_field_or_key() -> None:
    known = _known()
    for item in LIBRARY:
        unknown = sorted(set(SNAKE.findall(_prose(_text(item)))) - known)
        assert not unknown, (item.id, unknown)


def test_every_tool_call_uses_real_parameters_and_values() -> None:
    tools = _tools()
    calls = 0
    for item in LIBRARY:
        for name, inside in CALL.findall(_text(item)):
            if name not in tools:
                continue
            calls += 1
            props = tools[name]
            for arg, value in ARG.findall(inside):
                assert arg in props, (item.id, name, arg)
                if not value.startswith(('"', "[")):
                    continue
                single = json.loads(value) if value.startswith('"') else None
                picked = [single] if isinstance(single, str) else re.findall(r'"([^"]*)"', value)
                if name == "run_scan" and arg == "checks":
                    assert set(picked) <= set(SCAN_CHECKS), (item.id, picked)
                elif name == "run_attack_check" and arg == "check":
                    assert set(picked) <= set(ATTACK_CHECKS), (item.id, picked)
                elif (allowed := _allowed(props[arg])) is not None:
                    assert set(picked) <= allowed, (item.id, name, arg, picked)
    assert calls >= 3 * len(LIBRARY)


@pytest.mark.parametrize("item", LIBRARY, ids=IDS)
def test_texts_hold_no_email_no_key_no_banned_phrase(item: library.LibraryPrompt) -> None:
    text = _text(item)
    assert not EMAIL.search(text), item.id
    for shape in KEY_SHAPES[:-1]:
        assert not shape.search(text), (item.id, shape.pattern)
    # The last shape, any long run, also matches header names and paths such as
    # Content-Security-Policy-Report-Only: here it counts when one piece between / _ - is over 20
    # characters, or is 12 or more with both letters and digits, as keys are.
    for run in KEY_SHAPES[-1].findall(text):
        for piece in re.split(r"[/_-]", run):
            mixed = re.search(r"\d", piece) and re.search(r"[A-Za-z]", piece)
            assert len(piece) <= 20 and not (mixed and len(piece) >= 12), (item.id, run)
    assert all(ord(c) < 128 for c in text), item.id
    prose = re.sub(r"`[^`\n]*`", " ", re.sub(r"(?ms)^```.*?^```", "", text))
    for phrase in BANNED:
        assert phrase not in prose, (item.id, phrase)
    if item.group == "compliance":
        assert not re.search(r"\bcompliant\b|\bcertif(?:y|ies|ied)\b", text, re.I), item.id


def test_the_mcp_server_serves_every_library_prompt_with_its_text() -> None:
    prompts = {p.name: p for p in build_server()._prompt_manager.list_prompts()}
    for item in LIBRARY:
        prompt = prompts[item.id]
        served = prompt.fn()
        assert isinstance(served, str) and served == _text(item)
        assert prompt.title and prompt.title.startswith("Library, ") and item.title in prompt.title
        assert "<!--" not in served and not served.startswith("---")


@needs_plan
def test_the_agents_plan_page_lists_every_library_prompt() -> None:
    page = (PLAN / "agents.html").read_text(encoding="utf-8")
    for item in LIBRARY:
        assert f"'{item.id}'" in page, item.id


def test_library_mode_keeps_the_caps_and_checks_of_chain_mode() -> None:
    item = LIBRARY[0]
    text = check_prompt.load(_file(item), item.handover)
    rules = check_prompt.read_rules(None)[0]
    padded = text.replace("## Reference\n", "## Reference\n" + "word " * 4000 + "\n", 1)
    flags = check_prompt.check(padded, item.handover, rules, True)[1]
    assert any("over 5,000" in m for sev, m in flags)
    extra = "\n".join(f"- Rule {i}." for i in range(10))
    crowded = text.replace("## Input\n", f"## Input\n{extra}\n", 1)
    flags = check_prompt.check(crowded, item.handover, rules, True)[1]
    assert any("binding instructions, over 35" in m for sev, m in flags)
    changed = text.replace("Never invent a request", "Never make up a request", 1)
    flags = check_prompt.check(changed, item.handover, rules, True)[1]
    assert any("hard rules differ" in m for sev, m in flags)
    # Chain mode refuses the Reference slot a library prompt may have.
    assert any("Reference slot" in m for sev, m in check_prompt.check(text, "fix", rules)[1])
