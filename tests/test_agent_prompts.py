"""Tests for the Agent prompts page's endpoint (GET /api/agent-prompts, app.agent_roles.served): it
lists every prompt the MCP server serves for people's own agents (all but fix_findings, which takes
an app id), each by its MCP prompt name with the very text the server returns, in the page's group
order, with task titles, tools and a hand-over example, and whether it needs SecFlash (the
pen-test chain and four monitoring prompts); tasks_index.json matches what
scripts/library_mockup_data.py writes from the plan pages; and the route needs a signed-in person.
The first four need no database; the route tests do.
Uses: app.agent_roles (served), app.mcp_server, scripts/library_mockup_data.py (loaded by path),
tests.helpers. Used by: pytest.
"""

import importlib.util
import json
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.agent_roles import library, served
from app.mcp_server import build_server
from tests.helpers import client, invite_user, setup_admin

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "docs" / "plan"
needs_plan = pytest.mark.skipif(not PLAN.is_dir(), reason="needs the internal agents pages")


def _served_prompts() -> dict[str, str]:
    """Every MCP prompt with no arguments, by name, with the text the server returns."""
    return {
        p.name: p.fn()
        for p in build_server()._prompt_manager.list_prompts()
        if not p.arguments and p.name != "fix_findings"
    }


def test_every_served_prompt_is_listed_with_the_same_text() -> None:
    out = served.prompts_out()
    mcp = _served_prompts()
    by_id = {p["id"]: p for p in out["prompts"]}
    assert set(by_id) == set(mcp)
    assert len(by_id) == len(out["prompts"]) == 56
    for name, text in mcp.items():
        assert by_id[name]["text"] == text, name
    groups = [g["id"] for g in out["groups"]]
    assert groups == ["pentest", "fix", "packages", "monitoring", "write", "compliance"]
    # By group in the page's order; the chain in run order, check as you write first in its group.
    order = [groups.index(p["group"]) for p in out["prompts"]]
    assert order == sorted(order)
    assert [p["step"] for p in out["prompts"][:11]] == [
        *("1", "2", "3", "4a", "4b", "4c", "4d", "4e", "4f", "5", "6")
    ]
    write = [p["id"] for p in out["prompts"] if p["group"] == "write"]
    assert write[0] == "write_check"


def test_each_prompt_has_a_job_tasks_tools_and_a_hand_over_example() -> None:
    for p in served.prompts_out()["prompts"]:
        assert p["job"] and "\n" not in p["job"], p["id"]
        assert p["tags"] and all(":" in t for t in p["tags"]), p["id"]
        assert p["needs"], p["id"]
        assert p["tasks"], p["id"]
        # Every task has a real title, not its id.
        assert all(t["title"] and t["title"] != t["id"] for t in p["tasks"]), p["id"]
        json.loads(p["handover_example"])
        assert p["file"].startswith("api/app/agent_roles/"), p["id"]
    by_id = {p["id"]: p for p in served.prompts_out()["prompts"]}
    # The mobile specialist runs for a mobile app only.
    mobile = [t for t in by_id["pentest_4f_mobile"]["tags"] if t.startswith("target:")]
    assert mobile == ["target:mobile"]
    assert by_id["write_check"]["setup"] == [
        ".claude/settings.json",
        ".cursor/rules/secflash.mdc",
        "AGENTS.md",
        ".git/hooks/pre-commit",
    ]


def test_each_prompt_says_whether_it_needs_secflash() -> None:
    prompts = served.prompts_out()["prompts"]
    assert all(isinstance(p["needs_secflash"], bool) for p in prompts)
    needed = {p["id"] for p in prompts if p["needs_secflash"]}
    pentest = {p["id"] for p in prompts if p["group"] == "pentest"}
    assert len(pentest) == 11
    assert needed == pentest | {
        "monitoring_triage_alert",
        "monitoring_weekly_summary",
        "monitoring_what_changed",
        "monitoring_monitors",
    }
    # Every set entry is a real library prompt, so a renamed prompt cannot drop out unseen.
    assert {p["id"] for p in prompts} >= library.NEEDS_SECFLASH


@needs_plan
def test_the_task_index_matches_the_plan_pages() -> None:
    spec = importlib.util.spec_from_file_location(
        "library_mockup_data", ROOT / "scripts" / "library_mockup_data.py"
    )
    assert spec and spec.loader
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    assert served.INDEX.read_text(encoding="utf-8").replace("\r\n", "\n") == script.index_text()


def test_the_route_needs_a_signed_in_person(db: Session) -> None:
    assert client().get("/api/agent-prompts").status_code == 401


def test_the_route_lists_every_served_prompt_for_admins_and_members(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    mcp = _served_prompts()
    for who in (admin, member):
        r = who.get("/api/agent-prompts")
        assert r.status_code == 200
        body = r.json()
        assert {p["id"]: p["text"] for p in body["prompts"]} == mcp
        assert body["groups"][0] == {"id": "pentest", "label": "Pen-test chain"}
