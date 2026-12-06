"""Tests for the "check as you write" MCP tools without a database (app.mcptools.write_checks):
check_file and check_package sit in the read group of the permission catalogue with the read hint
(check_package also says it reaches out), check_file is Allow or Block only (an Ask first request
would store the file while it waits), the caps are per minute, and the worker-thread runner keeps
its hard time limit and its cap on checks at a time.
Uses: anyio, app.mcp_server, app.mcptools.write_checks, app.services (mcp_permissions,
mcp_tokens). Used by: pytest.
"""

import threading
import time

import anyio
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from app.mcp_server import build_server
from app.mcptools import write_checks
from app.services import mcp_permissions as perms
from app.services.mcp_tokens import FILE_CHECKS_PER_MINUTE, PACKAGE_CHECKS_PER_MINUTE


def test_both_tools_are_reads_in_the_catalogue_with_the_right_hints() -> None:
    for name in ("check_file", "check_package"):
        assert perms.TOOLS[name].group == "read" and name in perms.READ_TOOLS
        assert "a minute" in perms.TOOLS[name].note
    tools = {t.name: t for t in build_server()._tool_manager.list_tools()}
    file_hints, package_hints = tools["check_file"].annotations, tools["check_package"].annotations
    assert file_hints and file_hints.read_only_hint and not file_hints.open_world_hint
    assert package_hints and package_hints.read_only_hint and package_hints.open_world_hint
    assert set(tools["check_file"].parameters["properties"]) == {"path", "content", "app_id"}
    assert set(tools["check_package"].parameters["properties"]) == {"ecosystem", "name", "version"}
    listed = {t["name"]: t for g in perms.catalogue()["groups"] for t in g["tools"]}
    assert listed["check_file"]["can_ask"] is False and listed["check_package"]["can_ask"] is True
    # Every preset reads, so a read-only token may check files and packages.
    assert perms.preset_modes("read")["check_file"] == "allow"


def test_check_file_is_never_asked_first() -> None:
    with pytest.raises(ValueError, match="allow or block"):
        perms.normalize("custom", {"check_file": "ask"})
    # A stored map that somehow holds Ask first for it counts as Block.
    assert perms.modes_of("custom", {"check_file": "ask"})["check_file"] == "block"
    assert perms.modes_of("custom", {"check_file": "allow"})["check_file"] == "allow"


def test_the_caps_are_per_minute_and_higher_than_the_scan_cap() -> None:
    assert FILE_CHECKS_PER_MINUTE == 30 and PACKAGE_CHECKS_PER_MINUTE == 20
    assert write_checks.MINUTE.total_seconds() == 60


def test_the_runner_keeps_its_time_limit() -> None:
    release = threading.Event()

    def slow() -> str:
        release.wait(5)
        return "late"

    async def go() -> None:
        with pytest.raises(ToolError, match="too long"):
            await write_checks._in_thread(slow, 0.2, "too long")

    started = time.monotonic()
    anyio.run(go)
    assert time.monotonic() - started < 3
    release.set()


def test_the_runner_refuses_past_its_running_cap() -> None:
    release = threading.Event()
    held = [write_checks._SLOTS.acquire(blocking=False) for _ in range(write_checks.RUNNING)]
    try:
        assert all(held)

        async def go() -> None:
            with pytest.raises(ToolError, match="busy"):
                await write_checks._in_thread(lambda: "x", 1, "slow")

        anyio.run(go)
    finally:
        for _ in held:
            write_checks._SLOTS.release()
        release.set()

    async def ok() -> str:
        return await write_checks._in_thread(lambda: "done", 1, "slow")

    assert anyio.run(ok) == "done"
