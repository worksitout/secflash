"""Shared helpers for the MCP tests: JSON-RPC calls over HTTP, tool calls, tokens, seeded findings.
Uses: fastapi.testclient, tests.helpers, app.models, app.services.findings. Used by: tests/test_mcp*
and every test file that calls an MCP tool.
"""

import json
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Scan
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin

HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def _rpc(c: TestClient, token: str | None, method: str, params: dict[str, Any]) -> Any:
    h = dict(HEADERS)
    if token:
        h["Authorization"] = f"Bearer {token}"
    return c.post(
        "/api/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    )


def _call(c: TestClient, token: str, tool: str, **args: Any) -> tuple[bool, Any]:
    """(ok, value) of a tool call."""
    r = _rpc(c, token, "tools/call", {"name": tool, "arguments": args})
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    if result.get("isError"):
        return False, result["content"][0]["text"]
    if result.get("structuredContent") is not None:
        value = result["structuredContent"]
        return True, value.get("result", value) if isinstance(value, dict) else value
    return True, json.loads(result["content"][0]["text"])


def _token(scope: str) -> tuple[TestClient, str, int]:
    c = client()
    setup_admin(c)
    r = c.post("/api/mcp-tokens", json={"name": "Claude Code", "scope": scope})
    assert r.status_code == 201
    return c, r.json()["token"], r.json()["id"]


def _token_more(c: TestClient, scope: str) -> tuple[TestClient, str, int]:
    r = c.post("/api/mcp-tokens", json={"name": "Second", "scope": scope})
    assert r.status_code == 201
    return c, r.json()["token"], r.json()["id"]


def _findings(db: Session, app_id: int, sevs: list[Severity]) -> None:
    app = db.get(App, app_id)
    assert app is not None
    scan = Scan(app_id=app.id, kind="full", trigger="manual", status="done", started_at=utcnow())
    db.add(scan)
    db.flush()
    items = [
        FindingIn(
            check_id=f"c{i}.{sev.value}",
            category=Category.security,
            severity=sev,
            title=f"=Issue {i} {sev.value}",
            location="https://x/",
            fix="Do the thing.",
        )
        for i, sev in enumerate(sevs)
    ]
    record_results(db, app, "headers", items, scan=scan)
    scan.finished_at = utcnow()
    db.commit()
