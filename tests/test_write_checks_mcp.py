"""Database tests for the "check as you write" MCP tools (app.mcptools.write_checks) over the MCP
endpoint, the way an agent or the git pre-commit hook calls them (stateless JSON-RPC, bearer token,
no initialize): a read-only token may call both; check_file answers with findings and a masked key,
honours an app's code scope, and logs one Activity row with the token, path, language, size,
number of findings, duration and what its Opengrep part did, never the file's text, which is kept
nowhere; the Opengrep part runs on a worker loop and is merged, its job holds the text only until
the worker takes it, a slow or busy worker leaves the line rules with complete false, and the
queue takes that job first (the main worker can leave it to the light worker); the per-minute
cap refuses the call after the last allowed one and holds per token; check_file can't be set to
Ask first; check_package answers from a stubbed OSV, finds a malicious name on the install's own
threat list and logs the package's name and version.
Uses: fastapi.testclient, respx, the shared mcp_http fixture, tests.mcp_helpers, app.models.
Used by: pytest (needs the test database).
"""

import threading
import time
from datetime import timedelta
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db import get_sessionmaker, utcnow
from app.models import App, Event, Job, Project, Threat
from app.services.mcp_tokens import FILE_CHECKS_PER_MINUTE
from tests.mcp_helpers import _call, _token, _token_more
from worker import main as worker_main
from worker import queue
from worker.jobs import file_opengrep
from worker.jobs.threats import osv

KEY = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
MARKER = "MARKER_" + "c0ffee42"
BAD_JS = (
    "const express = require('express')\n"
    f"// {MARKER}\n"
    "app.get('/run', (req, res) => { eval(req.query.code) })\n"
    f'const token = "{KEY}"\n'
    # SQL text from req.body: only the Opengrep part reads this one.
    "app.post('/u', async (req, res) => { await pool.query(`SELECT ${req.body.name}`) })\n"
)


@pytest.fixture(autouse=True)
def _short_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """No worker runs in these tests: the Opengrep part gives up after half a second."""
    monkeypatch.setattr(file_opengrep, "WAIT_S", 0.5)


def _jobs(db: Session) -> list[Job]:
    db.expire_all()
    return list(db.scalars(select(Job).where(Job.kind == file_opengrep.KIND)))


def _events(db: Session, kind: str) -> list[Event]:
    db.expire_all()
    return list(db.scalars(select(Event).where(Event.kind == kind).order_by(Event.id)))


def test_a_read_only_token_checks_a_file_and_only_metadata_is_logged(
    db: Session, mcp_http: TestClient
) -> None:
    _, token, token_id = _token("read")
    ok, out = _call(mcp_http, token, "check_file", path="src/server.js", content=BAD_JS)
    assert ok, out
    assert out["path"] == "src/server.js" and out["language"] == "js" and out["in_scope"]
    codes = {f["code"] for f in out["findings"]}
    assert "SF-SEC-705" in codes and "SF-SEC-702" in codes
    assert KEY not in str(out) and "SecFlash's own rules" in out["checked_by"]
    (event,) = _events(db, "file_checked")
    assert event.actor == "mcp" and "src/server.js" in event.message
    assert set(event.data) == {
        "token_id",
        "path",
        "language",
        "bytes",
        "findings",
        "ms",
        "opengrep",
    }
    # No worker here: the Opengrep part didn't run, said so, and its job is gone with the text.
    assert out["opengrep"] == "did not run" and out["complete"] is False
    assert event.data["opengrep"] == "did not run" and _jobs(db) == []
    assert event.data["token_id"] == token_id and event.data["bytes"] == len(BAD_JS.encode())
    assert event.data["findings"] == len(out["findings"])
    # The text is in no table: not in an event, an approval or anywhere else.
    for table in db.execute(
        text("SELECT tablename FROM pg_tables WHERE schemaname='public'")
    ).scalars():
        found = db.execute(
            # The table names come from Postgres itself, not from input.
            text(f'SELECT count(*) FROM "{table}" t WHERE t::text LIKE :m'),  # noqa: S608
            {"m": f"%{MARKER}%"},
        ).scalar()
        assert found == 0, table


def test_an_apps_code_scope_applies(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("read")
    project = db.query(Project).first() or Project(name="Default")
    db.add(project)
    db.flush()
    app = App(
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        repo_exclude="tests",
        project_id=project.id,
    )
    db.add(app)
    db.commit()
    ok, out = _call(
        mcp_http, token, "check_file", path="tests/test_a.js", content=BAD_JS, app_id=app.id
    )
    assert ok and out["in_scope"] is False and out["findings"] == []
    ok, out = _call(mcp_http, token, "check_file", path="src/a.js", content=BAD_JS, app_id=app.id)
    assert ok and out["in_scope"] and out["findings"]
    ok, msg = _call(mcp_http, token, "check_file", path="a.js", content="x", app_id=999999)
    assert not ok and "No app with id" in msg


SQL_JS = (
    "const express = require('express')\n"  # noqa: S608 (a sample file to check, not a query)
    "const app = express()\n"
    f"// {MARKER}\n"
    "app.post('/users', async (req, res) => {\n"
    "  const rows = await pool.query(`SELECT * FROM users WHERE name = '${req.body.name}'`)\n"
    "})\n"
)
OPENGREP_ROW = {
    "line": 5,
    "code": "SF-SEC-704",
    "category": "SQL built from strings",
    "severity": "critical",
    "what": "Request data reaches SQL text.",
    "fix": "Pass values as query parameters.",
    "confidence": "Likely",
}


def _light_worker(stop: threading.Event) -> None:
    """The light worker's loop, for this job kind only, until stop is set."""
    while not stop.is_set():
        with get_sessionmaker()() as db:
            if not worker_main.run_one(db, kinds={file_opengrep.KIND}):
                time.sleep(0.05)


def test_the_opengrep_part_runs_on_the_worker_and_is_merged(
    db: Session, mcp_http: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(file_opengrep, "WAIT_S", 10.0)
    seen: list[dict[str, Any]] = []

    def fake_check(rel: str, content: str, limit: float) -> dict[str, Any]:
        with get_sessionmaker()() as other:  # what the database holds while it runs
            stored = other.execute(text("SELECT payload::text FROM jobs")).scalars().all()
        seen.append({"rel": rel, "text": content, "stored": stored, "limit": limit})
        return {"ran": True, "findings": [OPENGREP_ROW]}

    monkeypatch.setattr(file_opengrep, "check", fake_check)
    stop = threading.Event()
    worker = threading.Thread(target=_light_worker, args=(stop,), daemon=True)
    worker.start()
    try:
        _, token, _ = _token("read")
        ok, out = _call(mcp_http, token, "check_file", path="src/users.js", content=SQL_JS)
    finally:
        stop.set()
        worker.join(5)
    assert ok, out
    assert out["opengrep"] == "ran" and out["complete"] is True
    assert file_opengrep.NAME in out["checked_by"]
    assert {(f["code"], f["severity"], f["line"]) for f in out["findings"]} >= {
        ("SF-SEC-704", "critical", 5)
    }
    (call,) = seen
    assert call["rel"] == "src/users.js" and call["text"] == SQL_JS
    assert call["limit"] <= file_opengrep.RUN_LIMIT_S
    # The worker took the text out of the job before the run, and the job is gone after.
    assert call["stored"] and all(MARKER not in s for s in call["stored"])
    assert _jobs(db) == []
    (event,) = _events(db, "file_checked")
    assert event.data["opengrep"] == "ran" and MARKER not in str(event.data)


def test_a_slow_worker_leaves_the_line_rules_and_says_so(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("read")
    started = time.monotonic()
    ok, out = _call(mcp_http, token, "check_file", path="src/run.js", content=BAD_JS)
    assert ok, out
    assert time.monotonic() - started < 10
    assert out["opengrep"] == "did not run" and out["complete"] is False
    assert "didn't finish within" in out["note"]
    assert file_opengrep.NAME not in out["checked_by"]
    assert "SF-SEC-705" in {f["code"] for f in out["findings"]}  # the line rules still answer
    assert _jobs(db) == []  # the queued job was deleted, its text with it


def test_a_busy_queue_queues_nothing_more(db: Session, mcp_http: TestClient) -> None:
    for _ in range(file_opengrep.MAX_WAITING):
        queue.enqueue(db, file_opengrep.KIND, {"path": "x.js", "until": 0})
    db.commit()
    _, token, _ = _token("read")
    ok, out = _call(mcp_http, token, "check_file", path="src/run.js", content=BAD_JS)
    assert ok and out["complete"] is False and "busy" in out["note"]
    assert len(_jobs(db)) == file_opengrep.MAX_WAITING


def test_a_file_no_rule_could_fire_in_queues_nothing(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("read")
    plain = "export const a = 1\n"
    ok, out = _call(mcp_http, token, "check_file", path="src/add.js", content=plain)
    assert ok and out["opengrep"] == "nothing to follow" and out["complete"] is True
    assert file_opengrep.NAME in out["checked_by"] and _jobs(db) == []
    ok, out = _call(mcp_http, token, "check_file", path="index.zig", content="const a = 1;\n")
    assert ok and out["opengrep"] == "not for this file" and out["complete"] is True


def test_the_queue_takes_the_file_job_first_and_the_main_worker_can_skip_it(db: Session) -> None:
    older = queue.enqueue(db, "deliver_alert", {"alert_id": 1})
    newer = queue.enqueue(db, file_opengrep.KIND, {"path": "a.js", "until": 0})
    db.commit()
    assert queue.claim(db, skip=worker_main.LIGHT_ONLY).id == older.id  # type: ignore[union-attr]
    db.execute(text("UPDATE jobs SET status = 'queued' WHERE id = :i"), {"i": older.id})
    db.commit()
    assert queue.claim(db).id == newer.id  # type: ignore[union-attr]


def test_oversize_content_is_refused_without_a_log_of_it(db: Session, mcp_http: TestClient) -> None:
    _, token, _ = _token("read")
    ok, msg = _call(mcp_http, token, "check_file", path="a.js", content="é" * 300_000)
    assert not ok and "512,000" in msg
    assert _events(db, "file_checked") == []


def test_the_cap_is_per_minute_and_per_token(db: Session, mcp_http: TestClient) -> None:
    c, token, token_id = _token("read")
    for _ in range(FILE_CHECKS_PER_MINUTE):
        ok, _out = _call(mcp_http, token, "check_file", path="a.py", content="x = 1\n")
        assert ok
    ok, msg = _call(mcp_http, token, "check_file", path="a.py", content="x = 1\n")
    assert not ok and "last minute" in msg
    _, other, _ = _token_more(c, "read")
    assert _call(mcp_http, other, "check_file", path="a.py", content="x = 1\n")[0]
    # A minute later the token may check again.
    db.execute(
        text("UPDATE events SET at = :t WHERE kind = 'file_checked'"),
        {"t": utcnow() - timedelta(minutes=2)},
    )
    db.commit()
    assert _call(mcp_http, token, "check_file", path="a.py", content="x = 1\n")[0]
    assert len(_events(db, "file_checked")) == FILE_CHECKS_PER_MINUTE + 2
    assert all(e.data["token_id"] in (token_id, token_id + 1) for e in _events(db, "file_checked"))


def test_check_file_cant_be_set_to_ask_first(db: Session, mcp_http: TestClient) -> None:
    c, _token_plain, token_id = _token("read")
    r = c.patch(
        f"/api/mcp-tokens/{token_id}",
        json={"scope": "custom", "modes": {"get_apps": "allow", "check_file": "ask"}},
    )
    assert r.status_code in (400, 422), r.text


@respx.mock
def test_check_package_answers_from_osv_and_logs_the_package(
    db: Session, mcp_http: TestClient
) -> None:
    respx.post(osv.QUERY_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-aaaa-0001"}]}]})
    )
    record: dict[str, Any] = {
        "id": "GHSA-aaaa-0001",
        "summary": "Prototype pollution",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
            }
        ],
    }
    respx.get(f"{osv.BUCKET}/npm/GHSA-aaaa-0001.json").mock(
        return_value=httpx.Response(200, json=record)
    )
    db.add(
        Threat(
            ref="MAL-2026-0001",
            kind="malicious",
            title="Malicious code in lodash",
            severity="critical",
            packages=[{"ecosystem": "npm", "name": "lodash", "fixed": []}],
        )
    )
    db.commit()
    _, token, token_id = _token("read")
    ok, out = _call(
        mcp_http, token, "check_package", ecosystem="npm", name="lodash", version="4.17.15"
    )
    assert ok, out
    assert out["lowest_fixing_version"] == "4.17.21"
    assert out["advisories"][0]["id"] == "GHSA-aaaa-0001"
    assert out["malicious"] is True and out["on_threat_list"] == ["MAL-2026-0001"]
    (event,) = _events(db, "package_checked")
    assert event.data["token_id"] == token_id and event.data["name"] == "lodash"
    assert event.data["version"] == "4.17.15" and event.data["ecosystem"] == "npm"
    ok, msg = _call(mcp_http, token, "check_package", ecosystem="cobol", name="x")
    assert not ok and "Unknown ecosystem" in msg
