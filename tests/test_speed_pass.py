"""Tests for the speed pass: the app list and Home no longer ask the database per app, Home's top
fixes are ordered and cut in SQL, and the Gatus reads ask only for the periods they show.

Uses: app.routes (apps, home), app.services (summary, gatus), SQLAlchemy events. Used by: pytest.
"""

from datetime import timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.db import get_engine, utcnow
from app.models import App, Finding
from app.services.gatus import endpoint_uptime
from app.services.projects import default_project
from app.services.summary import top_fixes
from tests.helpers import client, setup_admin


def _app(db: Session, n: int) -> App:
    app = App(
        project_id=default_project(db).id,
        name=f"app{n}",
        url=f"https://app{n}.example",
        host=f"app{n}.example",
    )
    db.add(app)
    db.flush()
    return app


def _finding(db: Session, app: App, n: int, severity: str, minutes_ago: int) -> Finding:
    f = Finding(
        app_id=app.id,
        fingerprint=f"fp{app.id}-{n}",
        source="headers",
        check_id=f"headers.check{n}",
        category="security",
        severity=severity,
        title=f"Issue {n}",
        location="https://x.example/",
        last_seen=utcnow() - timedelta(minutes=minutes_ago),
    )
    db.add(f)
    return f


def _statements(c: TestClient, path: str) -> int:
    seen = {"n": 0}

    def count(*_: object) -> None:
        seen["n"] += 1

    event.listen(get_engine(), "before_cursor_execute", count)
    try:
        assert c.get(path).status_code == 200
    finally:
        event.remove(get_engine(), "before_cursor_execute", count)
    return seen["n"]


def test_app_list_statements_do_not_grow_with_apps(db: Session) -> None:
    c = client()
    setup_admin(c)
    _finding(db, _app(db, 0), 0, "critical", 1)
    db.commit()
    one = _statements(c, "/api/apps")
    for n in range(1, 6):
        _finding(db, _app(db, n), n, "medium", 1)
    db.commit()
    assert _statements(c, "/api/apps") == one
    rows = c.get("/api/apps").json()
    assert [r["open_issues"]["critical"] for r in rows] == [1, 0, 0, 0, 0, 0]
    assert rows[1]["open_issues"]["medium"] == 1


def test_top_fixes_worst_first_then_newest_and_cut(db: Session) -> None:
    app = _app(db, 0)
    _finding(db, app, 1, "info", 1)
    _finding(db, app, 2, "medium", 30)
    _finding(db, app, 3, "critical", 90)
    _finding(db, app, 4, "critical", 10)
    _finding(db, app, 5, "medium", 5)
    db.commit()
    titles = [f.title for f in top_fixes(db, limit=3)]
    assert titles == ["Issue 4", "Issue 3", "Issue 5"]


@respx.mock
def test_endpoint_uptime_asks_only_for_the_periods(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATUS_URL", "http://gatus.test:8080")
    from core.config import get_settings

    get_settings.cache_clear()
    base = "http://gatus.test:8080/api/v1/endpoints/apps_app-1"
    respx.get(f"{base}/statuses").mock(
        return_value=httpx.Response(200, json={"results": [], "events": []})
    )
    only30 = respx.get(f"{base}/uptimes/30d").mock(return_value=httpx.Response(200, text="0.99"))
    other = respx.get(url__regex=rf"{base}/uptimes/(24h|7d)").mock(
        return_value=httpx.Response(200, text="1")
    )
    out = endpoint_uptime("apps_app-1", periods=("30d",))
    assert out["uptime"] == {"30d": 0.99}
    assert only30.called and not other.called
    get_settings.cache_clear()
