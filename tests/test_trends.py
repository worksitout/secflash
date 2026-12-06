"""Tests for the Trends data: the score and open-issue series from finished reports, daily uptime
from Gatus events, time to fix (median, average, per severity, oldest open critical issue), the
snapshot a closing scan keeps, the endpoint and the MCP get_app trends section.

Uses: app.services.trends, app.services.gatus, the API client. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Finding, Scan
from app.services.gatus import daily_uptime
from app.services.scans import maybe_close_scan
from app.services.trends import open_counts, trends_brief
from tests.helpers import client, setup_admin


def _scan(
    db: Session, app_id: int, days_ago: float, groups: dict[str, int | None], **summary: Any
) -> Scan:
    when = utcnow() - timedelta(days=days_ago)
    s = Scan(
        app_id=app_id,
        kind="full",
        trigger="manual",
        status="done",
        summary={"report_scores": {"groups": groups, "overall": 80}, **summary},
        created_at=when,
        finished_at=when,
    )
    db.add(s)
    db.flush()
    return s


_n = 0


def _finding(
    db: Session, app_id: int, sev: str, first_days_ago: float, fixed_days_ago: float | None = None
) -> Finding:
    global _n
    _n += 1
    now = utcnow()
    f = Finding(
        app_id=app_id,
        fingerprint=f"{_n:064d}",
        source="headers",
        check_id=f"headers.x{_n}",
        category="security",
        severity=sev,
        title="t",
        status="open" if fixed_days_ago is None else "fixed",
        first_seen=now - timedelta(days=first_days_ago),
        fixed_at=None if fixed_days_ago is None else now - timedelta(days=fixed_days_ago),
    )
    db.add(f)
    return f


@pytest.fixture
def no_gatus(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "app.services.trends.uptime_days",
        lambda key, days: {
            "available": True,
            "known": True,
            "days": [{"date": "2026-10-20", "percent": 99.5}],
            "percent": 99.5,
        },
    )


def test_daily_uptime_counts_only_watched_time() -> None:
    now = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)
    events = [
        {"type": "HEALTHY", "timestamp": "2026-10-05T00:00:00Z"},
        {"type": "UNHEALTHY", "timestamp": "2026-10-06T10:00:00Z"},
        {"type": "HEALTHY", "timestamp": "2026-10-06T12:24:00Z"},
    ]
    out = daily_uptime(events, 5, now)
    by_day = {d["date"]: d["percent"] for d in out["days"]}
    assert by_day["2026-10-03"] is None and by_day["2026-10-04"] is None  # before Gatus saw it
    assert by_day["2026-10-05"] == 100.0
    assert by_day["2026-10-06"] == 90.0  # 144 of 1440 minutes down
    assert by_day["2026-10-07"] == 100.0  # only the 12 hours so far count
    assert out["percent"] == pytest.approx(round(100 * (1 - 144 / (1440 * 2 + 720)), 2))


def test_open_counts_and_time_to_fix(db: Session, no_gatus: None) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://ttf.example"}).json()["id"]
    _finding(db, app_id, "critical", 20, 10)  # fixed in 10 days
    _finding(db, app_id, "critical", 20, 4)  # 16 days
    _finding(db, app_id, "medium", 6, 2)  # 4 days
    _finding(db, app_id, "medium", 200, 150)  # fixed, but before the 30 day period
    _finding(db, app_id, "critical", 12)  # open, 12 days old
    _finding(db, app_id, "critical", 3)  # open, newer
    _finding(db, app_id, "info", 1)
    db.commit()
    assert open_counts(db, app_id) == {"critical": 2, "medium": 0, "info": 1}

    out = c.get(f"/api/apps/{app_id}/trends", params={"days": 30}).json()
    ttf = out["time_to_fix"]
    assert ttf["overall"] == {"count": 3, "median_days": 10.0, "average_days": 10.0}
    assert ttf["by_severity"]["critical"] == {"count": 2, "median_days": 13.0, "average_days": 13.0}
    assert ttf["by_severity"]["medium"]["median_days"] == 4.0
    assert ttf["by_severity"]["info"] == {"count": 0, "median_days": None, "average_days": None}
    assert ttf["oldest_open_critical_days"] == 12.0
    wide = c.get(f"/api/apps/{app_id}/trends", params={"days": 365}).json()
    assert wide["time_to_fix"]["overall"]["count"] == 4


def test_trends_series(db: Session, no_gatus: None) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://series.example"}).json()["id"]
    empty = c.get(f"/api/apps/{app_id}/trends").json()
    assert empty["reports"] == 0 and empty["scores"] == [] and empty["open_issues"] == []

    _scan(db, app_id, 60, {"security": 50}, open_counts={"critical": 5, "medium": 1, "info": 0})
    _scan(
        db,
        app_id,
        20,
        {"security": 70, "exposure": 90, "speed": 80, "email": None},
        open_counts={"critical": 3, "medium": 2, "info": 1},
    )
    _scan(db, app_id, 2, {"security": 85, "speed": 88})  # an older build: no open counts kept
    db.add(Scan(app_id=app_id, kind="recheck", trigger="recheck", status="done", summary={}))
    db.add(Scan(app_id=app_id, kind="full", trigger="manual", status="done", summary={}))
    db.commit()

    out = c.get(f"/api/apps/{app_id}/trends", params={"days": 30}).json()
    assert out["reports"] == 2
    assert [p["security"] for p in out["scores"]] == [70, 85]
    assert out["scores"][0]["email"] is None
    assert [p["critical"] for p in out["open_issues"]] == [3]
    assert out["uptime"]["percent"] == 99.5 and out["uptime"]["covers_days"] == 30
    assert c.get(f"/api/apps/{app_id}/trends", params={"days": 90}).json()["reports"] == 3
    assert c.get(f"/api/apps/{app_id}/trends", params={"days": 7}).json()["days"] == 30
    assert c.get("/api/apps/9999/trends").status_code == 404
    assert client().get(f"/api/apps/{app_id}/trends").status_code == 401


def test_closing_scan_keeps_open_counts(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://close.example"}).json()["id"]
    _finding(db, app_id, "critical", 2)
    _finding(db, app_id, "info", 1)
    scan = Scan(app_id=app_id, kind="full", trigger="manual", status="running")
    db.add(scan)
    db.flush()
    maybe_close_scan(db, scan)
    db.commit()
    db.refresh(scan)
    assert scan.status == "done"
    assert scan.summary["open_counts"] == {"critical": 1, "medium": 0, "info": 1}
    assert "report_scores" in scan.summary


def test_trends_brief(db: Session, no_gatus: None) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://brief.example"}).json()["id"]
    _scan(
        db,
        app_id,
        25,
        {"security": 60, "speed": 70},
        open_counts={"critical": 4, "medium": 0, "info": 0},
    )
    _scan(
        db,
        app_id,
        1,
        {"security": 75, "speed": 70},
        open_counts={"critical": 1, "medium": 0, "info": 0},
    )
    _finding(db, app_id, "critical", 9, 1)
    _finding(db, app_id, "critical", 5)
    db.commit()
    from app.models import App

    app = db.get(App, app_id)
    assert app is not None
    out = trends_brief(db, app)
    assert out["scores"]["security"] == {"latest": 75, "change": 15}
    assert out["scores"]["speed"] == {"latest": 70, "change": 0}
    assert out["scores"]["email"] == {"latest": None, "change": None}
    assert out["open_issues"]["now"]["critical"] == 1
    assert out["open_issues"]["at_start"]["critical"] == 4
    assert out["median_days_to_fix"] == 8.0
    assert out["oldest_open_critical_days"] == 5.0
    assert out["uptime_percent"] == 99.5
