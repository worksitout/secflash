"""Tests for the app timeline: outage spans from Gatus events, the score line's starting point,
deploys and pushes, changes, issues opened and fixed, the lanes that had nothing to read, and the
endpoint's ranges and access. Stored rows and faked Gatus answers only.
Uses: app.services (timeline, gatus), app.models, tests.helpers, tests.threat_fakes.
Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import AppChange, AppDrift, Finding, FindingEvent, Scan
from app.services import timeline
from app.services.gatus import down_spans
from tests.helpers import client, invite_user, setup_admin
from tests.threat_fakes import add_app


@pytest.fixture
def gatus(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """What Gatus answers; a test changes it before asking."""
    answer: dict[str, Any] = {"available": True, "known": True, "outages": []}
    monkeypatch.setattr(timeline, "outages", lambda key, days: answer)
    return answer


def scan(
    db: Session, app_id: int, days_ago: float, trigger: str = "manual", score: Any = 80
) -> Scan:
    when = utcnow() - timedelta(days=days_ago)
    row = Scan(
        app_id=app_id,
        kind="full",
        trigger=trigger,
        status="done",
        summary={"report_scores": {"groups": {"security": 80}, "overall": score}} if score else {},
        created_at=when,
        finished_at=when,
    )
    db.add(row)
    db.flush()
    return row


def event(db: Session, app_id: int, kind: str, days_ago: float, **over: Any) -> Finding:
    n = db.query(Finding).count() + 1
    fields: dict[str, Any] = {
        "app_id": app_id,
        "fingerprint": f"{n:064d}",
        "source": "headers",
        "check_id": f"headers.x{n}",
        "category": "security",
        "severity": "medium",
        "title": f"Issue {n}",
        "status": "open",
    }
    row = Finding(**{**fields, **over})
    db.add(row)
    db.flush()
    db.add(FindingEvent(finding_id=row.id, kind=kind, at=utcnow() - timedelta(days=days_ago)))
    db.flush()
    return row


def test_down_spans_pair_events_and_clip_to_the_range() -> None:
    now = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
    since = now - timedelta(days=7)
    events = [
        {"type": "UNHEALTHY", "timestamp": "2026-11-01T00:00:00Z"},  # before the range
        {"type": "HEALTHY", "timestamp": "2026-11-01T01:00:00Z"},
        {"type": "UNHEALTHY", "timestamp": "2026-11-03T09:00:00Z"},  # starts before, ends inside
        {"type": "UNHEALTHY", "timestamp": "2026-11-03T10:00:00Z"},  # a repeat changes nothing
        {"type": "HEALTHY", "timestamp": "2026-11-03T15:20:00Z"},
        {"type": "UNHEALTHY", "timestamp": "2026-11-10T11:00:00Z"},  # still down
    ]
    spans = down_spans(events, since, now)
    assert spans == [
        {"start": since, "end": datetime(2026, 11, 3, 15, 20, tzinfo=UTC), "ongoing": False},
        {"start": datetime(2026, 11, 10, 11, 0, tzinfo=UTC), "end": now, "ongoing": True},
    ]
    assert down_spans([], since, now) == []


def test_every_lane_reads_its_rows_in_time_order(db: Session, gatus: dict[str, Any]) -> None:
    app = add_app(db)
    other = add_app(db, "other")
    before = scan(db, app.id, 40, score=70)
    scan(db, app.id, 50, score=60)
    first = scan(db, app.id, 20, trigger="deploy", score=82)
    push = scan(db, app.id, 10, trigger="commit", score=None)
    scan(db, app.id, 5, trigger="schedule", score=76)
    scan(db, other.id, 3, trigger="deploy")
    db.add(AppChange(app_id=app.id, part="headers", severity="medium", title="CSP removed"))
    db.add(AppChange(app_id=other.id, part="dns", title="Not ours"))
    db.add(AppDrift(app_id=app.id, checked_at=utcnow()))
    opened = event(db, app.id, "first_seen", 9, severity="critical", title="Key in bundle")
    event(db, app.id, "fixed", 8, status="fixed")
    event(db, app.id, "came_back", 7)
    event(db, app.id, "ignored", 6)  # not opened, not fixed
    event(db, app.id, "first_seen", 5, severity="ok")  # a passed check isn't an issue
    event(db, app.id, "first_seen", 45)  # before the range
    event(db, other.id, "first_seen", 2)
    db.commit()
    start = utcnow() - timedelta(days=1)
    gatus["outages"] = [{"start": start, "end": start + timedelta(hours=2), "ongoing": False}]

    out = timeline.app_timeline(db, app, 30)
    # The newest score before the range comes first, so the line starts at the left edge.
    assert [p["overall"] for p in out["scores"]] == [70, 82, 76]
    assert out["scores"][0]["scan_id"] == before.id and out["scores"][0]["at"] < out["since"]
    assert [(d["scan_id"], d["kind"]) for d in out["deploys"]] == [
        (first.id, "deploy"),
        (push.id, "push"),
    ]
    assert [c["title"] for c in out["changes"]] == ["CSP removed"]
    assert [(i["kind"], i["severity"]) for i in out["issues"]] == [
        ("opened", "critical"),
        ("fixed", "medium"),
        ("opened", "medium"),
    ]
    assert out["issues"][0]["finding_id"] == opened.id
    assert out["issues"][0]["code"].startswith("SF-")
    assert len(out["outages"]) == 1
    assert out["changes_checked"] is True and out["uptime_checked"] is True
    assert out["cut"] == []
    assert out["until"] - out["since"] == timedelta(days=30)


def test_lanes_with_no_source_say_not_checked(db: Session, gatus: dict[str, Any]) -> None:
    app = add_app(db)
    db.commit()
    gatus["known"] = False
    out = timeline.app_timeline(db, app, 7)
    assert out["changes_checked"] is False and out["uptime_checked"] is False
    assert out["scores"] == [] and out["deploys"] == [] and out["issues"] == []
    off = timeline.app_timeline(db, app, 7, with_uptime=False)
    assert off["uptime_checked"] is False


def test_the_endpoint_takes_three_ranges_and_any_logged_in_user(
    db: Session, gatus: dict[str, Any]
) -> None:
    app = add_app(db)
    scan(db, app.id, 2, trigger="deploy")
    db.commit()
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    for days in (7, 30, 90):
        body = member.get(f"/api/apps/{app.id}/timeline?days={days}").json()
        assert body["days"] == days and len(body["deploys"]) == 1
    assert member.get(f"/api/apps/{app.id}/timeline?days=365").json()["days"] == 30
    assert client().get(f"/api/apps/{app.id}/timeline").status_code == 401
    assert admin.get("/api/apps/999999/timeline").status_code == 404
