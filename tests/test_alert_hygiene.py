"""Tests for alert hygiene: the same alert again within a day is one row with a count and a
last-seen time (no new message), a channel sends at most DAILY_CAP alerts of one kind a day and
the rest go out as that day's closing summary, site down and critical detections are never folded
or capped, and out-of-memory kills alert once until a day passes without one.

Uses: app.services (alerts, channel_rules, settings), worker.jobs (deliver, server.health), respx.
Used by: pytest.
"""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AlertHold, Job, Server
from app.services import channel_rules as rules
from app.services.alerts import REPEAT_WINDOW, create_alert
from app.services.settings import set_setting
from tests.helpers import client, setup_admin
from worker.jobs.deliver import deliver, deliver_bundle
from worker.jobs.server import hostaudit
from worker.main import run_one
from worker.queue import enqueue

HOOK = "https://hooks.example/hygiene"
NOON = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
NEXT_DAY = NOON + timedelta(days=1)
OOM = "box: the kernel killed a process for lack of memory"


@pytest.fixture
def hook(db: Session) -> Any:
    set_setting(db, "webhook_url", HOOK)
    db.commit()
    with respx.mock(assert_all_called=False) as mock:
        yield mock.post(HOOK).mock(return_value=httpx.Response(200))


def _queued(db: Session) -> int:
    return len(list(db.scalars(select(Job).where(Job.kind == "deliver_alert"))))


def test_the_same_alert_again_is_one_row_with_a_count(db: Session) -> None:
    first = create_alert(db, "server_health", OOM, "first", severity="medium")
    first.seen_at = datetime.now(UTC)
    db.commit()
    again = create_alert(db, "server_health", OOM, "newest", severity="medium")
    third = create_alert(db, "server_health", OOM, "newest", severity="medium")
    db.commit()
    assert again.id == first.id == third.id
    (row,) = db.scalars(select(Alert))
    assert row.repeats == 3 and row.last_seen_at is not None
    assert row.seen_at is None and row.message == "newest"  # unread again, with the new count
    assert _queued(db) == 1  # one message, not three


def test_another_subject_or_another_day_is_a_new_alert(db: Session) -> None:
    first = create_alert(db, "server_health", OOM, severity="medium")
    other = create_alert(db, "server_health", "box: disk / is 96% full", severity="critical")
    first.at = datetime.now(UTC) - REPEAT_WINDOW - timedelta(minutes=1)
    db.commit()
    later = create_alert(db, "server_health", OOM, severity="medium")
    db.commit()
    assert len({first.id, other.id, later.id}) == 3
    assert [a.repeats for a in db.scalars(select(Alert).order_by(Alert.id))] == [1, 1, 1]


@pytest.mark.parametrize(
    ("kind", "severity"),
    [("app_down", "critical"), ("app_up", None), ("detection", "critical"), ("mcp_approval", None)],
)
def test_outages_and_critical_detections_are_never_folded(
    db: Session, kind: str, severity: str | None
) -> None:
    a = create_alert(db, kind, "the same title", severity=severity)
    b = create_alert(db, kind, "the same title", severity=severity)
    db.commit()
    assert a.id != b.id and _queued(db) == 2


def test_the_feed_shows_the_count(db: Session) -> None:
    c = client()
    setup_admin(c)
    for _ in range(4):
        create_alert(db, "server_health", OOM, severity="medium")
    db.commit()
    (row,) = c.get("/api/alerts").json()
    assert row["repeats"] == 4 and row["last_seen_at"] and row["seen_at"] is None


def _many(db: Session, kind: str, count: int, severity: str | None = "medium") -> list[Alert]:
    out = []
    for i in range(count):
        a = create_alert(db, kind, f"{kind} number {i}", severity=severity)
        a.at = NOON
        out.append(a)
    db.commit()
    return out


def test_a_channel_sends_ten_of_a_kind_a_day_then_one_closing_summary(
    db: Session, hook: respx.Route
) -> None:
    alerts = _many(db, "server_health", rules.DAILY_CAP + 3)
    states = [deliver(db, a.id, now=NOON)["webhook"] for a in alerts]
    assert states == ["sent"] * rules.DAILY_CAP + ["held"] * 3
    assert len(hook.calls) == rules.DAILY_CAP
    holds = list(db.scalars(select(AlertHold)))
    assert {h.reason for h in holds} == {"cap"} and len(holds) == 3
    # Another kind has its own count, and goes out without dragging the capped ones along.
    (other,) = _many(db, "new_critical", 1, "critical")
    assert deliver(db, other.id, now=NOON)["webhook"] == "sent"
    assert json.loads(hook.calls[-1].request.content)["kind"] == "new_critical"
    # Nothing more that day; when it ends, one message says how many more there were.
    assert rules.queue_due_bundles(db, NOON + timedelta(hours=6)) == 0
    assert rules.queue_due_bundles(db, NEXT_DAY) == 1
    assert deliver_bundle(db, "webhook", now=NEXT_DAY) == 3
    summary = json.loads(hook.calls[-1].request.content)
    assert summary["title"] == "And 3 more server health alerts on 10 Nov"
    assert summary["count"] == 3
    assert len(hook.calls) == rules.DAILY_CAP + 2
    db.expire_all()
    assert all(a.delivery["webhook"] == "sent" for a in alerts)
    assert list(db.scalars(select(AlertHold))) == []


def test_site_down_and_critical_detections_are_never_capped(db: Session, hook: respx.Route) -> None:
    down = _many(db, "app_down", rules.DAILY_CAP + 2, "critical")
    seen = _many(db, "detection", rules.DAILY_CAP + 2, "critical")
    for a in [*down, *seen]:
        assert deliver(db, a.id, now=NOON)["webhook"] == "sent"
    assert list(db.scalars(select(AlertHold))) == []


def test_capped_alerts_ride_along_once_their_day_is_over(db: Session, hook: respx.Route) -> None:
    alerts = _many(db, "server_health", rules.DAILY_CAP + 2)
    for a in alerts:
        deliver(db, a.id, now=NOON)
    fresh = create_alert(db, "new_critical", "shop: a new critical issue", severity="critical")
    db.commit()
    assert deliver(db, fresh.id, now=NEXT_DAY)["webhook"] == "sent"
    body = json.loads(hook.calls[-1].request.content)
    assert body["kind"] == "bundle" and body["count"] == 3
    assert "- shop: a new critical issue" in body["text"]
    assert "- and 2 more server health alerts on 10 Nov" in body["text"]


def _health_run(db: Session, server: Server, monkeypatch: pytest.MonkeyPatch, kills: int) -> None:
    reading = {"memory": {"used_pct": 40}, "disks": [], "oom_kills": kills}
    monkeypatch.setattr(hostaudit, "run_health", lambda: reading)
    enqueue(db, "server_health", {"server_id": server.id}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.refresh(server)


def test_kills_alert_once_until_a_day_passes_without_one(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    for kills in (1, 2, 3, 5, 9):  # a kill at every look, as on the live box
        _health_run(db, server, monkeypatch, kills)
    alerts = list(db.scalars(select(Alert).where(Alert.kind == "server_health")))
    assert [a.title for a in alerts] == [OOM] and alerts[0].repeats == 1
    # A quiet day, then a new kill: that is a new problem.
    health = dict(server.health)
    health["oom_last_kill_at"] = (datetime.now(UTC) - timedelta(hours=25)).isoformat()
    server.health = health
    alerts[0].at = datetime.now(UTC) - timedelta(hours=25)
    db.commit()
    _health_run(db, server, monkeypatch, 10)
    assert len(list(db.scalars(select(Alert).where(Alert.kind == "server_health")))) == 2
