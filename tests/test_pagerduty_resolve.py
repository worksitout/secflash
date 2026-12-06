"""Tests for PagerDuty incidents that close by themselves, through a fake Events API: the incident
a critical alert opened is resolved, with the same key, once its issues are closed (fixed by a
scan, or marked fixed, ignored or expected by a person); a grouped alert waits for all of them;
nothing is sent for alerts that never paged, for down alerts or twice; and a bundle pages per
alert so each keeps its key.

Uses: app.services (findings, issue_status, pages), worker.jobs.deliver, worker.main, respx.
Used by: pytest.
"""

import json
from datetime import timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Finding, Job
from app.services import pages
from app.services.findings import record_results
from app.services.issue_status import bulk
from app.services.projects import default_project
from app.services.settings import set_setting
from core.findings import Category, FindingIn, Severity
from worker.jobs import deliver as deliver_job
from worker.main import run_one

PD = "https://events.pagerduty.com/v2/enqueue"
SOURCE = "headers"


@pytest.fixture
def app(db: Session) -> App:
    row = App(
        project_id=default_project(db).id,
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        status="active",
    )
    db.add(row)
    set_setting(db, "pagerduty_key", "routing-key")
    db.commit()
    record_results(db, row, SOURCE, [])  # a first run, so later ones may alert
    db.commit()
    return row


def _critical(name: str) -> FindingIn:
    return FindingIn(
        check_id=f"test.{name}",
        category=Category.security,
        severity=Severity.critical,
        title=f"{name} is wide open",
        location=f"https://shop.example/{name}",
    )


def _see(db: Session, app: App, *names: str) -> None:
    """One run of the check that sees exactly these issues."""
    record_results(db, app, SOURCE, [_critical(n) for n in names])
    db.commit()


def _work(db: Session) -> None:
    while run_one(db):
        pass
    db.expire_all()


def _events(route: respx.Route) -> list[dict[str, Any]]:
    return [json.loads(call.request.content) for call in route.calls]


def _alert(db: Session) -> Alert:
    alert = db.scalar(select(Alert).where(Alert.kind == "new_critical"))
    assert alert is not None
    return alert


@respx.mock
def test_a_fixed_issue_resolves_the_incident_it_opened(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin")
    _work(db)
    alert = _alert(db)
    assert alert.delivery["pagerduty"] == "sent"
    _see(db, app)  # the next run no longer sees it
    assert alert.delivery["pagerduty"] == pages.RESOLVING
    _work(db)
    opened, closed = _events(route)
    assert opened["event_action"] == "trigger" and closed["event_action"] == "resolve"
    assert opened["dedup_key"] == closed["dedup_key"] == f"secflash-alert-{alert.id}"
    assert "payload" not in closed
    assert _alert(db).delivery["pagerduty"] == pages.RESOLVED


@respx.mock
def test_a_grouped_alert_waits_until_all_its_issues_are_closed(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin", "backup")
    _work(db)
    alert = _alert(db)
    assert len(alert.finding_ids) == 2
    _see(db, app, "backup")
    _work(db)
    assert len(route.calls) == 1 and _alert(db).delivery["pagerduty"] == "sent"
    _see(db, app)
    _work(db)
    assert [e["event_action"] for e in _events(route)] == ["trigger", "resolve"]


@respx.mock
@pytest.mark.parametrize("action", ["fix", "ignore", "expect"])
def test_closing_the_issue_by_hand_resolves_too(db: Session, app: App, action: str) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin")
    _work(db)
    finding = db.scalar(select(Finding).where(Finding.app_id == app.id))
    assert finding is not None
    assert bulk(db, action, [finding.id], "known").changed == 1
    db.commit()
    _work(db)
    assert [e["event_action"] for e in _events(route)] == ["trigger", "resolve"]


@respx.mock
def test_an_issue_that_comes_back_opens_a_new_incident(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin")
    _work(db)
    _see(db, app)
    _work(db)
    _see(db, app, "admin")
    _work(db)
    first, _, again = _events(route)
    assert again["event_action"] == "trigger" and again["dedup_key"] != first["dedup_key"]


@respx.mock
def test_nothing_is_resolved_that_never_paged(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "")
    _see(db, app, "admin")
    _work(db)
    set_setting(db, "pagerduty_key", "routing-key")
    _see(db, app)
    _work(db)
    assert not route.called
    assert db.scalar(select(Job).where(Job.kind == pages.KIND)) is None


@respx.mock
def test_a_down_alert_is_left_to_its_back_up_alert(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    down = FindingIn(
        check_id="uptime.down",
        category=Category.uptime,
        severity=Severity.critical,
        title="App is down",
        location="https://shop.example/",
    )
    record_results(db, app, "uptime", [down])
    db.commit()
    _work(db)
    record_results(db, app, "uptime", [])
    db.commit()
    _work(db)
    events = _events(route)
    assert [e["event_action"] for e in events] == ["trigger", "resolve"]
    assert {e["dedup_key"] for e in events} == {f"secflash-app-{app.id}"}
    assert db.scalar(select(Job).where(Job.kind == pages.KIND)) is None


@respx.mock
def test_a_resolve_is_sent_once_and_retried_when_pagerduty_is_away(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin")
    _work(db)
    alert = _alert(db)
    _see(db, app)
    route.mock(return_value=httpx.Response(503))
    with httpx.Client() as c, pytest.raises(httpx.HTTPStatusError):
        deliver_job.resolve_page(db, alert.id, c)
    db.rollback()
    assert _alert(db).delivery["pagerduty"] == pages.RESOLVING
    route.mock(return_value=httpx.Response(202))
    with httpx.Client() as c:
        assert deliver_job.resolve_page(db, alert.id, c) is True
        assert deliver_job.resolve_page(db, alert.id, c) is False
    assert [e["event_action"] for e in _events(route)] == ["trigger", "resolve", "resolve"]


@respx.mock
def test_a_retried_delivery_does_not_reopen_a_resolved_incident(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin")
    _work(db)
    alert = _alert(db)
    _see(db, app)
    _work(db)
    with httpx.Client() as c:
        deliver_job.deliver(db, alert.id, c)
    assert [e["event_action"] for e in _events(route)] == ["trigger", "resolve"]


@respx.mock
def test_a_bundle_pages_per_alert_with_each_alerts_own_key(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    held = [
        Alert(kind="new_critical", title="Shop: 1 new critical issue", severity="critical"),
        Alert(kind="new_script", title="Shop: new script", severity="medium"),
        Alert(kind="app_up", title="Shop is back up", app_id=None),
    ]
    db.add_all(held)
    db.commit()
    msg = deliver_job.bundle_message(held, {a.id: "quiet" for a in held})
    with httpx.Client() as c:
        assert deliver_job.send_pagerduty(db, msg, c) == "sent"
    sent = _events(route)
    assert [(e["event_action"], e["dedup_key"]) for e in sent] == [
        ("trigger", f"secflash-alert-{held[0].id}"),
        ("resolve", "secflash-app-None"),
    ]
    assert sent[0]["payload"]["summary"] == "Shop: 1 new critical issue"


@respx.mock
def test_a_test_aimed_at_pagerduty_pages_and_one_for_every_channel_does_not(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    aimed = Alert(kind="test", title="Test alert")
    broad = Alert(kind="test", title="Test alert")
    db.add_all([aimed, broad])
    db.commit()
    with httpx.Client() as c:
        assert deliver_job.deliver(db, aimed.id, c, only="pagerduty")["pagerduty"] == "sent"
        assert deliver_job.deliver(db, broad.id, c)["pagerduty"] == "skipped"
    assert [(e["event_action"], e["dedup_key"]) for e in _events(route)] == [
        ("trigger", f"secflash-alert-{aimed.id}")
    ]


@respx.mock
def test_a_bundle_with_nothing_urgent_pages_nobody(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    held = [Alert(kind="new_script", title="Shop: new script", severity="medium")]
    db.add_all(held)
    db.commit()
    with httpx.Client() as c:
        msg = deliver_job.bundle_message(held, {a.id: "rate" for a in held})
        assert deliver_job.send_pagerduty(db, msg, c) == "skipped"
    assert not route.called


@respx.mock
def test_a_snoozed_issue_keeps_the_incident_open(db: Session, app: App) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    _see(db, app, "admin", "backup")
    _work(db)
    first, _ = db.scalars(select(Finding).where(Finding.app_id == app.id).order_by(Finding.id))
    until = utcnow().date() + timedelta(days=3)
    assert bulk(db, "snooze", [first.id], until=until).changed == 1
    db.commit()
    _see(db, app)  # a scan fixes the other one; the snoozed one is not closed
    _work(db)
    assert len(route.calls) == 1 and _alert(db).delivery["pagerduty"] == "sent"
