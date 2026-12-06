"""Tests for the DMARC reports API: an admin saves the report mailbox and the password never comes
back (it is stored encrypted, kept when left out, and an empty one is refused), what can't work is
refused (an internal host, a folder with odd letters, another reading interval), members can't see
or change the mailbox but can read the results, Test the connection queues one job, and the
results add up the stored rows into figures, days, senders and mail providers.

Uses: tests (helpers, threat_fakes), app.models, app.services.dmarc. Used by: pytest.
"""

from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from app.models import App, DmarcMailbox, DmarcRecord, DmarcReport, Job
from app.services import dmarc
from tests.helpers import client, invite_user, setup_admin
from tests.threat_fakes import add_app

PASSWORD = "imap-password-never-shown"
BOX = {
    "host": "imap.harborgoods.example",
    "port": 993,
    "username": "dmarc-reports",
    "password": PASSWORD,
    "folder": "DMARC",
    "every_hours": 1,
    "move_done": False,
    "alert_unknown": True,
}


def test_save_and_read_the_mailbox_without_the_password(db: Session) -> None:
    app = add_app(db)
    c = client()
    setup_admin(c)
    url = f"/api/apps/{app.id}/dmarc/mailbox"
    assert c.get(url).json() is None
    saved = c.put(url, json=BOX)
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["password_set"] is True and "password" not in body
    assert body["host"] == "imap.harborgoods.example" and body["folder"] == "DMARC"
    for answer in (saved.text, c.get(url).text, c.get(f"/api/apps/{app.id}/dmarc").text):
        assert PASSWORD not in answer
    row = db.get(DmarcMailbox, app.id)
    assert row is not None and row.password_enc and PASSWORD not in row.password_enc
    assert dmarc.password(row) == PASSWORD
    # Left out: kept. Empty: refused.
    kept = c.put(url, json={**BOX, "password": None, "every_hours": 24})
    assert kept.status_code == 200 and kept.json()["password_set"]
    assert kept.json()["every_hours"] == 24
    assert c.put(url, json={**BOX, "password": ""}).status_code == 422
    assert c.delete(url).status_code == 204
    assert c.get(url).json() is None


@pytest.mark.parametrize(
    ("change", "word"),
    [
        ({"host": "localhost"}, "can't connect"),
        ({"host": "imap.internal"}, "can't connect"),
        ({"host": "10.0.0.5"}, "can't connect"),
        ({"host": ""}, "IMAP server"),
        ({"folder": "Rapports reçus"}, "folder"),
        ({"every_hours": 3}, "every hour"),
        ({"username": "a\nb"}, "one line"),
    ],
)
def test_refuses_what_cant_work(db: Session, change: dict[str, object], word: str) -> None:
    app = add_app(db)
    c = client()
    setup_admin(c)
    r = c.put(f"/api/apps/{app.id}/dmarc/mailbox", json={**BOX, **change})
    assert r.status_code == 422 and word in r.text


def test_a_new_mailbox_needs_a_password(db: Session) -> None:
    app = add_app(db)
    c = client()
    setup_admin(c)
    r = c.put(f"/api/apps/{app.id}/dmarc/mailbox", json={**BOX, "password": None})
    assert r.status_code == 422 and "password" in r.text


def test_members_read_results_but_not_the_mailbox(db: Session) -> None:
    app = add_app(db)
    admin = client()
    setup_admin(admin)
    admin.put(f"/api/apps/{app.id}/dmarc/mailbox", json=BOX)
    member, _ = invite_user(admin)
    url = f"/api/apps/{app.id}/dmarc/mailbox"
    assert member.get(url).status_code == 403
    assert member.put(url, json=BOX).status_code == 403
    assert member.post(f"{url}/test").status_code == 403
    assert member.delete(url).status_code == 403
    results = member.get(f"/api/apps/{app.id}/dmarc")
    assert results.status_code == 200
    assert results.json()["mailbox"] == {
        "host": "imap.harborgoods.example",
        "folder": "DMARC",
        "read_at": None,
        "read_status": None,
        "read_error": "",
    }
    assert "dmarc-reports" not in results.text  # the user name stays in the settings


def test_test_the_connection_queues_one_job(db: Session) -> None:
    app = add_app(db)
    c = client()
    setup_admin(c)
    url = f"/api/apps/{app.id}/dmarc/mailbox"
    assert c.post(f"{url}/test").status_code == 409  # nothing saved yet
    c.put(url, json=BOX)
    first = c.post(f"{url}/test")
    assert first.status_code == 200 and first.json()["test_status"] == "queued"
    c.post(f"{url}/test")
    jobs = db.query(Job).filter_by(kind=dmarc.TEST_KIND).all()
    assert len(jobs) == 1 and jobs[0].payload == {"app_id": app.id}
    assert PASSWORD not in repr(jobs[0].payload)


def _report(db: Session, app: App, org: str, rid: str, day: date) -> DmarcReport:
    at = datetime(day.year, day.month, day.day, tzinfo=UTC)
    report = DmarcReport(
        app_id=app.id,
        org=org,
        report_id=rid,
        domain="harborgoods.example",
        policy="quarantine",
        day=day,
        begin_at=at,
        end_at=at + timedelta(days=1),
    )
    db.add(report)
    db.flush()
    return report


def _row(report: DmarcReport, ip: str, count: int, ok: bool, **over: object) -> DmarcRecord:
    fields: dict[str, object] = {
        "report_id": report.id,
        "app_id": report.app_id,
        "day": report.day,
        "org": report.org,
        "source_ip": ip,
        "count": count,
        "spf_aligned": ok,
        "dkim_aligned": ok,
        "disposition": "none" if ok else "quarantine",
        **over,
    }
    return DmarcRecord(**fields)


def test_results_add_up_the_rows(db: Session) -> None:
    app = add_app(db)
    today = datetime.now(UTC).date()
    google = _report(db, app, "google.com", "1", today - timedelta(days=1))
    microsoft = _report(db, app, "Microsoft", "2", today - timedelta(days=2))
    old = _report(db, app, "google.com", "3", today - timedelta(days=40))
    db.add_all(
        [
            _row(google, "209.85.220.41", 100, True, service="Google Workspace"),
            _row(google, "185.220.101.43", 20, False, country="DE"),
            _row(microsoft, "209.85.220.42", 50, True, service="Google Workspace"),
            _row(old, "209.85.220.41", 999, True, service="Google Workspace"),
        ]
    )
    db.commit()
    c = client()
    setup_admin(c)
    body = c.get(f"/api/apps/{app.id}/dmarc").json()
    assert body["domain"] == "harborgoods.example" and body["days"] == 30
    assert (body["reports"], body["providers"], body["reports_ever"]) == (2, 2, 3)
    assert (body["messages"], body["passed"], body["failed"]) == (170, 150, 20)
    assert (body["known"], body["unknown"]) == (1, 1)
    assert len(body["daily"]) == 30 and body["daily"][-1]["day"] == today.isoformat()
    assert body["daily"][-2] == {
        "day": (today - timedelta(days=1)).isoformat(),
        "passed": 100,
        "failed": 20,
    }
    first, second = body["senders"]
    assert first["name"] == "Google Workspace" and first["addresses"] == 2
    assert first["messages"] == 150 and first["service"] is True
    assert second["name"] == "" and second["known"] is False
    assert second["where"] == "185.220.101.43" and second["quarantined"] == 20
    assert second["country"] == "DE"
    assert body["reporters"] == [
        {"org": "google.com", "reports": 1},
        {"org": "Microsoft", "reports": 1},
    ]
    assert c.get(f"/api/apps/{app.id}/dmarc?days=90").json()["messages"] == 1169
    assert c.get(f"/api/apps/{app.id}/dmarc?days=14").status_code == 422
