"""Tests for issues that come back: an issue that flips between fixed and came back is told at most
once per 7 days, the issues of one app that come back in one check run are one alert (worst first,
shared titles counted), an outage that comes back keeps its own alert, and the same
title for the same app within a day folds into the first alert even when the issues differ.

Uses: app.services (alerts, findings), core.findings. Used by: pytest.
"""

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Finding
from app.services.alerts import CAME_BACK, CAME_BACK_QUIET, create_alert
from app.services.findings import record_results
from app.services.projects import default_project
from core.findings import Category, FindingIn, Severity

SECRET = "code.secret.generic-password"
TITLE = "A generic-password is in data/static/users.yml"


def _app(db: Session) -> App:
    row = App(
        project_id=default_project(db).id,
        name="juice-shop",
        url="https://juice.example",
        host="juice.example",
    )
    db.add(row)
    db.commit()
    return row


def _f(check: str, loc: str, sev: Severity = Severity.medium, title: str = "") -> FindingIn:
    return FindingIn(
        check_id=check, category=Category.code, severity=sev, title=title or check, location=loc
    )


def _keys(lines: tuple[int, ...]) -> list[FindingIn]:
    """Keys on these lines of one file: one issue each, all with the same title."""
    return [_f(SECRET, f"upload/data/static/users.yml:{n}", title=TITLE) for n in lines]


def _came_back(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == CAME_BACK).order_by(Alert.id)))


def _age(db: Session, alert: Alert, by: timedelta) -> None:
    alert.at -= by
    db.commit()


def test_an_issue_that_keeps_coming_back_is_told_once_per_week(db: Session) -> None:
    app = _app(db)
    key = [_f("keys.thing", "app.js:1")]
    record_results(db, app, "code", key)
    for _ in range(4):  # fixed, back, fixed, back... on every upload
        record_results(db, app, "code", [])
        record_results(db, app, "code", key)
    (alert,) = _came_back(db)
    assert alert.title == "juice-shop: keys.thing (came back)" and alert.repeats == 1
    # Six days later it flips again: still nothing new.
    _age(db, alert, timedelta(days=6))
    record_results(db, app, "code", [])
    record_results(db, app, "code", key)
    assert len(_came_back(db)) == 1
    # A week after the alert, it may say so again.
    _age(db, alert, CAME_BACK_QUIET - timedelta(days=6))
    record_results(db, app, "code", [])
    record_results(db, app, "code", key)
    assert len(_came_back(db)) == 2


def test_issues_that_come_back_in_one_run_are_one_alert(db: Session) -> None:
    app = _app(db)
    keys = _keys((3, 7, 12))
    other = _f("headers.csp_missing", "https://juice.example/", Severity.critical, "CSP missing")
    record_results(db, app, "code", [*keys, other])
    record_results(db, app, "code", [])
    record_results(db, app, "code", [*keys, other])
    (alert,) = _came_back(db)
    assert alert.title == "juice-shop: 4 issues came back"
    assert alert.message == f"CSP missing; {TITLE} (3 issues)"
    # Worst first: the alert carries the critical one's severity and opens on it.
    critical = db.scalars(select(Finding).where(Finding.check_id == "headers.csp_missing")).one()
    assert alert.severity == "critical" and alert.finding_id == critical.id
    assert len(alert.finding_ids) == 4


def test_an_issue_told_this_week_is_left_out_of_the_next_group(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "code", _keys((3,)))
    record_results(db, app, "code", [])
    record_results(db, app, "code", _keys((3,)))
    (first,) = _came_back(db)
    _age(db, first, timedelta(days=2))  # past the fold window, inside the week
    record_results(db, app, "code", _keys((3, 7, 12)))
    record_results(db, app, "code", [])
    record_results(db, app, "code", _keys((3, 7, 12)))
    first_again, second = _came_back(db)
    assert first_again.id == first.id and first.repeats == 1
    assert second.title == "juice-shop: 2 issues came back"
    assert second.message == f"{TITLE} (2 issues)"
    assert first.finding_id not in second.finding_ids


def test_an_outage_that_comes_back_keeps_its_own_alert(db: Session) -> None:
    app = _app(db)
    down = _f("uptime.down", "https://juice.example/", Severity.critical, "Site is down")
    record_results(db, app, "uptime", [down])
    record_results(db, app, "uptime", [])
    record_results(db, app, "uptime", [down])
    kinds = [a.kind for a in db.scalars(select(Alert).order_by(Alert.id))]
    assert kinds == ["app_down", "app_up", "app_down"]
    assert _came_back(db) == []


def test_the_same_title_folds_whichever_issue_it_is_about(db: Session) -> None:
    # The root cause of ten "came back" alerts with one title: each was another issue (another
    # line of the same file), and the fold matched on the issue as well as the title.
    app = _app(db)
    record_results(db, app, "code", _keys((3, 7)))
    a, b = db.scalars(select(Finding).order_by(Finding.id)).all()
    first = create_alert(db, "new_leak", f"juice-shop: {TITLE}", app=app, finding=a)
    again = create_alert(db, "new_leak", f"juice-shop: {TITLE}", app=app, finding=b)
    db.commit()
    assert again.id == first.id
    (row,) = db.scalars(select(Alert).where(Alert.kind == "new_leak"))
    assert row.repeats == 2 and row.finding_ids == [a.id, b.id]
    # Another app, or the same title a day later, is its own alert.
    _age(db, row, timedelta(days=1, minutes=1))
    later = create_alert(db, "new_leak", f"juice-shop: {TITLE}", app=app, finding=b)
    db.commit()
    assert later.id != first.id
    assert utcnow() - later.at < timedelta(minutes=1)
