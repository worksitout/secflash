"""Tests, with the database, for the first code scan that rates data paths: an open issue that
rises to critical only because SecFlash now rates it so (core.findings.QUIET_RISE) is stored as
critical but is not "got worse": no alert, a snoozed one sleeps on, and the flag itself is never
stored. A rise without the flag still alerts as before.

Uses: app.services (findings, snooze), core.findings, tests.helpers. Used by: pytest.
"""

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Finding
from app.services import snooze
from app.services.findings import record_results
from core.findings import QUIET_RISE, Category, FindingIn, Severity
from tests.helpers import client, setup_admin


def _code(file: str, severity: Severity, quiet: bool = False) -> FindingIn:
    evidence: dict[str, object] = {"category": "sql", "file": file, "lines": [9]}
    if quiet:
        evidence[QUIET_RISE] = True
    return FindingIn(
        check_id="code.pattern.sql",
        category=Category.code,
        severity=severity,
        title=f"SQL built from strings in {file}:9",
        location=f"me/shop/{file}",
        evidence=evidence,
    )


def _app(db: Session) -> App:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    return app


def _one(db: Session, file: str) -> Finding:
    found = db.scalar(select(Finding).where(Finding.location == f"me/shop/{file}"))
    assert found is not None
    return found


def test_a_quiet_rise_is_stored_without_an_alert_or_the_flag(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "code_scan", [_code("a.py", Severity.medium)])
    db.commit()
    out = record_results(db, app, "code_scan", [_code("a.py", Severity.critical, quiet=True)])
    db.commit()
    assert not out.worsened and len(out.still_open) == 1
    found = _one(db, "a.py")
    assert found.severity == "critical" and found.status == "open"
    assert QUIET_RISE not in (found.evidence or {})
    assert db.scalar(select(Alert).where(Alert.kind == "issue_worse")) is None


def test_a_snoozed_issue_sleeps_on_through_a_quiet_rise(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "code_scan", [_code("b.py", Severity.medium)])
    db.commit()
    found = _one(db, "b.py")
    snooze.apply(found, (utcnow() + timedelta(days=7)).date(), "later")
    db.commit()
    record_results(db, app, "code_scan", [_code("b.py", Severity.critical, quiet=True)])
    db.commit()
    db.expire_all()
    assert found.status == "snoozed"
    assert db.scalar(select(Alert).where(Alert.kind == "issue_worse")) is None


def test_a_rise_without_the_flag_still_alerts(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "code_scan", [_code("c.py", Severity.medium)])
    db.commit()
    out = record_results(db, app, "code_scan", [_code("c.py", Severity.critical)])
    db.commit()
    assert [f.id for f in out.worsened] == [_one(db, "c.py").id]
    alert = db.scalar(select(Alert).where(Alert.kind == "issue_worse"))
    assert alert is not None and "is now critical" in alert.title


def test_a_new_critical_with_the_flag_is_still_new(db: Session) -> None:
    # The flag only quiets a rise: a finding seen for the first time is new as always.
    app = _app(db)
    record_results(db, app, "code_scan", [_code("old.py", Severity.medium)])
    db.commit()
    out = record_results(
        db,
        app,
        "code_scan",
        [_code("old.py", Severity.medium), _code("d.py", Severity.critical, quiet=True)],
    )
    db.commit()
    assert [f.location for f in out.new] == ["me/shop/d.py"]
    assert QUIET_RISE not in (_one(db, "d.py").evidence or {})
