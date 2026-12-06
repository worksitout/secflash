"""Tests for what the App Overview tiles are based on: the newest result of each tile's checks and
its scan, the open issues it counts, the score change between the last two scored scans, and the
speed tile's device (mobile first).

Uses: app.models, the API client. Used by: pytest.
"""

from datetime import timedelta

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import CheckResult, Finding, Scan, SpeedRun
from tests.helpers import client, setup_admin


def _scan(db: Session, app_id: int, groups: dict[str, int], hours_ago: float) -> Scan:
    s = Scan(
        app_id=app_id,
        kind="custom",
        trigger="manual",
        status="done",
        summary={"report_scores": {"groups": groups, "overall": 80}},
        created_at=utcnow() - timedelta(hours=hours_ago),
        finished_at=utcnow() - timedelta(hours=hours_ago),
    )
    db.add(s)
    db.flush()
    return s


def test_tile_basis(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    old = _scan(db, app_id, {"security": 70, "speed": 90, "email": 80}, hours_ago=48)
    new = _scan(db, app_id, {"security": 78, "speed": 85}, hours_ago=2)
    # A re-check after it keeps no group scores of its own and must not count as "the last scan".
    db.add(Scan(app_id=app_id, kind="recheck", trigger="recheck", status="done", summary={}))
    db.add(
        CheckResult(
            app_id=app_id,
            scan_id=old.id,
            source="headers",
            data={},
            at=utcnow() - timedelta(hours=48),
        )
    )
    db.add(
        CheckResult(
            app_id=app_id,
            scan_id=new.id,
            source="tls",
            data={},
            at=utcnow() - timedelta(hours=2),
        )
    )
    db.add(SpeedRun(app_id=app_id, scan_id=new.id, page_url="https://shop.example/", score=85))
    db.add(
        SpeedRun(
            app_id=app_id,
            scan_id=new.id,
            page_url="https://shop.example/",
            strategy="desktop",
            score=99,
        )
    )
    for i, (cat, sev) in enumerate([("security", "medium"), ("privacy", "info"), ("re", "info")]):
        db.add(
            Finding(
                app_id=app_id,
                fingerprint=f"fp-{i}",
                source="headers",
                check_id=f"x.{i}",
                category=cat,
                severity=sev,
                title="t",
            )
        )
    db.commit()

    basis = c.get(f"/api/apps/{app_id}/summary").json()["basis"]
    sec = basis["security"]
    # The newest of the Security group's results is the tls one from the latest scan.
    assert sec["scan_id"] == new.id
    assert sec["open"] == 2  # security and privacy count toward the security score
    assert sec["delta"] == 8 and sec["since_scan_id"] == old.id
    assert basis["speed"]["strategy"] == "mobile" and basis["speed"]["delta"] == -5
    assert "delta" not in basis["email"]  # the latest scan didn't score email
    assert basis["email"]["at"] is None  # no email check has run
    assert basis["re_exposure"]["open"] == 1
    assert basis["ssl"]["scan_id"] == new.id
