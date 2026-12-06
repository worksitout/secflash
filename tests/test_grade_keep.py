"""Test that an outside grade (Mozilla Observatory) that can't be fetched this time keeps the
open grade issue instead of closing it and alerting "fixed" (then "came back" next scan).

Uses: worker.jobs.security.headers, the fake test site. Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

import worker.jobs.security.headers as hdr
from app.models import Finding
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.main import run_one


def test_missing_observatory_grade_keeps_the_issue(
    db: Session, allow_local: None, bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    grade: dict[str, str | None] = {"g": "F"}
    monkeypatch.setattr(
        hdr, "fetch_observatory", lambda host: hdr.observatory_finding(grade["g"], 0, "u", host)
    )

    def scan() -> str:
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]})
        while run_one(db):
            pass
        db.expire_all()
        return db.query(Finding).filter_by(check_id="headers.observatory").one().status

    assert scan() == "open"
    grade["g"] = None  # Observatory down this time
    assert scan() == "open"
    grade["g"] = "A+"
    assert scan() == "fixed"
