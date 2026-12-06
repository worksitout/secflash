"""Tests that a host block shows on the scan: the headers check against the fake site posing as
Vercel with its firewall already challenging, so the scan is marked unreliable and no header
issue is judged from (or closed by) the block page.

Uses: worker.jobs.security.headers, the fake test site, the api. Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

from app.models import CheckResult, Finding
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.security import headers as hdr
from worker.main import run_one


def test_a_blocked_headers_check_marks_the_scan(
    db: Session, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hdr, "fetch_observatory", lambda host: None)
    with FakeSite("bad", vendor="vercel", block_after=0) as site:
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]}).json()["id"]
        while run_one(db):
            pass
    scan = c.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "done"
    note = scan["summary"]["host_blocked"]
    assert (note["vendor"], note["kind"], note["check"]) == ("Vercel", "challenge", "headers")
    # The block page's headers aren't the app's: nothing is reported from them.
    assert db.query(Finding).filter_by(app_id=app_id, source="headers").count() == 0
    result = db.query(CheckResult).filter_by(app_id=app_id, source="headers").one()
    assert result.data["blocked_pages"] == [site.url + "/"]
    # The report carries the same summary for its note.
    report = c.get(f"/api/reports/{scan_id}").json()
    assert report["scan"]["summary"]["host_blocked"]["vendor"] == "Vercel"


def test_an_unblocked_scan_has_no_note(
    db: Session, allow_local: None, good_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hdr, "fetch_observatory", lambda host: None)
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": good_app.url}).json()["id"]
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["headers"]}).json()["id"]
    while run_one(db):
        pass
    assert "host_blocked" not in c.get(f"/api/scans/{scan_id}").json()["summary"]
