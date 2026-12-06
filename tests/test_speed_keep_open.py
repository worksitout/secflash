"""Tests that speed issues are only closed by a run that measured them: a desktop run doesn't
close a mobile issue, a run without the performance category doesn't close lab issues, and no
Google key closes nothing. Google's APIs are mocked; DNS is not needed.

Uses: worker.jobs.speed, respx, the db fixture. Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, AppPage, Finding
from app.services.projects import default_project
from tests.helpers import client, setup_admin
from tests.test_speed import psi
from worker.jobs.speed import CRUX_URL, PSI_URL
from worker.main import run_one


def _lcp(db: Session) -> Finding:
    db.expire_all()
    return db.query(Finding).filter_by(check_id="speed.lcp").one()


@respx.mock
def test_speed_issues_close_only_when_measured(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("worker.jobs.speed.check_url_resolved", lambda *_a, **_k: ["1.2.3.4"])
    c = client()
    setup_admin(c)
    assert c.put("/api/settings", json={"google_api_key": "AIzaFAKE"}).status_code == 200
    app = App(
        project_id=default_project(db).id, name="x", url="https://example.com", host="example.com"
    )
    app.pages.append(AppPage(url="https://example.com/", label="Home"))
    db.add(app)
    db.commit()
    slow = {"v": True}
    respx.get(PSI_URL).mock(
        side_effect=lambda _r: httpx.Response(
            200, json=psi(0.4, 6000) if slow["v"] else psi(0.99, 1000)
        )
    )
    respx.post(CRUX_URL).mock(return_value=httpx.Response(404, json={}))

    def scan(**options: Any) -> None:
        c.post(
            "/api/scans",
            json={"app_id": app.id, "kinds": ["speed"], "options": {"speed": options}},
        )
        while run_one(db):
            pass

    scan(strategy="mobile")
    assert _lcp(db).status == "open"
    slow["v"] = False
    scan(strategy="desktop")  # fast on desktop says nothing about mobile
    assert _lcp(db).status == "open"
    scan(strategy="mobile", categories=["accessibility"])  # performance not measured
    assert _lcp(db).status == "open"
    assert c.put("/api/settings", json={"google_api_key": ""}).status_code == 200
    scan(strategy="mobile")  # no key: nothing measured
    assert _lcp(db).status == "open"
    assert c.put("/api/settings", json={"google_api_key": "AIzaFAKE"}).status_code == 200
    scan(strategy="mobile")
    assert _lcp(db).status == "fixed"
