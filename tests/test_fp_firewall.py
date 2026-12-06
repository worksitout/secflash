"""A firewall's challenge page is not an outage and not the app: uptime.down doesn't open on one,
an old page visit that was a challenge page isn't a good visit, and findings on a firewall's own
challenge path close.

Uses: core.host_block, app.services (check_results, findings), app.routes.uptime. Used by: pytest.
"""

from collections.abc import Iterator

import pytest
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding
from app.services.check_results import latest_good
from app.services.findings import record_results
from app.services.projects import default_project
from core.config import get_settings
from core.findings import Category, FindingIn, FindingStatus, Severity
from core.host_block import HostBlock, is_challenge_path, page_data_is_blocked
from tests.helpers import client, setup_admin

VERCEL = "/.well-known/vercel/security/static/challenge.v2.min.js"


def _app(db: Session) -> App:
    app = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
    )
    db.add(app)
    db.commit()
    return app


def test_challenge_paths_and_old_blocked_pages() -> None:
    assert is_challenge_path("https://x.example" + VERCEL)
    assert is_challenge_path("me.example/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1")
    assert not is_challenge_path("https://x.example/api/users")
    blocked = {"status": 403, "scripts": [{"url": "https://x.example" + VERCEL}]}
    fine = {"status": 200, "scripts": [{"url": "https://x.example/_next/app.js"}]}
    assert page_data_is_blocked([blocked])
    assert not page_data_is_blocked([blocked, fine])
    assert not page_data_is_blocked([])  # no pages: nothing to say


def test_an_old_unmarked_challenge_visit_is_not_a_good_visit(db: Session) -> None:
    app = _app(db)
    good = CheckResult(
        app_id=app.id, source="page_visit", data={"pages": [{"status": 200, "scripts": []}]}
    )
    db.add(good)
    db.commit()
    old_block = CheckResult(
        app_id=app.id,
        source="page_visit",
        data={"pages": [{"status": 403, "scripts": [{"url": "https://shop.example" + VERCEL}]}]},
    )
    db.add(old_block)
    db.commit()
    got = latest_good(db, app.id, "page_visit")
    assert got is not None and got.id == good.id  # skips the newer, unmarked challenge visit
    db.delete(good)
    db.commit()
    assert latest_good(db, app.id, "page_visit") is None


def test_findings_on_a_challenge_path_close_even_when_the_check_is_unchecked(db: Session) -> None:
    app = _app(db)
    loc = "https://shop.example" + VERCEL
    item = FindingIn(
        check_id="re.overexposed_response",
        category=Category.security,
        severity=Severity.medium,
        title="x",
        location=loc,
    )
    other = item.model_copy(update={"location": "https://shop.example/api/me"})
    record_results(db, app, "re_probe", [item, other])
    db.commit()
    # A later run that could not look at this check keeps the app's own address, not the firewall's.
    record_results(db, app, "re_probe", [], unchecked_checks=["re.overexposed_response"])
    db.commit()
    rows = {f.location: f.status for f in db.query(Finding).filter_by(app_id=app.id)}
    assert rows[loc] == FindingStatus.fixed
    assert rows["https://shop.example/api/me"] == FindingStatus.open


@pytest.fixture
def hook_token(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("GATUS_WEBHOOK_TOKEN", "tok")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_a_challenge_page_does_not_open_uptime_down(
    db: Session, hook_token: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.routes import uptime as routes

    c = client()
    setup_admin(c)
    app = _app(db)
    auth = {"Authorization": "Bearer tok"}
    hit = {"endpoint": f"app-{app.id}", "state": "triggered"}
    block = HostBlock("Vercel", "challenge", "x")
    monkeypatch.setattr(routes, "firewall_answer", lambda _a: block)
    c.post("/api/hooks/gatus", json=hit, headers=auth)
    assert db.query(Finding).filter_by(app_id=app.id, check_id="uptime.down").count() == 0
    monkeypatch.setattr(routes, "firewall_answer", lambda _a: None)
    c.post("/api/hooks/gatus", json=hit, headers=auth)
    down = db.query(Finding).filter_by(app_id=app.id, check_id="uptime.down").one()
    assert down.status == FindingStatus.open
    # A challenge on a later alert leaves the open finding alone (neither up nor down proven).
    monkeypatch.setattr(routes, "firewall_answer", lambda _a: block)
    c.post("/api/hooks/gatus", json=hit, headers=auth)
    db.refresh(down)
    assert down.status == FindingStatus.open
