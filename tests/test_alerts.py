"""Tests for alerts: which findings fire, first-scan quiet, grouping, app down/up via the
Gatus hook, delivery by webhook (json and ntfy) and email, and the feed API.

Uses: app.services.alerts, worker.jobs.deliver, respx. Used by: pytest.
"""

from unittest import mock

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import Alert, App, Scan
from app.services.alerts import CHANNELS
from app.services.findings import record_results
from app.services.projects import default_project
from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from worker.jobs.deliver import deliver
from worker.main import run_one


def _app(db: Session) -> App:
    s = App(
        project_id=default_project(db).id,
        name="shop",
        url="https://shop.example",
        host="shop.example",
    )
    db.add(s)
    db.commit()
    return s


def _f(check: str, sev: Severity = Severity.critical, loc: str = "x") -> FindingIn:
    return FindingIn(
        check_id=check, category=Category.security, severity=sev, title=check, location=loc
    )


def _scan(db: Session, app: App, trigger: str) -> Scan:
    s = Scan(app_id=app.id, kind="full", trigger=trigger)
    db.add(s)
    db.flush()
    return s


def test_kinds_and_grouping(db: Session) -> None:
    app = _app(db)
    scan = _scan(db, app, "schedule")
    record_results(
        db,
        app,
        "x",
        [
            _f("headers.hsts_missing"),
            _f("exposed.env"),
            _f("keys.aws-access-token"),
            _f("headers.csp_missing", Severity.medium),
        ],
        scan=scan,
    )
    kinds = sorted(a.kind for a in db.query(Alert).all())
    assert kinds == ["new_critical", "new_leak"]
    grouped = db.query(Alert).filter_by(kind="new_critical").one()
    assert "2 new critical issues" in grouped.title


def test_first_scan_is_quiet(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "x", [_f("headers.hsts_missing")], scan=_scan(db, app, "first"))
    assert db.query(Alert).count() == 0


def test_first_scan_over_mcp_is_quiet_too(db: Session) -> None:
    # MCP scans keep trigger "mcp" (to show who started them); the app's first one stays quiet.
    app = _app(db)
    record_results(db, app, "x", [_f("headers.hsts_missing")], scan=_scan(db, app, "mcp"))
    assert db.query(Alert).count() == 0
    record_results(db, app, "x", [_f("headers.csp_missing")], scan=_scan(db, app, "mcp"))
    assert [a.kind for a in db.query(Alert).all()] == ["new_critical"]


def test_came_back_and_disabled_kinds(db: Session) -> None:
    app = _app(db)
    record_results(db, app, "x", [_f("a", Severity.medium)])
    record_results(db, app, "x", [])
    record_results(db, app, "x", [_f("a", Severity.medium)])
    assert [a.kind for a in db.query(Alert).all()] == ["issue_came_back"]
    from app.services.settings import set_setting

    set_setting(db, "alerts_enabled", "app_down")
    record_results(db, app, "x", [])
    record_results(db, app, "x", [_f("a", Severity.medium)])
    assert db.query(Alert).count() == 1


def test_repeat_outage_follows_the_app_down_switch(db: Session) -> None:
    # A second outage is the same finding "coming back"; it must obey "App down",
    # not "Issue came back".
    from app.services.settings import set_setting

    app = _app(db)
    down = _f("uptime.down")
    set_setting(db, "alerts_enabled", "app_down")
    record_results(db, app, "uptime", [down])
    record_results(db, app, "uptime", [])
    record_results(db, app, "uptime", [down])
    assert [a.kind for a in db.query(Alert).all()] == ["app_down", "app_down"]
    set_setting(db, "alerts_enabled", "issue_came_back")
    record_results(db, app, "uptime", [])
    record_results(db, app, "uptime", [down])
    assert db.query(Alert).count() == 2


@pytest.fixture
def tok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATUS_WEBHOOK_TOKEN", "tok")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@respx.mock
def test_down_up_and_webhook_delivery(db: Session, tok: None) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"webhook_url": "https://hooks.example/x"})
    app = _app(db)
    hook = respx.post("https://hooks.example/x").mock(return_value=httpx.Response(200))
    # The re-check of a "down" app before it opens an issue: a plain 503, not a firewall page.
    respx.get("https://shop.example/").mock(return_value=httpx.Response(503))
    auth = {"Authorization": "Bearer tok"}
    for state in ("triggered", "resolved"):
        c.post("/api/hooks/gatus", json={"endpoint": f"app-{app.id}", "state": state}, headers=auth)
    while run_one(db):
        pass
    feed = c.get("/api/alerts").json()
    assert [a["kind"] for a in feed] == ["app_up", "app_down"]
    off = dict.fromkeys(CHANNELS, "off")
    assert all(a["delivery"] == {**off, "webhook": "sent"} for a in feed)
    assert hook.call_count == 2
    assert hook.calls[0].request.content and b"app_down" in hook.calls[0].request.content
    assert c.get("/api/alerts/unseen-count").json() == {"count": 2}
    c.post("/api/alerts/seen-all")
    assert c.get("/api/alerts/unseen-count").json() == {"count": 0}


@respx.mock
def test_ntfy_and_email(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put(
        "/api/settings",
        json={
            "ntfy_url": "https://ntfy.example/secflash",
            "smtp_host": "smtp.example",
            "smtp_port": "587",
            "smtp_user": "u",
            "smtp_password": "p",
            "alert_email_to": "me@example.com",
        },
    )
    route = respx.post("https://ntfy.example/secflash").mock(return_value=httpx.Response(200))
    a = c.post("/api/alerts/test").json()
    with mock.patch("smtplib.SMTP") as smtp:
        out = deliver(db, a["id"])
    assert out == {**dict.fromkeys(CHANNELS, "off"), "email": "sent", "ntfy": "sent"}
    assert route.calls[0].request.headers["Title"].startswith("SecFlash: Test alert")
    smtp.return_value.__enter__.return_value.login.assert_called_once_with("u", "p")


@respx.mock
def test_failed_webhook_retries_without_resending_email(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put(
        "/api/settings",
        json={
            "webhook_url": "https://hooks.example/botSECRET123/x",
            "smtp_host": "smtp.example",
            "alert_email_to": "me@example.com",
        },
    )
    respx.post("https://hooks.example/botSECRET123/x").mock(return_value=httpx.Response(500))
    a = c.post("/api/alerts/test").json()
    with mock.patch("smtplib.SMTP") as smtp, pytest.raises(RuntimeError) as failed:
        deliver(db, a["id"])
    assert "SECRET123" not in str(failed.value)  # the webhook URL is a secret
    assert smtp.call_count == 1
    alert = db.get(Alert, a["id"])
    db.refresh(alert)
    assert alert.delivery["email"] == "sent" and alert.delivery["webhook"].startswith("error")
    with mock.patch("smtplib.SMTP") as smtp2, pytest.raises(RuntimeError):
        deliver(db, a["id"])
    assert smtp2.call_count == 0


@respx.mock
def test_channels_are_separate_and_testable_one_by_one(db: Session) -> None:
    c = client()
    setup_admin(c)
    tg = "https://api.telegram.org/bot1:TOKEN/sendMessage?chat_id=5"
    c.put("/api/settings", json={"ntfy_url": "https://ntfy.example/t", "telegram_url": tg})
    assert c.put("/api/settings", json={"webhook_kind": "ntfy"}).status_code == 400  # retired
    ntfy = respx.post("https://ntfy.example/t").mock(return_value=httpx.Response(200))
    telegram = respx.post(tg).mock(return_value=httpx.Response(200))
    a = c.post("/api/alerts/test", params={"channel": "telegram"}).json()
    while run_one(db):
        pass
    alert = db.get(Alert, a["id"])
    db.refresh(alert)
    assert alert.delivery == {"telegram": "sent"}
    assert telegram.call_count == 1 and ntfy.call_count == 0
    assert telegram.calls[0].request.content and b"Test alert" in telegram.calls[0].request.content
    assert c.post("/api/alerts/test", params={"channel": "pigeon"}).status_code == 422
