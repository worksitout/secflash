"""Tests for the metrics endpoint: off until an admin makes a token, open only to that token in a
Bearer header (never in the address), the token stored hashed and shown once, replace and revoke,
what the gauges say (read from the database on every scrape), and that no label carries an
address, an email or a secret.

Uses: app.routes.metrics, app.services (metrics, metrics_token), tests.helpers. Used by: pytest.
"""

import hashlib
from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Event, Finding, Job, Scan, Setting
from app.services import metrics, metrics_token
from app.services.projects import default_project
from tests.helpers import client, invite_user, setup_admin

URL = "/api/metrics"
TOKEN_URL = "/api/settings/metrics/token"


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _values(text: str) -> dict[tuple[str, tuple[tuple[str, str], ...]], float]:
    out = {}
    for family in text_string_to_metric_families(text):
        for s in family.samples:
            out[(s.name, tuple(sorted(s.labels.items())))] = s.value
    return out


def _app(db: Session, name: str, **fields: Any) -> App:
    host = f"{name.lower()}.example"
    app = App(
        project_id=default_project(db).id,
        name=name,
        **{"url": f"https://{host}", "host": host, "status": "active", **fields},
    )
    db.add(app)
    db.commit()
    return app


def _finding(db: Session, app: App, n: int, severity: str, **fields: Any) -> None:
    db.add(
        Finding(
            app_id=app.id,
            fingerprint=f"{app.id}-{n}",
            **{
                "source": "headers",
                "check_id": f"test.{n}",
                "category": "security",
                "severity": severity,
                "title": "t",
                "location": "https://x.example/",
                "status": "open",
                **fields,
            },
        )
    )


def test_the_endpoint_does_not_exist_until_a_token_is_made(db: Session) -> None:
    c = _admin()
    assert c.get(URL).status_code == 404
    assert c.get(URL, headers=_bearer("sfp_guess")).status_code == 404
    out = c.get("/api/settings/metrics").json()
    assert out["enabled"] is False and out["prefix"] is None
    assert out["url"].endswith(URL)


def test_only_the_token_in_a_bearer_header_opens_it(db: Session) -> None:
    c = _admin()
    made = c.post(TOKEN_URL).json()
    token = made["token"]
    assert token.startswith("sfp_") and made["prefix"] == token[:8] and made["enabled"] is True
    anyone = client()  # no session cookie: the scraper has none
    ok = anyone.get(URL, headers=_bearer(token))
    assert ok.status_code == 200
    assert ok.headers["content-type"].startswith("text/plain")
    assert anyone.get(URL).status_code == 401
    assert anyone.get(URL, headers=_bearer("sfp_wrong")).status_code == 401
    assert anyone.get(URL, headers={"Authorization": token}).status_code == 401
    assert anyone.get(URL, params={"token": token}).status_code == 401
    # A signed-in admin without the token gets no further.
    assert c.get(URL).status_code == 401


def test_the_token_is_stored_hashed_and_never_shown_again(db: Session) -> None:
    c = _admin()
    token = c.post(TOKEN_URL).json()["token"]
    saved = {row.key: row.value for row in db.scalars(select(Setting))}
    assert saved[metrics_token.HASH] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in str(saved)
    again = c.get("/api/settings/metrics").json()
    assert "token" not in again and again["prefix"] == token[:8]
    assert token not in str(c.get("/api/settings").json())
    events = [e.message for e in db.scalars(select(Event).where(Event.kind == "settings_changed"))]
    assert events == ["Metrics token created"]


def test_a_new_token_replaces_the_old_and_revoke_turns_it_off(db: Session) -> None:
    c = _admin()
    old = c.post(TOKEN_URL).json()["token"]
    new = c.post(TOKEN_URL).json()["token"]
    assert c.get(URL, headers=_bearer(old)).status_code == 401
    assert c.get(URL, headers=_bearer(new)).status_code == 200
    off = c.request("DELETE", TOKEN_URL).json()
    assert off["enabled"] is False and off["prefix"] is None
    assert c.get(URL, headers=_bearer(new)).status_code == 404


def test_members_cannot_see_or_make_the_token(db: Session) -> None:
    admin = _admin()
    member, _ = invite_user(admin)
    assert member.get("/api/settings/metrics").status_code == 403
    assert member.post(TOKEN_URL).status_code == 403
    assert member.request("DELETE", TOKEN_URL).status_code == 403


def test_the_gauges_come_from_the_database_at_scrape_time(db: Session) -> None:
    shop = _app(db, "Shop", score_snapshot={"security": 82, "email": 100, "speed": None})
    docs = _app(db, "Docs", url=None, host=None, repo="acme/docs")
    _app(db, "Waiting", status="pending")
    _app(db, "Preview", parent_id=shop.id)
    _finding(db, shop, 1, "critical")
    _finding(db, shop, 2, "medium")
    _finding(db, shop, 3, "medium")
    _finding(db, shop, 4, "medium", status="fixed")
    finished = datetime(2026, 11, 9, 12, 0, tzinfo=UTC)
    db.add(Scan(app_id=shop.id, kind="full", status="done", finished_at=finished))
    db.add(Scan(app_id=shop.id, kind="full", status="failed", finished_at=datetime.now(UTC)))
    db.add_all([Job(kind="headers", status="queued"), Job(kind="tls", status="queued")])
    db.add(Job(kind="zap_full", status="running"))
    db.add(Job(kind="tls", status="done"))
    db.commit()

    got = _values(metrics.render(db).decode())
    shop_labels = (("app", "Shop"), ("app_id", str(shop.id)))
    docs_labels = (("app", "Docs"), ("app_id", str(docs.id)))

    def one(name: str, who: tuple[tuple[str, str], ...], **more: str) -> float | None:
        return got.get((name, tuple(sorted((*who, *more.items())))))

    assert one("secflash_app_score", shop_labels, group="security") == 82
    assert one("secflash_app_score", shop_labels, group="email") == 100
    assert one("secflash_app_score", shop_labels, group="speed") is None  # no score yet
    assert one("secflash_open_issues", shop_labels, severity="critical") == 1
    assert one("secflash_open_issues", shop_labels, severity="medium") == 2
    assert one("secflash_open_issues", shop_labels, severity="info") == 0
    assert one("secflash_open_issues", docs_labels, severity="critical") == 0
    assert one("secflash_app_up", shop_labels) == 1
    assert one("secflash_app_up", docs_labels) is None  # a repo-only app has no site
    assert got[("secflash_queue_jobs", (("status", "queued"),))] == 2
    assert got[("secflash_queue_jobs", (("status", "running"),))] == 1
    assert got[("secflash_last_report_finished_timestamp_seconds", ())] == finished.timestamp()
    assert {dict(labels).get("app") for _, labels in got} == {"Shop", "Docs", None}

    # The next scrape reads again: nothing is kept in the process.
    _finding(db, shop, 5, "critical", source="uptime", check_id="uptime.down")
    db.commit()
    got = _values(metrics.render(db).decode())
    assert one("secflash_app_up", shop_labels) == 0
    assert one("secflash_open_issues", shop_labels, severity="critical") == 2


def test_no_label_carries_an_address_an_email_or_a_secret(db: Session) -> None:
    c = _admin()
    token = c.post(TOKEN_URL).json()["token"]
    _app(db, "Shop", custom_header_value_enc="enc-secret")
    text = c.get(URL, headers=_bearer(token)).text
    for family in text_string_to_metric_families(text):
        for sample in family.samples:
            assert set(sample.labels) <= {"app_id", "app", "group", "severity", "status"}
    assert "shop.example" not in text and "admin@example.com" not in text
    assert token not in text and "enc-secret" not in text


def test_an_empty_install_still_answers(db: Session) -> None:
    got = _values(metrics.render(db).decode())
    assert got[("secflash_queue_jobs", (("status", "queued"),))] == 0
    assert ("secflash_last_report_finished_timestamp_seconds", ()) not in got
