"""Tests for new-subdomain alerts: the first look at a domain is quiet, a new name alerts once, a
known name with a renewed certificate doesn't, an old certificate shown late is added quietly,
many generated names and wildcards become one line each, a second look on the same day folds into
the first alert, the switch, the daily crt.sh look, the attack surface check feeding the list, and
the Domains list's first seen and New mark (API and MCP).
Uses: app.services (domain_names, domain_names_alert, alerts), worker.jobs (new_names,
attack_surface), tests.helpers, tests.threat_fakes. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, CheckResult, DomainName, Job, WatchedDomain
from app.services import alerts as alerts_svc
from app.services.domain_names import CERTIFICATE, Seen
from app.services.domain_names_alert import KIND, lines, looks_generated
from tests.helpers import client, setup_admin
from tests.threat_fakes import add_app
from worker.jobs import attack_surface, new_names
from worker.jobs.dangling_dns import DanglingResult
from worker.jobs.takeover import TakeoverResult

T0 = datetime(2026, 11, 1, 9, tzinfo=UTC)
OLD = datetime(2024, 3, 1, tzinfo=UTC)
DOMAIN = "shop.example"


def cert(host: str, at: datetime = OLD, issuer: str = "Let's Encrypt") -> Seen:
    return Seen(host, CERTIFICATE, at, issuer)


def look(
    db: Session, app: App, certs: list[Seen] | None, found: set[str] | None = None, *, at: datetime
) -> list[DomainName]:
    """One attack surface check's names, as note_names gets them."""
    hosts = {s.host for s in certs or []} | (found or set()) | {str(app.host)}
    new = new_names.note_names(db, app, DOMAIN, certs, hosts, now=at)
    db.commit()
    return new


def alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == KIND).order_by(Alert.id)))


def baseline(db: Session) -> App:
    app = add_app(db)
    look(db, app, [cert("api.shop.example"), cert("www.shop.example")], at=T0)
    return app


def test_the_first_look_is_quiet(db: Session) -> None:
    app = add_app(db)
    new = look(
        db, app, [cert("api.shop.example"), cert("blog.shop.example", T0)], {"vpn.shop.example"},
        at=T0,
    )  # fmt: skip
    assert new == [] and alerts(db) == []
    rows = {r.host: r for r in db.scalars(select(DomainName))}
    assert set(rows) == {
        "shop.example",
        "api.shop.example",
        "blog.shop.example",
        "vpn.shop.example",
    }
    assert not any(r.is_new for r in rows.values())
    assert db.get(WatchedDomain, DOMAIN).certs_read_at == T0  # type: ignore[union-attr]


def test_a_new_name_alerts_once(db: Session) -> None:
    app = baseline(db)
    later = T0 + timedelta(days=1)
    pay = cert("pay.shop.example", T0 + timedelta(hours=5))
    new = look(db, app, [cert("api.shop.example"), pay], at=later)
    assert [r.host for r in new] == ["pay.shop.example"]
    (alert,) = alerts(db)
    assert alert.title == "shop.example: new subdomains"
    assert alert.message == "pay.shop.example: certificate issued 2026-11-01 by Let's Encrypt"
    assert alert.severity == "medium" and alert.app_id == app.id
    assert alert.link == f"/apps/{app.id}/inventory?tab=domains&view=table&show=new"
    assert new[0].reported_at == alert.at
    # The next looks, a day and a week later, see the same name: nothing more is told.
    look(db, app, [cert("pay.shop.example", T0 + timedelta(hours=5))], at=later + timedelta(days=1))
    look(db, app, [cert("pay.shop.example", T0 + timedelta(hours=5))], at=later + timedelta(days=7))
    (again,) = alerts(db)
    assert (again.repeats or 1) == 1


def test_a_renewed_certificate_for_a_known_name_is_not_news(db: Session) -> None:
    app = baseline(db)
    later = T0 + timedelta(days=60)
    assert (
        look(db, app, [cert("api.shop.example", later - timedelta(hours=2), "ZeroSSL")], at=later)
        == []
    )
    assert alerts(db) == []
    row = db.scalar(select(DomainName).where(DomainName.host == "api.shop.example"))
    assert row is not None and row.cert_issuer == "ZeroSSL" and row.last_seen_at == later


def test_an_old_certificate_shown_late_is_added_quietly(db: Session) -> None:
    app = baseline(db)
    # crt.sh cut its list or missed it before: the name is old, it didn't appear.
    assert look(db, app, [cert("legacy.shop.example", OLD)], at=T0 + timedelta(days=1)) == []
    row = db.scalar(select(DomainName).where(DomainName.host == "legacy.shop.example"))
    assert row is not None and not row.is_new and alerts(db) == []


def test_a_subfinder_name_is_new(db: Session) -> None:
    app = baseline(db)
    new = look(db, app, None, {"intranet.shop.example"}, at=T0 + timedelta(days=1))
    assert [r.host for r in new] == ["intranet.shop.example"]
    assert alerts(db)[0].message == "intranet.shop.example: found by subfinder"


def test_no_certificate_logs_on_the_first_look_keeps_it_quiet(db: Session) -> None:
    app = add_app(db)
    look(db, app, None, {"vpn.shop.example"}, at=T0)  # crt.sh down: the list isn't built yet
    look(db, app, [cert("api.shop.example"), cert("new.shop.example", T0)], at=T0 + timedelta(1))
    assert alerts(db) == []
    assert db.get(WatchedDomain, DOMAIN).certs_read_at is not None  # type: ignore[union-attr]


def test_many_generated_names_and_wildcards_are_one_line_each(db: Session) -> None:
    app = baseline(db)
    at = T0 + timedelta(days=1)
    fresh = T0 + timedelta(hours=3)
    made = [cert(f"{h}.edge.shop.example", fresh) for h in ("a1b2c3d4", "9f8e7d6c5b", "e5f6a7b8c9")]
    wild = [Seen("preview.shop.example", CERTIFICATE, fresh, "Let's Encrypt", wildcard=True)]
    look(db, app, [*made, *wild, cert("shopadmin.shop.example", fresh)], at=at)
    (alert,) = alerts(db)
    assert alert.message.split("\n") == [
        "shopadmin.shop.example: certificate issued 2026-11-01 by Let's Encrypt",
        "3 names under edge.shop.example that look generated, such as 9f8e7d6c5b.edge.shop.example",
        "Wildcard certificates: *.preview.shop.example",
    ]


def test_many_names_under_one_parent_are_one_line() -> None:
    rows = [DomainName(host=f"{w}.pr.shop.example", source=CERTIFICATE) for w in "abcdef"]
    rows += [DomainName(host=f"{w}.shop.example", source="subfinder") for w in ("x", "y")]
    assert lines(rows, DOMAIN) == [
        "x.shop.example: found by subfinder",
        "y.shop.example: found by subfinder",
        "6 names under pr.shop.example, such as a.pr.shop.example",
    ]


def test_looks_generated() -> None:
    assert looks_generated("a1b2c3d4")
    assert looks_generated("pr-1234")
    assert looks_generated("ip-10-0-1-23")
    assert not looks_generated("api")
    assert not looks_generated("deadbeef")  # hex letters only: a word
    assert not looks_generated("customer-portal")
    assert not looks_generated("web2")


def test_a_second_look_the_same_day_folds_into_the_first_alert(db: Session) -> None:
    now = datetime.now(UTC)  # folding reads the clock
    app = add_app(db)
    look(db, app, [cert("api.shop.example")], at=now - timedelta(days=2))
    look(db, app, [cert("one.shop.example", now - timedelta(hours=5))], at=now - timedelta(hours=4))
    look(db, app, [cert("two.shop.example", now - timedelta(hours=3))], at=now - timedelta(hours=2))
    (alert,) = alerts(db)
    assert alert.repeats == 2
    assert [line.split(":")[0] for line in alert.message.split("\n")] == [
        "one.shop.example",
        "two.shop.example",
    ]


def test_with_the_alert_off_names_are_marked_but_never_told(db: Session) -> None:
    app = baseline(db)
    alerts_svc.save_enabled_kinds(db, set(alerts_svc.ALL_KINDS) - {KIND})
    new = look(db, app, None, {"x.shop.example"}, at=T0 + timedelta(days=1))
    assert new[0].is_new and new[0].reported_at is None and alerts(db) == []
    alerts_svc.save_enabled_kinds(db, set(alerts_svc.ALL_KINDS))
    look(db, app, None, {"x.shop.example"}, at=T0 + timedelta(days=2))
    assert alerts(db) == []  # on the list already: switching on doesn't tell it late
    new_names.queue_due_new_names(db, now=T0 + timedelta(days=5))
    assert db.scalar(select(Job).where(Job.kind == new_names.KIND)) is not None
    db.query(Job).delete()
    alerts_svc.save_enabled_kinds(db, set(alerts_svc.ALL_KINDS) - {KIND})
    new_names.queue_due_new_names(db, now=T0 + timedelta(days=9))
    assert db.scalar(select(Job).where(Job.kind == new_names.KIND)) is None


def test_the_kind_is_on_by_default_and_a_topic() -> None:
    from app.services.alert_topics import TOPICS

    assert KIND in alerts_svc.ALL_KINDS and KIND not in alerts_svc.DEFAULT_OFF
    assert TOPICS[KIND].label == "New subdomain"


def test_the_daily_look_asks_crtsh_and_tells_new_names(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = baseline(db)
    later = T0 + timedelta(days=2)
    asked: list[str] = []

    def fetch(domain: str) -> list[Seen]:
        asked.append(domain)
        return [cert("api.shop.example"), cert("status.shop.example", later - timedelta(hours=8))]

    monkeypatch.setattr(new_names.surface_certs, "fetch_certs", fetch)
    new_names.queue_due_new_names(db, now=later)
    job = db.scalar(select(Job).where(Job.kind == new_names.KIND))
    assert job is not None and job.payload == {"domain": DOMAIN}
    new_names.queue_due_new_names(db, now=later)  # one at a time
    assert db.query(Job).filter(Job.kind == new_names.KIND).count() == 1
    new_names.run_new_names_check(db, job, now=later)
    assert asked == [DOMAIN]
    (alert,) = alerts(db)
    assert alert.message.startswith("status.shop.example: certificate issued")
    assert alert.app_id == app.id
    # Checked today: not due again until tomorrow.
    db.query(Job).delete()
    new_names.queue_due_new_names(db, now=later + timedelta(hours=3))
    assert db.scalar(select(Job).where(Job.kind == new_names.KIND)) is None


def test_the_daily_look_learns_nothing_when_crtsh_is_down(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline(db)
    monkeypatch.setattr(new_names.surface_certs, "fetch_certs", lambda _d: None)
    job = Job(kind=new_names.KIND, payload={"domain": DOMAIN})
    db.add(job)
    db.commit()
    new_names.run_new_names_check(db, job, now=T0 + timedelta(days=1))
    state = db.get(WatchedDomain, DOMAIN)
    assert state is not None and state.certs_read_at == T0
    assert state.checked_at == T0 + timedelta(days=1) and alerts(db) == []


def test_a_paused_app_gets_no_daily_look(db: Session) -> None:
    app = baseline(db)
    app.status = "paused"
    db.commit()
    new_names.queue_due_new_names(db, now=T0 + timedelta(days=3))
    assert db.scalar(select(Job).where(Job.kind == new_names.KIND)) is None


def test_an_address_app_has_no_list(db: Session) -> None:
    app = add_app(db)
    app.host = "203.0.113.9"
    assert new_names.note_names(db, app, "113.9", [], {"203.0.113.9"}, now=T0) == []
    assert db.scalar(select(WatchedDomain)) is None


def test_the_attack_surface_check_feeds_the_list(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = add_app(db)
    monkeypatch.setattr(attack_surface, "check_url_resolved", lambda *a, **k: None)
    monkeypatch.setattr(attack_surface, "fetch_certs", lambda _d: [cert("old.shop.example")])
    monkeypatch.setattr(attack_surface.shutil, "which", lambda _n: None)
    monkeypatch.setattr(attack_surface, "_resolve_global", lambda _h: None)
    monkeypatch.setattr(attack_surface, "check_hosts", lambda _h: DanglingResult())
    monkeypatch.setattr(
        attack_surface, "check_takeover", lambda *_a, **_k: TakeoverResult("no host to reach")
    )
    monkeypatch.setattr(attack_surface, "save", lambda *_a, **_k: None)
    attack_surface.run_attack_surface(SimpleNamespace(app=app, db=db))  # type: ignore[arg-type]
    db.commit()
    hosts = {r.host: r.source for r in db.scalars(select(DomainName))}
    assert hosts == {"shop.example": "address", "old.shop.example": "certificate"}


def _domains(app: App) -> dict[str, dict[str, Any]]:
    c: TestClient = client()
    setup_admin(c)
    r = c.get(f"/api/apps/{app.id}/inventory")
    assert r.status_code == 200
    return {row["address"]: row for row in r.json()["domains"]}


def test_the_domains_list_marks_new_names(db: Session) -> None:
    now = datetime.now(UTC)
    app = add_app(db)
    look(db, app, [cert("api.shop.example")], at=now - timedelta(days=40))
    look(db, app, None, {"fresh.shop.example"}, at=now - timedelta(days=2))
    look(db, app, None, {"older.shop.example"}, at=now - timedelta(days=35))
    data = {
        "domain": DOMAIN,
        "subdomains": ["shop.example", "api.shop.example", "fresh.shop.example",
                       "older.shop.example", "unlisted.shop.example"],
    }  # fmt: skip
    db.add(CheckResult(app_id=app.id, scan_id=None, source="attack_surface", data=data))
    db.commit()
    rows = _domains(app)
    assert rows["fresh.shop.example"]["new"] is True
    assert rows["fresh.shop.example"]["first_seen"].startswith(
        (now - timedelta(days=2)).date().isoformat()
    )
    assert rows["api.shop.example"]["new"] is False  # on the first list
    assert rows["older.shop.example"]["new"] is False  # new, but more than 30 days ago
    assert rows["unlisted.shop.example"]["first_seen"] is None


def test_mcp_domains_carry_first_seen(db: Session, mcp_http: TestClient) -> None:
    from tests.mcp_helpers import _call

    app = add_app(db)
    look(db, app, [cert("api.shop.example")], at=datetime.now(UTC) - timedelta(days=3))
    data = {"domain": DOMAIN, "subdomains": ["api.shop.example"]}
    db.add(CheckResult(app_id=app.id, scan_id=None, source="attack_surface", data=data))
    db.commit()
    c = client()
    setup_admin(c)
    token = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    ok, out = _call(mcp_http, token, "get_inventory", app_id=app.id, part="domains")
    assert ok, out
    row = next(r for r in out["domains"] if r["address"] == "api.shop.example")
    assert row["first_seen"] is not None and row["new"] is False
