"""Tests for the expiry side of uptime: an alert from a certificate or domain endpoint never marks
an app down; it queues a look that reads the real thing and raises the same issues, codes and alerts
as a scan, without duplicates and without an alert storm on upgrade.

Uses: worker.jobs.uptime, worker.jobs.tls, worker.main, worker.light, app.services.findings.
Used by: pytest.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, Finding, Job
from app.services.findings import record_results
from app.services.projects import default_project
from core.codes import resolve
from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from tests.helpers import client
from worker import light
from worker import main as worker_main
from worker.jobs.tls import cert_findings
from worker.jobs.uptime import EXPIRY_KIND


@pytest.fixture
def gatus_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("GATUS_WEBHOOK_TOKEN", "tok")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _app(db: Session, url: str = "https://example.com", host: str = "example.com") -> App:
    s = App(project_id=default_project(db).id, name=host, url=url, host=host, status="active")
    db.add(s)
    db.commit()
    return s


def _hook(c: Any, endpoint: str, state: str = "triggered", errors: str = "") -> int:
    body = {"endpoint": endpoint, "group": "expiry", "state": state, "errors": errors}
    r = c.post("/api/hooks/gatus", json=body, headers={"Authorization": "Bearer tok"})
    return r.status_code


def _jobs(db: Session) -> list[Job]:
    return list(db.scalars(select(Job).where(Job.kind == EXPIRY_KIND)))


@pytest.mark.parametrize("name", ["cert", "domain"])
def test_a_failing_expiry_webhook_doesnt_mark_the_app_down(
    db: Session, gatus_env: None, name: str
) -> None:
    app = _app(db)
    c = client()
    assert _hook(c, f"{name}-{app.id}", errors="certificate expires soon") == 204
    assert db.scalar(select(Finding).where(Finding.check_id == "uptime.down")) is None
    assert db.scalar(select(Alert).where(Alert.kind == "app_down")) is None
    assert [j.payload for j in _jobs(db)] == [{"app_id": app.id}]


def test_an_expiry_webhook_leaves_a_real_outage_alone(db: Session, gatus_env: None) -> None:
    app = _app(db)
    c = client()
    assert _hook(c, f"app-{app.id}", errors="timeout") == 204
    assert _hook(c, f"cert-{app.id}", "resolved") == 204
    down = db.scalar(select(Finding).where(Finding.check_id == "uptime.down"))
    assert down is not None and down.status == "open"


def test_expiry_webhooks_need_the_token_and_ignore_nonsense(db: Session, gatus_env: None) -> None:
    app = _app(db)
    c = client()
    body = {"endpoint": f"cert-{app.id}", "state": "triggered"}
    assert c.post("/api/hooks/gatus", json=body).status_code == 401
    assert _hook(c, "cert-99999") == 204
    assert _hook(c, "cert-abc") == 204
    assert _hook(c, "domain-") == 204
    assert _jobs(db) == []


def test_a_burst_of_expiry_webhooks_queues_one_look_per_app(db: Session, gatus_env: None) -> None:
    app = _app(db)
    other = _app(db, "https://other.example", "other.example")
    c = client()
    for endpoint in (f"cert-{app.id}", f"domain-{app.id}", f"cert-{app.id}", f"cert-{other.id}"):
        assert _hook(c, endpoint) == 204
    assert sorted(j.payload["app_id"] for j in _jobs(db)) == sorted([app.id, other.id])


def _expiring(days: int) -> dict[str, Any]:
    return {
        "ok": True,
        "not_after": (datetime.now(UTC) + timedelta(days=days, hours=1)).isoformat(),
        "issuer": "Test CA",
    }


def _read(
    monkeypatch: pytest.MonkeyPatch,
    cert: dict[str, Any] | None = None,
    domain: dict[str, Any] | None = None,
) -> None:
    """What the expiry job sees when it looks for itself."""
    import worker.jobs.tls as tls

    monkeypatch.setattr(tls, "fetch_certificate", lambda host, port: cert or _expiring(60))
    good = {"ok": True, "domain": "example.com", "expires": "2099-01-01T00:00:00Z"}
    monkeypatch.setattr(tls, "fetch_domain_expiry", lambda host, client: domain or good)


def _run(db: Session) -> None:
    """Run what the webhook queued, the way the light worker does."""
    while worker_main.run_one(db, kinds=light.LIGHT_KINDS):
        pass
    db.commit()


def _open(db: Session, check_id: str) -> list[Finding]:
    q = select(Finding).where(Finding.check_id == check_id, Finding.status == "open")
    return list(db.scalars(q))


def test_the_light_worker_takes_the_expiry_look() -> None:
    assert EXPIRY_KIND in light.LIGHT_KINDS


def test_expiring_certificate_raises_the_same_issue_and_alert(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    _read(monkeypatch, cert=_expiring(10))
    _hook(client(), f"cert-{app.id}")
    _run(db)
    found = _open(db, "tls.cert_expiring")
    assert len(found) == 1 and found[0].severity == "medium" and found[0].source == "tls"
    assert found[0].location == app.url
    assert resolve("tls.cert_expiring", "tls").code == "SF-SEC-205"
    assert [a.kind for a in db.scalars(select(Alert))] == ["ssl_expiring"]
    assert _open(db, "uptime.down") == []


def test_expiring_domain_raises_the_same_issue_and_alert(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    soon = (datetime.now(UTC) + timedelta(days=20)).isoformat()
    _read(monkeypatch, domain={"ok": True, "domain": "example.com", "expires": soon})
    _hook(client(), f"domain-{app.id}")
    _run(db)
    found = _open(db, "domain.expiring")
    assert len(found) == 1 and found[0].location == "example.com"
    assert resolve("domain.expiring", "tls").code == "SF-EML-201"
    assert [a.kind for a in db.scalars(select(Alert))] == ["domain_expiring"]
    assert _open(db, "uptime.down") == []


def test_invalid_certificate_raises_its_own_code(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Gatus can't read an expired certificate, so its endpoint fails too. The look says which.
    app = _app(db)
    _read(monkeypatch, cert={"ok": False, "error": "certificate has expired"})
    _hook(client(), f"cert-{app.id}")
    _run(db)
    found = _open(db, "tls.invalid_cert")
    assert len(found) == 1 and found[0].severity == "critical"
    assert resolve("tls.invalid_cert", "tls").code == "SF-SEC-204"
    assert [a.kind for a in db.scalars(select(Alert))] == ["ssl_expiring"]


def test_a_site_thats_down_isnt_reported_as_an_expiring_certificate(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A refused connection also fails [CERTIFICATE_EXPIRATION] > 336h: Gatus reads 0.
    app = _app(db)
    _read(monkeypatch, cert={"ok": None, "error": "could not connect: refused"})
    _hook(client(), f"cert-{app.id}", errors="connection refused")
    _run(db)
    assert db.scalar(select(Finding)) is None and db.scalar(select(Alert)) is None


def test_a_failed_lookup_isnt_reported_as_an_expiring_domain(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    _read(monkeypatch, domain={"ok": False, "error": "RDAP status 500"})
    _hook(client(), f"domain-{app.id}", errors="error querying and parsing hostname")
    _run(db)
    assert db.scalar(select(Finding)) is None and db.scalar(select(Alert)) is None


def test_no_duplicate_when_a_scan_already_opened_the_issue(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    info = _expiring(10)
    record_results(db, app, "tls", cert_findings(app.url, info, datetime.now(UTC)))
    db.commit()
    alerts = len(list(db.scalars(select(Alert))))
    assert alerts == 1
    _read(monkeypatch, cert=info)
    c = client()
    _hook(c, f"cert-{app.id}")
    _run(db)
    _hook(c, f"cert-{app.id}")  # the daily reminder, and every Gatus reload
    _run(db)
    assert len(_open(db, "tls.cert_expiring")) == 1
    assert len(list(db.scalars(select(Alert)))) == alerts


def test_an_upgrade_is_quiet_when_nothing_really_expires(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps = [_app(db, f"https://s{i}.example", f"s{i}.example") for i in range(5)]
    _read(monkeypatch)
    c = client()
    for app in apps:
        _hook(c, f"cert-{app.id}", errors="i/o timeout")
        _hook(c, f"domain-{app.id}", errors="whois: rate limited")
    _run(db)
    assert db.scalar(select(Alert)) is None and db.scalar(select(Finding)) is None


def test_renewal_closes_the_issue_and_nothing_else(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    grade = FindingIn(
        check_id="tls.grade",
        category=Category.security,
        severity=Severity.medium,
        title="SSL Labs grade: C",
        location=app.host,
    )
    found = cert_findings(app.url, _expiring(10), datetime.now(UTC))
    record_results(db, app, "tls", [grade, *found])
    db.commit()
    _read(monkeypatch, cert=_expiring(60))
    _hook(client(), f"cert-{app.id}", "resolved")
    _run(db)
    assert _open(db, "tls.cert_expiring") == []
    assert len(_open(db, "tls.grade")) == 1  # the look doesn't ask SSL Labs, so it stays


def test_certificate_stays_open_while_it_cant_be_read(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    record_results(db, app, "tls", cert_findings(app.url, _expiring(10), datetime.now(UTC)))
    db.commit()
    _read(monkeypatch, cert={"ok": None, "error": "could not connect"})
    _hook(client(), f"cert-{app.id}", "resolved")
    _run(db)
    assert len(_open(db, "tls.cert_expiring")) == 1


def test_a_reminder_moves_an_issue_to_critical(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    record_results(db, app, "tls", cert_findings(app.url, _expiring(10), datetime.now(UTC)))
    db.commit()
    _read(monkeypatch, cert=_expiring(5))
    _hook(client(), f"cert-{app.id}")
    _run(db)
    found = _open(db, "tls.cert_expiring")
    assert found[0].severity == "critical" and "5 days" in found[0].title
    assert "issue_worse" in [a.kind for a in db.scalars(select(Alert))]


def test_a_blocked_address_ends_the_look_quietly(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import worker.jobs.tls as tls
    from core.targets import TargetBlocked

    app = _app(db)
    _read(monkeypatch)

    def blocked(host: str, port: int) -> dict[str, Any]:
        raise TargetBlocked("address 10.0.0.5 is not a public address")

    monkeypatch.setattr(tls, "fetch_certificate", blocked)
    _hook(client(), f"cert-{app.id}")
    _run(db)
    assert _jobs(db)[0].status == "done"
    assert db.scalar(select(Finding)) is None


def test_a_paused_app_gets_no_expiry_look(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _app(db)
    app.status = "paused"
    db.commit()
    _read(monkeypatch, cert=_expiring(3))
    _hook(client(), f"cert-{app.id}")
    _run(db)
    assert db.scalar(select(Finding)) is None
