"""Tests for uptime: Gatus config generation (availability apart from certificate and domain
expiry), reading Gatus, downtime per day, the alert webhook, and the certificate and domain expiry
readers. What an expiry endpoint's alert does is in test_uptime_expiry.py.

Uses: worker.jobs.uptime, worker.jobs.tls, app.services.gatus, respx. Used by: pytest.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, Finding
from app.services.gatus import downtime_by_day, endpoint_uptime
from app.services.projects import default_project
from core.config import get_settings
from core.uptime import EXPIRY_INTERVAL
from tests.helpers import client
from worker.jobs.tls import (
    cert_findings,
    domain_findings,
    fetch_domain_expiry,
)
from worker.jobs.uptime import build_config, sync_gatus_config


@pytest.fixture
def gatus_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATUS_WEBHOOK_TOKEN", "tok")
    monkeypatch.setenv("HEARTBEAT_URL", "https://hc-ping.com/abc")
    monkeypatch.setenv("GATUS_URL", "http://gatus.test:8080")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _app(db: Session, url: str = "https://example.com", host: str = "example.com") -> App:
    s = App(project_id=default_project(db).id, name=host, url=url, host=host, status="active")
    db.add(s)
    db.commit()
    return s


def test_build_config(db: Session, gatus_env: None) -> None:
    app = _app(db)
    cfg = build_config([app], check_dns=False)
    ep = next(e for e in cfg["endpoints"] if e["name"] == f"app-{app.id}")
    assert ep["url"] == "https://example.com/"
    assert ep["group"] == "apps"  # the same key, so Gatus keeps the history
    assert ep["client"]["ignore-redirect"] is True  # a 3xx can't bounce Gatus inside
    names = [e["name"] for e in cfg["endpoints"]]
    assert "heartbeat" in names and "secflash-api" in names
    assert cfg["alerting"]["custom"]["headers"]["Authorization"] == "Bearer tok"


def _endpoints(app: App) -> dict[str, dict[str, Any]]:
    return {e["name"]: e for e in build_config([app], check_dns=False)["endpoints"]}


def test_availability_only_asks_whether_the_site_answers(db: Session, gatus_env: None) -> None:
    app = _app(db)
    ep = _endpoints(app)[f"app-{app.id}"]
    # [CONNECTED] matters: Gatus leaves the status at 0 on a refused connection, and 0 < 400.
    assert ep["conditions"] == ["[CONNECTED] == true", "[STATUS] < 400"]
    assert not [c for c in ep["conditions"] if "EXPIRATION" in c or "RESPONSE_TIME" in c]


def test_expiry_has_its_own_slow_endpoints(db: Session, gatus_env: None) -> None:
    app = _app(db)
    eps = _endpoints(app)
    cert, domain = eps[f"cert-{app.id}"], eps[f"domain-{app.id}"]
    assert cert["conditions"] == ["[CERTIFICATE_EXPIRATION] > 336h"]
    assert domain["conditions"] == ["[DOMAIN_EXPIRATION] > 720h"]
    for ep in (cert, domain):
        assert ep["group"] == "expiry" and ep["url"] == "https://example.com/"
        assert ep["interval"] == EXPIRY_INTERVAL == "1h"  # Gatus's floor for WHOIS is 5m
        assert ep["client"]["ignore-redirect"] is True  # the same SSRF rule as availability
        assert ep["alerts"][0]["type"] == "custom"


def test_only_what_an_app_has_gets_an_expiry_endpoint(db: Session, gatus_env: None) -> None:
    http = _app(db, "http://plain.example", "plain.example")
    by_ip = _app(db, "https://93.184.215.14", "93.184.215.14")
    names = {*_endpoints(http), *_endpoints(by_ip)}
    assert f"cert-{http.id}" not in names and f"domain-{http.id}" in names
    assert f"cert-{by_ip.id}" in names and f"domain-{by_ip.id}" not in names


def test_availability_alert_is_unchanged_so_gatus_keeps_a_triggered_outage(
    db: Session, gatus_env: None
) -> None:
    # Gatus drops a triggered alert whose checksum changed, and the open issue would never get its
    # "resolved". So an app wrongly down before the upgrade must keep this alert to the letter.
    app = _app(db)
    assert _endpoints(app)[f"app-{app.id}"]["alerts"] == [
        {
            "type": "custom",
            "failure-threshold": 3,
            "success-threshold": 2,
            "send-on-resolved": True,
        }
    ]


def test_internal_apps_left_out(db: Session) -> None:
    app = _app(db, "http://127.0.0.1:8080", "127.0.0.1")
    cfg = build_config([app])
    assert all(e["name"] != f"app-{app.id}" for e in cfg["endpoints"])


def test_the_ssrf_guard_keeps_expiry_endpoints_out_too(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import worker.jobs.uptime as uptime
    from core.targets import TargetBlocked

    app = _app(db)

    def internal(url: str, ports: object) -> list[str]:
        raise TargetBlocked("address 10.0.0.5 is not a public address")

    monkeypatch.setattr(uptime, "check_url_resolved", internal)
    names = {e["name"] for e in build_config([app])["endpoints"]}
    assert not names & {f"app-{app.id}", f"cert-{app.id}", f"domain-{app.id}"}


def test_sync_writes_only_on_change(db: Session, tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    assert sync_gatus_config(db, str(path)) is True
    assert json.loads(path.read_text())["endpoints"][0]["name"] == "secflash-api"
    assert sync_gatus_config(db, str(path)) is False


def test_an_upgrade_rewrites_the_old_config_by_itself(
    db: Session, gatus_env: None, tmp_path: Path
) -> None:
    app = _app(db)
    path = tmp_path / "config.yaml"
    old = {"endpoints": [{"name": f"app-{app.id}", "conditions": ["[RESPONSE_TIME] < 1500"]}]}
    path.write_text(json.dumps(old))
    assert sync_gatus_config(db, str(path)) is True
    names = [e["name"] for e in json.loads(path.read_text())["endpoints"]]
    assert {f"app-{app.id}", f"cert-{app.id}", f"domain-{app.id}"} <= set(names)
    assert len(names) == len(set(names))
    assert sync_gatus_config(db, str(path)) is False


def test_downtime_by_day() -> None:
    now = datetime(2026, 10, 7, 12, tzinfo=UTC)
    events = [
        {"type": "START", "timestamp": "2026-10-01T00:00:00Z"},
        {"type": "UNHEALTHY", "timestamp": "2026-10-05T23:50:00Z"},
        {"type": "HEALTHY", "timestamp": "2026-10-06T00:20:00Z"},
        {"type": "UNHEALTHY", "timestamp": "2026-10-07T11:00:00Z"},
    ]
    days = {d["date"]: d["down_minutes"] for d in downtime_by_day(events, 30, now)}
    assert len(days) == 30
    assert days["2026-10-05"] == 10 and days["2026-10-06"] == 20 and days["2026-10-07"] == 60


@respx.mock
def test_endpoint_uptime(gatus_env: None) -> None:
    base = "http://gatus.test:8080/api/v1/endpoints/apps_app-1"
    respx.get(f"{base}/statuses").mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [
                    {"timestamp": "2026-10-07T10:00:00Z", "success": True, "duration": 250e6}
                ],
                "events": [],
            },
        )
    )
    respx.get(url__regex=rf"{base}/uptimes/.*").mock(return_value=httpx.Response(200, text="0.999"))
    out = endpoint_uptime("apps_app-1")
    assert out["healthy"] is True and out["response_time_ms"] == 250
    assert out["uptime"]["30d"] == 0.999


def test_endpoint_uptime_gatus_down(gatus_env: None) -> None:
    with respx.mock:
        respx.get(url__regex=r"http://gatus\.test.*").mock(side_effect=httpx.ConnectError("x"))
        assert endpoint_uptime("apps_app-1")["available"] is False


def test_gatus_hook_opens_and_closes_finding(db: Session, gatus_env: None) -> None:
    app = _app(db)
    c = client()
    body = {"endpoint": f"app-{app.id}", "state": "triggered", "errors": "timeout"}
    assert c.post("/api/hooks/gatus", json=body).status_code == 401
    auth = {"Authorization": "Bearer tok"}
    assert c.post("/api/hooks/gatus", json=body, headers=auth).status_code == 204
    f = db.query(Finding).filter_by(check_id="uptime.down").one()
    assert f.status == "open"
    body["state"] = "resolved"
    c.post("/api/hooks/gatus", json=body, headers=auth)
    db.refresh(f)
    assert f.status == "fixed"


@respx.mock
def test_the_app_page_reads_only_the_availability_endpoint(db: Session, gatus_env: None) -> None:
    from tests.helpers import setup_admin

    app = _app(db)
    c = client()
    setup_admin(c)
    slow = {"timestamp": "2026-10-07T10:00:00Z", "success": True, "duration": 2e9}
    route = respx.get(url__regex=r"http://gatus\.test:8080/.*").mock(
        side_effect=lambda r: (
            httpx.Response(200, json={"results": [slow]})
            if r.url.path.endswith("/statuses")
            else httpx.Response(200, text="0.5")
        )
    )
    out = c.get(f"/api/apps/{app.id}/uptime").json()
    assert out["healthy"] is True and out["uptime"]["30d"] == 0.5
    assert out["response_time_ms"] == 2000  # a slow answer is up, and its time is still shown
    paths = {call.request.url.path for call in route.calls}
    assert len(paths) == 5  # statuses, three uptimes and the range's response time
    assert all(p.startswith(f"/api/v1/endpoints/apps_app-{app.id}/") for p in paths)


@respx.mock
def test_the_app_page_picks_7_30_or_90_days(db: Session, gatus_env: None) -> None:
    from tests.helpers import setup_admin

    app = _app(db)
    c = client()
    setup_admin(c)
    now = datetime.now(UTC)
    events = [
        {"type": "START", "timestamp": (now - timedelta(days=60)).isoformat()},
        {"type": "UNHEALTHY", "timestamp": (now - timedelta(days=50)).isoformat()},
        {"type": "HEALTHY", "timestamp": (now - timedelta(days=50, hours=-6)).isoformat()},
    ]
    base = f"http://gatus.test:8080/api/v1/endpoints/apps_app-{app.id}"
    respx.get(f"{base}/statuses").mock(
        return_value=httpx.Response(200, json={"results": [], "events": events})
    )
    respx.get(url__regex=rf"{base}/uptimes/.*").mock(return_value=httpx.Response(200, text="0.99"))
    week = respx.get(f"{base}/response-times/7d").mock(return_value=httpx.Response(200, text="120"))
    month = respx.get(f"{base}/response-times/30d").mock(
        return_value=httpx.Response(200, text="184.4")
    )

    out = c.get(f"/api/apps/{app.id}/uptime", params={"days": 7}).json()
    assert len(out["days"]) == 7 and week.called
    assert out["period"] == {"days": 7, "uptime": 0.99, "response_time_ms": 120, "response_days": 7}

    out = c.get(f"/api/apps/{app.id}/uptime").json()  # the default stays 30 days
    assert len(out["days"]) == 30
    assert out["period"]["uptime"] == 0.99 and out["period"]["response_time_ms"] == 184

    out = c.get(f"/api/apps/{app.id}/uptime", params={"days": 90}).json()
    assert len(out["days"]) == 90
    # Gatus keeps no 90-day number: the uptime comes from its events (6 hours down in 60 days
    # watched), the response time is the last 30 days'.
    assert out["period"]["uptime"] == pytest.approx(1 - 6 / (60 * 24), abs=1e-4)
    assert out["period"]["response_days"] == 30 and out["period"]["response_time_ms"] == 184
    assert month.called

    assert len(c.get(f"/api/apps/{app.id}/uptime", params={"days": 12}).json()["days"]) == 30


def test_cert_findings() -> None:
    now = datetime(2026, 10, 7, tzinfo=UTC)
    soon = {"ok": True, "not_after": (now + timedelta(days=10)).isoformat()}
    assert cert_findings("https://x", soon, now)[0].severity == "medium"
    later = {"ok": True, "not_after": (now + timedelta(days=60)).isoformat()}
    assert cert_findings("https://x", later, now) == []
    bad = cert_findings("https://x", {"ok": False, "error": "hostname mismatch"}, now)
    assert bad[0].check_id == "tls.invalid_cert" and bad[0].severity == "critical"


@respx.mock
def test_domain_expiry() -> None:
    respx.get("https://rdap.org/domain/co.uk").mock(return_value=httpx.Response(404))
    respx.get("https://rdap.org/domain/example.co.uk").mock(
        return_value=httpx.Response(
            200,
            json={"events": [{"eventAction": "expiration", "eventDate": "2026-10-20T00:00:00Z"}]},
        )
    )
    with httpx.Client() as c:
        info = fetch_domain_expiry("www.example.co.uk", c)
    assert info["ok"] and info["domain"] == "example.co.uk"
    now = datetime(2026, 10, 7, tzinfo=UTC)
    out = domain_findings(info, now)
    assert out[0].check_id == "domain.expiring" and out[0].severity == "medium"


def test_unreachable_is_not_an_invalid_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    # An IPv6 address the worker can't route to, or a timeout, says nothing about the
    # certificate. Every address is tried, and "couldn't connect" gives no finding.
    import worker.jobs.tls as tls

    tried: list[str] = []

    def refuse(address: tuple[str, int], timeout: float) -> None:
        tried.append(address[0])
        raise OSError("Network is unreachable")

    monkeypatch.setattr(tls, "resolve_checked", lambda host, port: ["2001:db8::1", "192.0.2.1"])
    monkeypatch.setattr(tls.socket, "create_connection", refuse)
    info = tls.fetch_certificate("example.com")
    assert tried == ["2001:db8::1", "192.0.2.1"]
    assert info["ok"] is None
    assert cert_findings("https://example.com", info, datetime.now(UTC)) == []


def test_dns_failure_keeps_app_in_gatus(
    db: Session, gatus_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A lapsed domain or broken DNS is an outage Gatus must report, not a reason to stop
    # watching. Only addresses the guard refuses are left out.
    import worker.jobs.uptime as uptime
    from core.targets import TargetBlocked, TargetUnresolvable

    app = _app(db)

    def unresolvable(url: str, ports: object) -> list[str]:
        raise TargetUnresolvable("cannot resolve example.com")

    def internal(url: str, ports: object) -> list[str]:
        raise TargetBlocked("address 10.0.0.5 is not a public address")

    monkeypatch.setattr(uptime, "check_url_resolved", unresolvable)
    assert any(e["name"] == f"app-{app.id}" for e in build_config([app])["endpoints"])
    monkeypatch.setattr(uptime, "check_url_resolved", internal)
    assert all(e["name"] != f"app-{app.id}" for e in build_config([app])["endpoints"])


def test_one_malformed_host_doesnt_stop_every_other_apps_monitor(
    db: Session, gatus_env: None
) -> None:
    bad = _app(db, "https://shop..example.com", "shop..example.com")
    long = _app(db, f"https://{'a' * 64}.example.com", f"{'a' * 64}.example.com")
    good = _app(db, "https://93.184.215.14", "93.184.215.14")
    names = {e["name"] for e in build_config([bad, long, good])["endpoints"]}
    assert f"app-{good.id}" in names
    assert not names & {f"app-{bad.id}", f"app-{long.id}"}


def test_uptime_issue_recheck_explains_gatus(db: Session, gatus_env: None) -> None:
    # Gatus checks on its own (every minute by default) and closes the issue itself, so a re-check
    # has nothing to run.
    from tests.helpers import setup_admin

    app = _app(db)
    c = client()
    setup_admin(c)
    body = {"endpoint": f"app-{app.id}", "state": "triggered", "errors": "timeout"}
    c.post("/api/hooks/gatus", json=body, headers={"Authorization": "Bearer tok"})
    f = db.query(Finding).filter_by(check_id="uptime.down").one()
    r = c.post(f"/api/issues/{f.id}/recheck")
    assert r.status_code == 400 and "every minute" in r.json()["detail"]
