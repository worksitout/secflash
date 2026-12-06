"""What to alert on: the defaults, the groups the Alerts page reads, saving topics and numbers,
parts of a kind that switch on their own (disk and memory, the two threat reasons), the numbers
reaching the checks that use them, and Reset to default (admins only; channels stay).

Uses: app.services (alert_topics, alerts, channel_rules, settings), worker.jobs (tls, uptime,
server.machine, threats.notify), tests.client helpers. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Event
from app.services import alert_topics as topics
from app.services import channel_rules
from app.services.alerts import ALL_KINDS, DEFAULT_OFF, enabled_kinds
from app.services.settings import get_setting, set_setting
from tests.helpers import invite_user
from tests.test_alert_rules_api import _admin
from worker.jobs import tls
from worker.jobs.server import machine


@pytest.fixture(autouse=True)
def _every_alert_kind_on() -> None:
    """Here the real defaults count (tests/conftest.py switches every kind on elsewhere)."""


def test_every_kind_is_a_topic_and_the_defaults_leave_the_noisy_ones_off(db: Session) -> None:
    assert {t.kind for t in topics.TOPICS.values()} == set(ALL_KINDS)
    assert enabled_kinds(db) == set(ALL_KINDS) - DEFAULT_OFF
    on = topics.topics_on(db)
    assert {"app_down", "new_leak", "threat_exploited", "server_disk", "ssl_expiring"} <= on
    assert not on & {"new_script", "app_changed", "cloud_changed", "score_dropped"}
    groups = topics.overview(db)["groups"]
    assert [g["label"] for g in groups][:2] == ["Uptime", "Keys and break-ins"]
    rows = {t["id"]: t for g in groups for t in g["topics"]}
    assert rows["server_disk"]["number"]["value"] == 90
    assert rows["new_script"]["default_on"] is False and rows["app_down"]["default_on"] is True


def test_saving_switches_parts_on_their_own_and_keeps_the_kind_on(db: Session) -> None:
    on = (topics.topics_on(db) - {"server_memory", "threat_critical"}) | {"new_script"}
    topics.save(db, on, {"alert_disk_pct": 80, "alert_cert_days": 21})
    assert topics.topics_on(db) == on
    kinds = enabled_kinds(db)
    assert {"server_health", "threat_affects_you", "new_script"} <= kinds
    assert topics.number(db, topics.DISK) == 80 and topics.number(db, topics.MEMORY) == 90
    # Both parts off: the kind itself is off, so a channel rule can't pick it either.
    topics.save(db, on - {"server_disk"}, {})
    assert "server_health" not in enabled_kinds(db)
    # The kind switched back on elsewhere (over MCP) with every part off: the kind wins, so it
    # never reads as on while nothing can alert.
    set_setting(db, "alerts_enabled", ",".join(ALL_KINDS))
    assert {"server_disk", "server_memory"} <= topics.topics_on(db)
    assert "threat_critical" not in topics.topics_on(db)


def test_a_save_refuses_what_does_not_exist(db: Session) -> None:
    with pytest.raises(topics.TopicsInvalid):
        topics.save(db, {"nope"}, {})
    with pytest.raises(topics.TopicsInvalid):
        topics.save(db, set(), {"alert_disk_pct": 20})
    with pytest.raises(topics.TopicsInvalid):
        topics.save(db, set(), {"alert_everything": 5})
    set_setting(db, "alert_disk_pct", "banana")
    assert topics.number(db, topics.DISK) == 90


def test_the_numbers_move_the_checks(db: Session) -> None:
    reading = {"disks": [{"mount": "/", "used_pct": 84}], "memory": {"used_pct": 70}}
    assert machine.health_findings(reading, "box") == []
    got = machine.health_findings(reading, "box", disk_pct=80, memory_pct=60)
    assert [f.check_id for f in got] == ["server.disk_full./", "server.memory_low"]
    now = datetime.now(UTC)
    cert = {"ok": True, "not_after": (now + timedelta(days=20, hours=1)).isoformat()}
    assert tls.cert_findings("https://a.example", cert, now) == []
    assert len(tls.cert_findings("https://a.example", cert, now, 30)) == 1
    topics.save(db, topics.topics_on(db), {"alert_cert_days": 30, "alert_domain_days": 60})
    assert tls.expiry_days(db) == (30, 60)


def test_gatus_asks_with_the_saved_days(db: Session) -> None:
    from tests.test_uptime import _app
    from worker.jobs.uptime import build_config

    app = _app(db)
    eps = {
        e["name"]: e["conditions"][0]
        for e in build_config([app], check_dns=False, cert_days=30, domain_days=60)["endpoints"]
    }
    assert eps[f"cert-{app.id}"] == "[CERTIFICATE_EXPIRATION] > 720h"
    assert eps[f"domain-{app.id}"] == "[DOMAIN_EXPIRATION] > 1440h"


def test_memory_alerts_can_be_off_while_disk_alerts_stay(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_server_health import _health_run, _server, _set_health

    server = _server(db)
    topics.save(db, topics.topics_on(db) - {"server_memory"}, {"alert_disk_pct": 80})
    _set_health(monkeypatch, disks=[{"mount": "/", "used_pct": 85}], memory={"used_pct": 97})
    _health_run(db, server)
    titles = [a.title for a in db.query(Alert).filter_by(kind="server_health")]
    assert len(titles) == 1 and "Disk / is 85% full" in titles[0]


def test_the_api_reads_and_saves_for_admins(db: Session) -> None:
    client = _admin()
    got = client.get("/api/alerts/topics").json()
    on = [t["id"] for g in got["groups"] for t in g["topics"] if t["on"]]
    assert "app_down" in on and "app_changed" not in on
    saved = client.put(
        "/api/alerts/topics",
        json={"on": [*on, "app_changed"], "numbers": {"alert_memory_pct": 85}},
    )
    assert saved.status_code == 200
    rows = {t["id"]: t for g in saved.json()["groups"] for t in g["topics"]}
    assert rows["app_changed"]["on"] and rows["server_memory"]["number"]["value"] == 85
    bad = client.put("/api/alerts/topics", json={"on": ["nope"], "numbers": {}})
    assert bad.status_code == 422


def test_reset_goes_back_to_a_new_install_and_leaves_channels_alone(db: Session) -> None:
    on, numbers = topics.defaults()
    # A new install reads exactly the defaults.
    assert topics.topics_on(db) == on
    assert {k: topics.number(db, n) for k, n in topics.NUMBERS.items()} == numbers
    set_setting(db, "ntfy_url", "https://ntfy.example/keep")
    rule = {**channel_rules.current_values(channel_rules.default_rule("ntfy")), "rate_minutes": 30}
    channel_rules.save_rule(db, "ntfy", rule)
    topics.save(db, {"app_down", "new_script", "server_cpu"}, {"alert_disk_pct": 70})
    assert topics.topics_on(db) != on

    topics.reset(db)
    assert topics.topics_on(db) == on
    assert enabled_kinds(db) == set(ALL_KINDS) - DEFAULT_OFF
    assert topics.number(db, topics.DISK) == numbers["alert_disk_pct"] == 90
    # The channel, its secret and its rule are kept.
    assert get_setting(db, "ntfy_url") == "https://ntfy.example/keep"
    assert channel_rules.rule_of(db, "ntfy").rate_minutes == 30


def test_the_api_resets_for_admins_only(db: Session) -> None:
    admin = _admin()
    on = [t["id"] for g in admin.get("/api/alerts/topics").json()["groups"] for t in g["topics"]]
    admin.put("/api/alerts/topics", json={"on": on, "numbers": {"alert_cert_days": 3}})
    member, _ = invite_user(admin)
    assert member.post("/api/alerts/topics/reset").status_code == 403
    out = admin.post("/api/alerts/topics/reset")
    assert out.status_code == 200
    rows = [t for g in out.json()["groups"] for t in g["topics"]]
    assert all(t["on"] == t["default_on"] for t in rows)
    assert all(t["number"]["value"] == t["number"]["default"] for t in rows if t["number"])
    logged = select(Event.message).where(Event.kind == "settings_changed")
    last = db.scalar(logged.order_by(Event.id.desc()).limit(1))
    assert last == "What to alert on was reset to the defaults"
