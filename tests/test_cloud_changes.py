"""Tests for hosting changes: what counts as a change between two checks' notes (the first check
is the baseline; something new, gone or unread never counts), the rows and the one alert a check
writes when a firewall rule or a watched setting differs, that a failed check or a part the token
can't read is never a change, the rows in Monitoring's feed, the cleanup, and that the notes stay
out of the API.

Uses: worker.jobs.cloud (watch, changes, run, the providers), app.services (monitoring_feed,
retention), worker.maintenance, respx, tests.test_cloud_providers. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

import httpx
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, CloudChange
from app.services import retention
from app.services.alerts import ALL_KINDS, save_enabled_kinds
from app.services.settings import set_setting
from tests.helpers import client, setup_admin
from tests.test_cloud_providers import (
    CF,
    GOOD,
    HC,
    SB,
    TOKEN,
    WORLD,
    _cf_api,
    _check,
    _hetzner_api,
    _rule,
    _sb_settings,
    _server,
    _vc_api,
)
from worker import maintenance
from worker.jobs.cloud import vercel
from worker.jobs.cloud.changes import ALERT_KIND
from worker.jobs.cloud.watch import INFO, MAX_CHANGES, NOTABLE, Watch, changes, lines


def _notes(**values: str) -> dict[str, dict[str, Any]]:
    watch = Watch()
    for key, value in values.items():
        watch.note(key, f"Setting {key}", value, notable=key.startswith("fw"))
    return watch.as_data()


def test_the_first_notes_are_the_baseline() -> None:
    assert changes(None, _notes(fw="tcp 22 from 1.2.3.4/32")) == []
    assert changes("nonsense", _notes(fw="x")) == []


def test_only_a_setting_both_checks_read_can_change() -> None:
    before = _notes(fw="tcp 22 from 1.2.3.4/32", ssl="strict", gone="on")
    after = _notes(fw="tcp 22 from 0.0.0.0/0", ssl="strict", new="on")
    found = changes(before, after)
    assert [(c.severity, c.title, c.old, c.new) for c in found] == [
        (NOTABLE, "Setting fw", "tcp 22 from 1.2.3.4/32", "tcp 22 from 0.0.0.0/0")
    ]
    assert changes(before, before) == []


def test_notable_changes_come_first_and_the_rows_are_capped() -> None:
    before = _notes(**{f"s{n}": "a" for n in range(MAX_CHANGES + 5)}, fw="a")
    after = _notes(**{f"s{n}": "b" for n in range(MAX_CHANGES + 5)}, fw="b")
    found = changes(before, after)
    assert len(found) == MAX_CHANGES
    assert found[0].severity == NOTABLE and {c.severity for c in found[1:]} == {INFO}


def test_lines_are_stable_and_never_empty() -> None:
    assert lines(["b", "a", "b"]) == "a\nb"
    assert lines([]) == "none"


def _firewall(*rules: dict[str, Any]) -> dict[str, Any]:
    return {"id": 9, "name": "web", "rules": list(rules)}


def _rows(db: Session) -> list[CloudChange]:
    return list(db.scalars(select(CloudChange).order_by(CloudChange.id)))


def _alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == ALERT_KIND)))


@respx.mock
def test_a_changed_firewall_rule_makes_a_row_and_one_alert(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD))])
    _check(db)
    assert _rows(db) == [] and _alerts(db) == []  # the baseline is quiet

    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD), _rule("22", WORLD))])
    _check(db)
    (row,) = _rows(db)
    assert (row.provider, row.severity) == ("hetzner", "medium")
    assert row.title == "Firewall web: what it lets in"
    assert row.old_value == "tcp 443 from 0.0.0.0/0, ::/0"
    assert row.new_value == "tcp 22 from 0.0.0.0/0, ::/0\ntcp 443 from 0.0.0.0/0, ::/0"
    (alert,) = _alerts(db)
    assert alert.title == "Hetzner Cloud: Firewall web: what it lets in"
    assert alert.severity == "medium" and "Was: tcp 443" in alert.message

    _check(db)  # nothing moved since
    assert len(_rows(db)) == 1 and len(_alerts(db)) == 1


@respx.mock
def test_one_alert_per_check_and_none_for_a_small_change(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD))])
    _check(db)
    # The firewall comes off the server, its rule changes, and backups go off.
    _hetzner_api([_server("box", [], backups=False)], [_firewall(_rule("80", WORLD))])
    _check(db)
    assert {(r.title, r.severity) for r in _rows(db)} == {
        ("Firewall web: what it lets in", "medium"),
        ("Server box: firewalls applied", "medium"),
        ("Server box: backups", "info"),
    }
    (alert,) = _alerts(db)
    assert alert.title.startswith("Hetzner Cloud: 2 changes, the first: ")

    _hetzner_api([_server("box", [])], [_firewall(_rule("80", WORLD))])  # only backups, back on
    _check(db)
    assert len(_rows(db)) == 4 and len(_alerts(db)) == 1


@respx.mock
def test_the_alert_can_be_switched_off_and_the_row_stays(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    save_enabled_kinds(db, set(ALL_KINDS) - {ALERT_KIND})
    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD))])
    _check(db)
    _hetzner_api([_server("box", [9])], [_firewall(_rule("22", WORLD))])
    _check(db)
    assert len(_rows(db)) == 1 and _alerts(db) == []


@respx.mock
def test_a_failed_check_is_never_a_change(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD))])
    _check(db)
    respx.get(f"{HC}/firewalls").mock(return_value=httpx.Response(500, json={}))
    row = _check(db)
    assert row is not None and row.status == "failed" and _rows(db) == []
    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD))])
    _check(db)
    assert _rows(db) == []  # compared with the last good check, which saw the same


def _supabase_api(network: dict[str, Any], status: int = 200) -> None:
    _sb_settings()
    respx.get(f"{SB}/projects/abc/network-restrictions").mock(
        return_value=httpx.Response(status, json=network)
    )
    respx.get(f"{SB}/projects").mock(
        return_value=httpx.Response(200, json=[{"id": "abc", "name": "shop"}])
    )
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )


@respx.mock
def test_a_part_the_token_cant_read_is_never_a_change(db: Session) -> None:
    set_setting(db, "supabase_token", TOKEN)
    locked = {"config": {"dbAllowedCidrs": ["1.2.3.4/32"]}}
    _supabase_api(locked)
    _check(db, "supabase")
    _supabase_api({}, status=403)  # the permission was taken away
    _check(db, "supabase")
    assert _rows(db) == []
    _supabase_api({"config": {"dbAllowedCidrs": ["0.0.0.0/0"]}})  # readable again: a new baseline
    _check(db, "supabase")
    assert _rows(db) == []
    _supabase_api(locked)
    _check(db, "supabase")
    (row,) = _rows(db)
    assert row.title == "shop: addresses the database accepts" and row.severity == "medium"
    assert (row.old_value, row.new_value) == ("0.0.0.0/0", "1.2.3.4/32")


@respx.mock
def test_cloudflare_notes_a_changed_ssl_mode(db: Session) -> None:
    set_setting(db, "cloudflare_token", TOKEN)
    _cf_api(GOOD, [])
    _check(db, "cloudflare")
    _cf_api({**GOOD, "ssl": "flexible", "min_tls_version": "1.3"}, [])
    _check(db, "cloudflare")
    assert {(r.title, r.old_value, r.new_value, r.severity) for r in _rows(db)} == {
        ("example.com: SSL mode", "strict", "flexible", "medium"),
        ("example.com: minimum TLS version", "1.2", "1.3", "info"),
    }
    assert respx.get(f"{CF}/zones").called


@respx.mock
def test_vercel_notes_protection_and_firewall_switches() -> None:
    project = {"id": "p1", "name": "site", "ssoProtection": {"x": 1}, "gitForkProtection": True}
    _vc_api([project])
    _, before = vercel.check(TOKEN)
    _vc_api([{**project, "ssoProtection": None}], firewall={"firewallEnabled": False})
    _, after = vercel.check(TOKEN)
    found = changes(before["watch"], after["watch"])
    assert {(c.title, c.old, c.new) for c in found} == {
        ("site: preview deployments", "protected", "public"),
        ("site: Vercel firewall", "on", "off"),
    }


@respx.mock
def test_hosting_changes_show_in_the_feed_and_stay_out_of_the_cloud_api(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("box", [9])], [_firewall(_rule("443", WORLD))])
    _check(db)
    _hetzner_api([_server("box", [9])], [_firewall(_rule("22", ["1.2.3.4/32"]))])
    _check(db)
    (row,) = c.get("/api/monitoring/feed").json()
    assert (row["source"], row["change"], row["severity"]) == ("hosting", "changed", "medium")
    assert row["app_id"] is None and row["app_name"] == "Hetzner Cloud" and row["project"] == ""
    assert row["finding_id"] is None and row["code"] == ""
    assert row["new_value"] == "tcp 22 from 1.2.3.4/32"
    hetzner = next(r for r in c.get("/api/cloud").json() if r["provider"] == "hetzner")
    assert "watch" not in hetzner["data"] and hetzner["data"]["servers"]


def test_old_rows_go_with_the_retention_window(db: Session) -> None:
    for title, days in (("Old", 91), ("Recent", 89)):
        db.add(CloudChange(provider="hetzner", title=title, at=utcnow() - timedelta(days=days)))
    db.commit()
    assert "cloud_changes" in {rule.table for rule in retention.RAW}
    assert maintenance.prune_old_data(db)["cloud_changes"] == 1
    assert [row.title for row in _rows(db)] == ["Recent"]
