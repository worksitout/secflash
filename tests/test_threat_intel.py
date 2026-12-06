"""Tests for what KEV, EPSS and alerts add to the sync: May affect you and Watching from a KEV
entry, merging through a CVE, exploited and EPSS on every threat, one alert per threat when
exploited or critical, the master switch, a quiet first read, and the two switches for the other
holes (in a library, in server software): once, when first found, and never a backlog.
Uses: worker.jobs.threats, tests.threat_fakes, respx. Used by: pytest.
"""

import gzip
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Server, Threat, ThreatFeed, ThreatMatch
from app.services import alert_topics
from app.services.alerts import ALL_KINDS, save_enabled_kinds
from tests.threat_fakes import FakeOsv, add_app, record, seed_feed
from worker.jobs.security import exploit_data
from worker.jobs.threats import inventory, run
from worker.jobs.threats.inventory import Item
from worker.queue import enqueue

NOW = datetime(2026, 11, 6, 12, tzinfo=UTC)
LODASH = Item("npm", "lodash", "4.17.20")
EPSS_HEAD = "#model_version:v2025,score_date:2026-11-05T00:00:00+0000\ncve,epss,percentile\n"


def kev_entry(cve: str, product: str, added: str = "2026-11-04", **over: Any) -> dict[str, Any]:
    return {
        "cveID": cve,
        "vendorProject": "Acme",
        "product": product,
        "vulnerabilityName": f"{product} hole",
        "dateAdded": added,
        **over,
    }


def write_kev(*entries: dict[str, Any]) -> None:
    path = exploit_data.kev_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"dateReleased": "2026-11-05", "vulnerabilities": list(entries)}
    path.write_text(json.dumps(doc), encoding="utf-8")


def write_epss(rows: dict[str, float]) -> None:
    path: Path = exploit_data.epss_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(f"{cve},{score},0.9\n" for cve, score in rows.items())
    path.write_bytes(gzip.compress((EPSS_HEAD + body).encode()))


@pytest.fixture(autouse=True)
def _no_downloads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run, "refresh_exploit_data", lambda **_: [])


@pytest.fixture
def fake() -> Iterator[FakeOsv]:
    with respx.mock(assert_all_called=False) as router:
        f = FakeOsv()
        f.mount(router)
        yield f


def sync(db: Session, now: datetime = NOW) -> None:
    run.run_threat_sync(db, enqueue(db, run.KIND), now=now, budget=60)


def installed(db: Session, *items: Item, source: str = "app_sbom") -> int:
    app = add_app(db, linked=True)
    inventory.save_items(db, source, app.id, items)
    seed_feed(db, "osv:npm")
    db.commit()
    return app.id


def alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == "threat_affects_you")))


def affected(fake: FakeOsv, osv_id: str, **over: Any) -> None:
    fake.add(record(osv_id, **over))
    fake.affected(osv_id, "npm", "lodash", "4.17.20")


def test_a_new_kev_entry_on_a_matching_product_may_affect_you(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH, source="app_frontend")  # a library seen on the live site
    write_kev(kev_entry("CVE-2026-1000", "Lodash"), kev_entry("CVE-2026-1010", "Exchange Server"))
    sync(db)
    by = {t.ref: t for t in db.scalars(select(Threat))}
    assert by["CVE-2026-1000"].kind == "product" and by["CVE-2026-1000"].exploited
    assert by["CVE-2026-1000"].exploited_on == "2026-11-04"
    match = db.scalars(select(ThreatMatch)).one()
    assert (match.threat_id, match.state) == (by["CVE-2026-1000"].id, "may_affect")
    assert by["CVE-2026-1010"].serious  # Watching: serious, not on your stack
    assert alerts(db) == []  # May affect you waits for the digest


def test_old_kev_entries_arent_news(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    write_kev(kev_entry("CVE-2021-1000", "Lodash", added="2021-11-03"))
    sync(db)
    assert db.scalar(select(Threat)) is None


def test_an_osv_record_merges_with_the_kev_row_through_its_cve(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    write_kev(kev_entry("CVE-2026-1000", "Lodash"))
    sync(db)
    affected(fake, "GHSA-a", aliases=["CVE-2026-1000"])
    sync(db, NOW + timedelta(hours=1))
    threat = db.scalars(select(Threat)).one()
    assert threat.ref == "CVE-2026-1000" and threat.kind == "package"
    assert "GHSA-a" in threat.aliases and threat.exploited
    match = db.scalars(select(ThreatMatch)).one()
    assert match.state == "affects" and match.fixed_version == "4.17.21"


def test_exploited_and_epss_reach_a_threat_found_earlier(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    affected(fake, "GHSA-a", aliases=["CVE-2026-1000"])
    sync(db)
    threat = db.scalars(select(Threat)).one()
    assert not threat.exploited and threat.epss is None
    write_kev(kev_entry("CVE-2026-1000", "Something else"))
    write_epss({"CVE-2026-1000": 0.42})
    sync(db, NOW + timedelta(hours=1))
    db.refresh(threat)
    assert threat.exploited and threat.exploited_on == "2026-11-04"
    assert threat.epss == pytest.approx(0.42)
    assert len(list(db.scalars(select(Threat)))) == 1


def test_critical_alerts_once_and_a_new_advisory_change_doesnt_repeat_it(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    affected(fake, "GHSA-a", severity="CRITICAL")
    sync(db)
    assert len(alerts(db)) == 1
    alert = alerts(db)[0]
    assert alert.severity == "critical" and "lodash 4.17.20" in alert.title
    assert "4.17.21" in alert.message
    fake.add(record("GHSA-a", severity="CRITICAL", modified="2026-11-05T11:00:00Z"))
    sync(db, NOW + timedelta(hours=1))
    assert len(alerts(db)) == 1


def test_an_ordinary_hole_waits_for_the_digest_until_it_is_exploited(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    affected(fake, "GHSA-a", aliases=["CVE-2026-1000"], severity="MODERATE")
    sync(db)
    assert alerts(db) == []
    write_kev(kev_entry("CVE-2026-1000", "Other"))
    sync(db, NOW + timedelta(hours=1))
    sync(db, NOW + timedelta(hours=2))
    assert len(alerts(db)) == 1 and "exploited" in alerts(db)[0].message.lower()


def test_a_malicious_package_alerts_and_says_to_remove_it(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    affected(fake, "MAL-2026-1", fixed=None, severity=None)
    sync(db)
    assert len(alerts(db)) == 1 and "Remove" in alerts(db)[0].message


def test_one_app_alert_carries_the_app_so_its_rules_and_mute_apply(
    db: Session, fake: FakeOsv
) -> None:
    app_id = installed(db, LODASH)
    affected(fake, "GHSA-a", severity="CRITICAL")
    sync(db)
    assert alerts(db)[0].app_id == app_id


def test_a_kind_turned_off_sends_nothing(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    save_enabled_kinds(db, set(ALL_KINDS) - {"threat_affects_you"})
    db.commit()
    affected(fake, "GHSA-a", severity="CRITICAL")
    sync(db)
    assert alerts(db) == []


def test_a_first_read_of_a_feed_stays_quiet(db: Session, fake: FakeOsv) -> None:
    app = add_app(db, linked=True)
    inventory.save_items(db, "app_sbom", app.id, [LODASH])
    db.commit()
    affected(fake, "GHSA-a", severity="CRITICAL")
    sync(db)
    assert db.scalars(select(ThreatMatch)).one().state == "affects"
    assert alerts(db) == []  # the backlog is on the page; nobody gets paged for it
    affected(fake, "GHSA-b", severity="CRITICAL", modified="2026-11-05T15:00:00Z")
    sync(db, NOW + timedelta(hours=1))
    assert len(alerts(db)) == 1


def test_a_server_match_alert_names_the_server(db: Session, fake: FakeOsv) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    inventory.save_items(db, "server_package", server.id, [Item("npm", "lodash", "4.17.20")])
    seed_feed(db, "osv:npm")
    db.commit()
    affected(fake, "GHSA-a", severity="CRITICAL")
    sync(db)
    assert "box" in alerts(db)[0].title and alerts(db)[0].app_id is None


def test_a_failed_download_shows_on_its_feed(
    db: Session, fake: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(*, client: Any, outcome: dict[str, str]) -> list[str]:
        outcome.update(kev="failed: HTTP 503", epss="unchanged")
        return []

    monkeypatch.setattr(run, "refresh_exploit_data", failing)
    write_kev(kev_entry("CVE-2026-1000", "Other"))
    sync(db)
    kev, epss = db.get(ThreatFeed, "kev"), db.get(ThreatFeed, "epss")
    assert kev and kev.status == "failed" and "503" in kev.error
    assert epss and epss.status == "ok"
    assert db.scalars(select(Threat)).one().ref == "CVE-2026-1000"  # old file still used


def _tick(db: Session, *parts: str) -> None:
    alert_topics.save(db, alert_topics.topics_on(db) | set(parts), {})
    db.commit()


def test_another_hole_in_a_library_alerts_once_when_its_switch_is_on(
    db: Session, fake: FakeOsv
) -> None:
    app_id = installed(db, LODASH)
    affected(fake, "GHSA-old", severity="MODERATE")
    sync(db)
    assert alerts(db) == []  # off unless ticked
    _tick(db, "threat_other")
    sync(db, NOW + timedelta(hours=1))
    assert alerts(db) == []  # found before the switch went on: no backlog
    affected(fake, "GHSA-a", severity="HIGH", modified="2026-11-05T15:00:00Z")
    sync(db, NOW + timedelta(hours=2))
    (alert,) = alerts(db)
    assert alert.severity == "medium" and alert.app_id == app_id
    assert alert.title == "shop: new hole in lodash 4.17.20 (GHSA-a)"
    sync(db, NOW + timedelta(hours=3))
    assert len(alerts(db)) == 1  # once per hole


def test_a_hole_alerted_as_ordinary_still_alerts_when_it_turns_exploited(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    _tick(db, "threat_other")
    affected(fake, "GHSA-a", aliases=["CVE-2026-1000"], severity="MODERATE")
    sync(db)
    assert [a.severity for a in alerts(db)] == ["medium"]
    write_kev(kev_entry("CVE-2026-1000", "Other"))
    sync(db, NOW + timedelta(hours=1))
    sync(db, NOW + timedelta(hours=2))
    assert [a.severity for a in alerts(db)] == ["medium", "critical"]


def test_other_holes_in_one_sync_are_one_alert_per_threat_not_per_package(
    db: Session, fake: FakeOsv
) -> None:
    app = add_app(db, linked=True)
    inventory.save_items(db, "app_sbom", app.id, [LODASH, Item("npm", "express", "4.0.0")])
    seed_feed(db, "osv:npm")
    db.commit()
    _tick(db, "threat_other")
    fake.add(record("GHSA-a", severity="MODERATE"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    fake.add(record("GHSA-b", name="express", severity="LOW"))
    fake.affected("GHSA-b", "npm", "express", "4.0.0")
    sync(db)
    (alert,) = alerts(db)
    assert alert.title.startswith("2 new holes affect shop") and alert.severity == "medium"


def test_server_software_has_its_own_switch(db: Session, fake: FakeOsv) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    inventory.save_items(db, "server_package", server.id, [Item("npm", "lodash", "4.17.20")])
    seed_feed(db, "osv:npm")
    db.commit()
    _tick(db, "threat_other")  # the library switch says nothing about a server
    affected(fake, "GHSA-a", severity="MODERATE")
    sync(db)
    assert alerts(db) == []
    _tick(db, "threat_server")
    affected(fake, "GHSA-b", severity="MODERATE", modified="2026-11-05T15:00:00Z")
    sync(db, NOW + timedelta(hours=1))
    (alert,) = alerts(db)
    assert "box" in alert.title and "GHSA-b" in alert.title and alert.app_id is None
    assert alert.severity == "medium"
