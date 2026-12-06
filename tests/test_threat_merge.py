"""Tests for advisories that describe one hole: records sharing a CVE merge into one threat without
losing the worst severity, the best title, a sibling's packages or its matches; a withdrawn sibling
takes only itself away; packages stored past the cap keep their matches; KEV finds a CVE kept in a
record's `upstream`; packages added mid-sync are compared; a stale feed doesn't hurry the next sync.
Uses: worker.jobs.threats, tests.threat_fakes, respx. Used by: pytest.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Job, Threat, ThreatFeed, ThreatMatch
from tests.test_threat_intel import kev_entry, write_kev
from tests.threat_fakes import FakeOsv, add_app, record, seed_feed
from worker.jobs.threats import inventory, run
from worker.jobs.threats.inventory import Item
from worker.queue import enqueue

NOW = datetime(2026, 11, 6, 12, tzinfo=UTC)
LATER = NOW + timedelta(hours=1)
CVE = "CVE-2026-1000"
LODASH = Item("npm", "lodash", "4.17.20")
UNDERSCORE = Item("npm", "underscore", "1.13.0")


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


def publish(fake: FakeOsv, osv_id: str, item: Item = LODASH, **over: Any) -> None:
    """A record for `item`, which OSV lists for the installed version."""
    fake.add(record(osv_id, item.name, **{"aliases": [CVE], **over}))
    fake.affected(osv_id, "npm", item.name, item.version)


def one_threat(db: Session) -> Threat:
    return db.scalars(select(Threat)).one()


def matches(db: Session) -> list[str]:
    return sorted(m.name for m in db.scalars(select(ThreatMatch)))


def test_a_later_record_with_no_severity_keeps_critical_and_the_alert_goes_out(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a", severity="CRITICAL")
    publish(fake, "PYSEC-1", severity=None, modified="2026-11-05T11:00:00Z")
    sync(db)
    assert one_threat(db).severity == "critical"
    alert = db.scalar(select(Alert).where(Alert.kind == "threat_affects_you"))
    assert alert is not None and alert.severity == "critical"


def test_a_worse_rating_from_a_later_record_wins(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a", severity="MODERATE")
    publish(fake, "GHSA-b", severity="HIGH", modified="2026-11-05T11:00:00Z")
    sync(db)
    assert one_threat(db).severity == "high"


def test_a_malicious_record_stays_malicious_when_a_plain_one_merges_in(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    publish(fake, "MAL-1")
    publish(fake, "GHSA-a", severity="HIGH", modified="2026-11-05T11:00:00Z")
    sync(db)
    threat = one_threat(db)
    assert threat.kind == "malicious" and threat.severity == "critical"


def test_a_record_with_no_text_doesnt_take_a_real_title_away(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a", summary="Prototype pollution in lodash")
    publish(fake, "PYSEC-1", summary=None, modified="2026-11-05T11:00:00Z")
    sync(db)
    assert one_threat(db).title == "Prototype pollution in lodash"


def test_a_real_title_replaces_an_id_or_a_long_details_line(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "PYSEC-1", summary=None)
    sync(db)
    assert one_threat(db).title == "PYSEC-1"
    publish(
        fake,
        "PYSEC-2",
        summary=None,
        details="Long words " * 20,
        modified="2026-11-05T11:00:00Z",
    )
    sync(db, LATER)
    assert one_threat(db).title.startswith("Long words")
    publish(fake, "GHSA-a", summary="Short summary", modified="2026-11-05T12:00:00Z")
    sync(db, LATER + timedelta(hours=1))
    assert one_threat(db).title == "Short summary"


def test_a_sibling_doesnt_reword_a_title_but_its_own_record_may(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a", summary="First words")
    publish(fake, "GHSA-b", summary="Other words", modified="2026-11-05T11:00:00Z")
    sync(db)
    assert one_threat(db).title == "First words"
    publish(fake, "GHSA-a", summary="Better words", modified="2026-11-05T12:00:00Z")
    sync(db, LATER)
    assert one_threat(db).title == "Better words"


def test_siblings_listing_different_packages_keep_both_matches(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH, UNDERSCORE)
    publish(fake, "GHSA-a")
    publish(fake, "PYSEC-1", UNDERSCORE, modified="2026-11-05T11:00:00Z")
    sync(db)
    assert matches(db) == ["lodash", "underscore"]
    assert {p["name"] for p in one_threat(db).packages} == {"lodash", "underscore"}


def test_a_re_read_of_one_sibling_leaves_the_others_match_alone(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH, UNDERSCORE)
    publish(fake, "GHSA-a")
    publish(fake, "PYSEC-1", UNDERSCORE, modified="2026-11-05T11:00:00Z")
    sync(db)
    publish(fake, "PYSEC-1", UNDERSCORE, modified="2026-11-05T12:00:00Z")
    sync(db, LATER)
    assert matches(db) == ["lodash", "underscore"]


def test_a_merged_threat_stays_whole_when_a_package_arrives_later(
    db: Session, fake: FakeOsv
) -> None:
    app_id = installed(db, LODASH, UNDERSCORE)
    publish(fake, "GHSA-a", fixed="4.17.21")
    publish(fake, "PYSEC-1", UNDERSCORE, modified="2026-11-05T11:00:00Z")
    sync(db)
    newer = Item("npm", "lodash", "4.17.19")
    fake.affected("GHSA-a", "npm", "lodash", "4.17.19")
    inventory.save_items(db, "app_sbom", app_id, [LODASH, UNDERSCORE, newer])
    db.commit()
    sync(db, LATER)  # re-applies the stored threat: _as_advisory
    assert matches(db) == ["lodash", "lodash", "underscore"]


def test_fixed_versions_from_both_records_are_kept(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a", fixed="4.17.21")
    publish(fake, "GHSA-b", fixed="4.18.0", modified="2026-11-05T11:00:00Z")
    sync(db)
    assert one_threat(db).packages[0]["fixed"] == ["4.17.21", "4.18.0"]


def test_a_package_past_the_stored_cap_keeps_its_match(db: Session, fake: FakeOsv) -> None:
    app_id = installed(db, Item("npm", "pkg-109", "1.0.0"))
    doc = record("GHSA-big", "pkg-0", fixed=None)
    doc["affected"] = [
        {"package": {"name": f"pkg-{n}", "ecosystem": "npm"}, "ranges": []} for n in range(120)
    ]
    fake.add(doc)
    fake.affected("GHSA-big", "npm", "pkg-109", "1.0.0")
    sync(db)
    assert matches(db) == ["pkg-109"]
    assert len(one_threat(db).packages) == 100
    more = [Item("npm", "pkg-109", "1.0.0"), Item("npm", "pkg-1", "1.0.0")]
    fake.affected("GHSA-big", "npm", "pkg-1", "1.0.0")
    inventory.save_items(db, "app_sbom", app_id, more)
    db.commit()
    sync(db, LATER)
    assert matches(db) == ["pkg-1", "pkg-109"]


def test_a_withdrawn_sibling_takes_only_itself_away(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a")
    publish(fake, "PYSEC-1", modified="2026-11-05T11:00:00Z")
    sync(db)
    withdrawn = "2026-11-05T12:00:00Z"
    fake.add(record("PYSEC-1", aliases=[CVE], modified=withdrawn, withdrawn=withdrawn))
    sync(db, LATER)
    threat = one_threat(db)
    assert threat.ref == "GHSA-a" and "PYSEC-1" not in threat.aliases
    assert matches(db) == ["lodash"]


def test_a_withdrawn_first_record_hands_the_threat_to_its_sibling(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    publish(fake, "GHSA-a")
    publish(fake, "PYSEC-1", modified="2026-11-05T11:00:00Z")
    sync(db)
    first = "2026-11-05T12:00:00Z"
    fake.add(record("GHSA-a", aliases=[CVE], modified=first, withdrawn=first))
    sync(db, LATER)
    threat = one_threat(db)
    assert threat.ref == "PYSEC-1" and "GHSA-a" not in threat.aliases
    assert matches(db) == ["lodash"]
    second = "2026-11-05T13:00:00Z"
    fake.add(record("PYSEC-1", aliases=[CVE], modified=second, withdrawn=second))
    sync(db, LATER + timedelta(hours=1))
    assert db.scalar(select(Threat)) is None and db.scalar(select(ThreatMatch)) is None


def test_a_kev_product_guess_gives_way_to_exact_package_data(db: Session, fake: FakeOsv) -> None:
    app_id = installed(db, LODASH)
    inventory.save_items(
        db, "app_frontend", app_id, [Item("npm", "acme-tool", "1.0.0")]
    )  # seen live
    db.commit()
    write_kev(kev_entry(CVE, "acme-tool"))
    sync(db)
    assert matches(db) == ["acme-tool"]
    publish(fake, "GHSA-a")
    sync(db, LATER)
    assert matches(db) == ["lodash"]


def test_kev_finds_a_cve_kept_in_a_records_upstream(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    publish(fake, "DEBIAN-1", aliases=[], upstream=[CVE])
    sync(db)
    assert one_threat(db).cves == [CVE]
    write_kev(kev_entry(CVE, "Acme Router"))
    sync(db, LATER)
    assert one_threat(db).ref == "DEBIAN-1"


def test_a_package_saved_while_the_sync_runs_is_really_compared(
    db: Session, fake: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_id = installed(db, UNDERSCORE)
    fake.add(record("GHSA-a", severity="CRITICAL"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)  # kept for Watching: nothing has lodash yet
    assert matches(db) == []
    real = run._sync_bucket

    def scan_finishes_meanwhile(*args: Any) -> None:
        real(*args)
        inventory.save_items(db, "app_sbom", app_id, [UNDERSCORE, LODASH])
        db.commit()

    monkeypatch.setattr(run, "_sync_bucket", scan_finishes_meanwhile)
    sync(db, LATER)
    assert matches(db) == ["lodash"]


def test_a_stale_feed_for_a_bucket_no_longer_used_doesnt_hurry_the_next_sync(db: Session) -> None:
    installed(db, LODASH)
    db.add(ThreatFeed(name="sync", checked_at=NOW - timedelta(minutes=30)))
    db.add(ThreatFeed(name="osv:Debian", behind=True))
    db.commit()
    run.queue_due_threat_sync(db, now=NOW)
    assert db.scalar(select(Job).where(Job.kind == run.KIND)) is None


def test_a_feed_behind_for_a_bucket_in_use_still_does(db: Session) -> None:
    app_id = installed(db, Item("Debian:12", "openssl", "3.0.0"))
    assert app_id
    db.add(ThreatFeed(name="sync", checked_at=NOW - timedelta(minutes=30)))
    db.add(ThreatFeed(name="osv:Debian", behind=True))
    db.commit()
    run.queue_due_threat_sync(db, now=NOW)
    assert db.scalar(select(Job).where(Job.kind == run.KIND)) is not None
