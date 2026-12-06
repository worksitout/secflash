"""Tests for the hourly sync on a fake OSV: an advisory for an installed version shows as Affects
you, only a local name match is asked about, Watching, failed feeds keep old data and their place,
packages added later, narrowed or withdrawn advisories. See also tests/test_threat_intel.py.
Uses: worker.jobs.threats, tests.threat_fakes, respx. Used by: pytest.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import InventoryItem, Job, Server, Threat, ThreatFeed, ThreatMatch
from app.services import threats
from tests.threat_fakes import FakeOsv, add_app, add_threat, record, seed_feed
from worker import light
from worker.jobs.threats import inventory, osv, run
from worker.jobs.threats.inventory import Item
from worker.main import run_one
from worker.queue import enqueue

NOW = datetime(2026, 11, 6, 12, tzinfo=UTC)
LODASH = Item("npm", "lodash", "4.17.20")


@pytest.fixture(autouse=True)
def _no_downloads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run, "refresh_exploit_data", lambda **_: [])


@pytest.fixture
def fake() -> Iterator[FakeOsv]:
    with respx.mock(assert_all_called=False) as router:
        f = FakeOsv()
        f.mount(router)
        yield f


def sync(db: Session, now: datetime = NOW, budget: float = 60) -> None:
    run.run_threat_sync(db, enqueue(db, run.KIND), now=now, budget=budget)


def installed(db: Session, *items: Item) -> int:
    app = add_app(db, linked=True)
    inventory.save_items(db, "app_sbom", app.id, items)
    seed_feed(db, "osv:npm")
    db.commit()
    return app.id


def only_match(db: Session) -> ThreatMatch:
    return db.scalars(select(ThreatMatch)).one()


def test_a_new_advisory_for_an_installed_version_shows_as_affects_you(
    db: Session, fake: FakeOsv
) -> None:
    app_id = installed(db, LODASH)
    fake.add(record("GHSA-a", aliases=["CVE-2026-1001"], fixed="4.17.21"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    threat = db.scalars(select(Threat)).one()
    assert (threat.ref, threat.kind, threat.severity) == ("GHSA-a", "package", "high")
    assert threat.cves == ["CVE-2026-1001"]
    match = only_match(db)
    assert (match.source_type, match.source_id, match.state) == ("app_sbom", app_id, "affects")
    assert (match.version, match.fixed_version) == ("4.17.20", "4.17.21")
    assert match.first_seen_at == NOW


def test_only_a_name_match_is_ever_asked_about(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH, Item("npm", "next", "15.0.0"), Item("npm", "react", "19.0.0"))
    fake.add(record("GHSA-other", "left-pad"))
    fake.add(record("GHSA-a", modified="2026-11-05T10:30:00Z"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    assert fake.queries == [
        {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}
    ]


def test_a_version_osv_doesnt_list_stays_out(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))  # the name matches; the query lists nothing for this version
    sync(db)
    assert db.scalar(select(Threat)) is None and db.scalar(select(ThreatMatch)) is None


def test_pypi_names_match_however_they_are_written(db: Session, fake: FakeOsv) -> None:
    app = add_app(db, linked=True)
    inventory.save_items(db, "app_sbom", app.id, [Item("PyPI", "zope.interface", "5.0")])
    seed_feed(db, "osv:PyPI")
    db.commit()
    fake.add(record("PYSEC-1", "Zope-Interface", "PyPI"), "PyPI")
    fake.affected("PYSEC-1", "PyPI", "Zope-Interface", "5.0")
    sync(db)
    assert only_match(db).state == "affects"


def test_a_serious_threat_elsewhere_goes_to_watching_and_the_rest_stays_out(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-big", "left-pad", severity="CRITICAL"))
    fake.add(record("GHSA-small", "left-pad", severity="MODERATE"))
    fake.add(record("MAL-2026-9", "left-pad", fixed=None, severity=None))
    sync(db)
    threat = db.scalars(select(Threat)).one()
    assert threat.ref == "GHSA-big" and threat.serious
    assert db.scalar(select(ThreatMatch)) is None


def test_a_threat_in_another_ecosystem_isnt_on_your_radar(db: Session, fake: FakeOsv) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    inventory.save_items(db, "server_package", server.id, [Item("Debian:12", "curl", "7.88")])
    seed_feed(db, "osv:Debian")
    db.commit()
    fake.add(record("DSA-1", "curl", "Debian:13", severity="CRITICAL"), "Debian")
    sync(db)
    assert db.scalar(select(Threat)) is None


def test_a_server_package_reads_the_distros_bucket_and_asks_for_its_release(
    db: Session, fake: FakeOsv
) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    inventory.save_items(
        db,
        "server_package",
        server.id,
        [Item("Debian:12", "ffmpeg", "7:5.1.3-1", exposure="server")],
    )
    seed_feed(db, "osv:Debian")
    db.commit()
    fake.add(record("DSA-2", "ffmpeg", "Debian:12", fixed="7:5.1.9-0+deb12u1"), "Debian")
    fake.affected("DSA-2", "Debian:12", "ffmpeg", "7:5.1.3-1")
    sync(db)
    match = only_match(db)
    assert match.exposure == "server" and match.fixed_version == "7:5.1.9-0+deb12u1"


def test_the_fixed_version_is_the_next_one_above_yours(db: Session, fake: FakeOsv) -> None:
    installed(db, Item("npm", "lodash", "4.17.20"))
    doc = record("GHSA-a")
    doc["affected"][0]["ranges"] = [
        {"events": [{"introduced": "0"}, {"fixed": "3.10.2"}]},
        {"events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]},
        {"events": [{"introduced": "5.0.0"}, {"fixed": "5.1.0"}]},
    ]
    fake.add(doc)
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    assert only_match(db).fixed_version == "4.17.21"


def test_no_fix_yet_is_an_open_match_with_no_fixed_version(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a", fixed=None))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    assert only_match(db).state == "affects" and only_match(db).fixed_version == ""


def test_an_item_without_a_version_may_be_affected(db: Session, fake: FakeOsv) -> None:
    installed(db, Item("npm", "lodash", ""))
    fake.add(record("GHSA-a"))
    sync(db)
    assert only_match(db).state == "may_affect" and fake.queries == []


def test_an_unchanged_list_is_one_conditional_request_and_nothing_else(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    asked = len(fake.queries)
    feed = db.get(ThreatFeed, "osv:npm")
    assert feed and feed.etag and feed.cursor == osv.stamp("2026-11-05T10:00:00.5Z")
    sync(db, NOW + timedelta(hours=1))
    assert len(fake.queries) == asked
    db.refresh(feed)
    assert feed.status == "ok" and feed.checked_at == NOW + timedelta(hours=1)


def test_a_failed_feed_keeps_old_data_shows_why_and_picks_up_where_it_was(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    fake.down.add("npm")
    fake.add(record("GHSA-b", modified="2026-11-05T11:00:00Z"))
    fake.affected("GHSA-b", "npm", "lodash", "4.17.20")
    sync(db, NOW + timedelta(hours=1))
    feed = db.get(ThreatFeed, "osv:npm")
    assert feed and feed.status == "failed" and "503" in feed.error
    assert feed.ok_at == NOW
    assert db.scalars(select(Threat)).one().ref == "GHSA-a"  # the old row stays
    fake.down.clear()
    sync(db, NOW + timedelta(hours=2))
    db.refresh(feed)
    assert feed.status == "ok" and feed.error == ""
    assert {t.ref for t in db.scalars(select(Threat))} == {"GHSA-a", "GHSA-b"}


def test_a_failed_query_leaves_the_advisory_for_the_next_run(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    fake.query_down = True
    sync(db)
    feed = db.get(ThreatFeed, "osv:npm")
    assert feed and feed.status == "failed" and db.scalar(select(Threat)) is None
    fake.query_down = False
    sync(db, NOW + timedelta(hours=1))
    assert only_match(db).state == "affects"


def test_running_out_of_time_leaves_the_feed_behind_not_lost(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db, budget=0)
    feed = db.get(ThreatFeed, "osv:npm")
    assert feed and feed.behind and db.scalar(select(Threat)) is None
    sync(db, NOW + timedelta(minutes=10))
    db.refresh(feed)
    assert not feed.behind and only_match(db).state == "affects"


def test_a_package_added_later_meets_the_threats_already_known(db: Session, fake: FakeOsv) -> None:
    app_id = installed(db, Item("npm", "next", "15.0.0"))
    fake.add(record("GHSA-big", severity="CRITICAL", fixed="4.17.21"))
    fake.affected("GHSA-big", "npm", "lodash", "4.17.20")
    sync(db)
    assert db.scalar(select(ThreatMatch)) is None  # watching: not on the stack
    inventory.save_items(db, "app_sbom", app_id, [Item("npm", "next", "15.0.0"), LODASH])
    db.commit()
    sync(db, NOW + timedelta(hours=1))
    match = only_match(db)
    assert match.state == "affects" and match.fixed_version == "4.17.21"
    pending = select(InventoryItem).where(InventoryItem.checked_at.is_(None))
    assert db.scalar(pending) is None


def test_an_advisory_narrowed_later_takes_its_match_with_it(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    fake.vulns.clear()
    fake.add(record("GHSA-a", modified="2026-11-05T11:00:00Z"))
    sync(db, NOW + timedelta(hours=1))
    assert db.scalar(select(ThreatMatch)) is None


def test_a_withdrawn_advisory_goes_away(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    fake.add(record("GHSA-a", modified="2026-11-05T11:00:00Z", withdrawn="2026-11-05T11:00:00Z"))
    sync(db, NOW + timedelta(hours=1))
    assert db.scalar(select(Threat)) is None and db.scalar(select(ThreatMatch)) is None


def test_a_fix_published_later_updates_the_open_match(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    fake.add(record("GHSA-a", fixed=None))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    fake.add(record("GHSA-a", fixed="4.17.21", modified="2026-11-05T11:00:00Z"))
    sync(db, NOW + timedelta(hours=1))
    assert only_match(db).fixed_version == "4.17.21"


def test_a_malformed_record_is_skipped_and_never_blocks_its_feed(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    bad = record("GHSA-bad", modified="2026-11-05T09:00:00Z")
    bad["affected"] = ["not an object"]
    fake.add(bad)
    fake.add(record("GHSA-a", modified="2026-11-05T10:00:00Z"))
    fake.affected("GHSA-a", "npm", "lodash", "4.17.20")
    sync(db)
    assert db.get(ThreatFeed, "osv:npm").status == "ok"  # type: ignore[union-attr]
    assert only_match(db).state == "affects"


def test_a_crash_shows_on_the_page_and_fails_the_job(
    db: Session, fake: FakeOsv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("no")

    monkeypatch.setattr(run.intel, "apply_scores", broken)
    with pytest.raises(RuntimeError):
        sync(db)
    feed = db.get(ThreatFeed, "sync")
    assert feed and feed.status == "failed" and "didn't finish" in feed.error
    assert feed.checked_at == NOW
    assert [f["name"] for f in threats.summary(db)["feeds"]] == ["sync"]


def test_a_first_read_goes_a_week_back_and_no_further(db: Session, fake: FakeOsv) -> None:
    app = add_app(db, linked=True)
    inventory.save_items(db, "app_sbom", app.id, [LODASH])
    db.commit()
    fake.add(record("GHSA-old", modified="2026-10-01T00:00:00Z"))
    fake.add(record("GHSA-new", modified="2026-11-05T00:00:00Z"))
    fake.affected("GHSA-old", "npm", "lodash", "4.17.20")
    fake.affected("GHSA-new", "npm", "lodash", "4.17.20")
    sync(db)
    assert {t.ref for t in db.scalars(select(Threat))} == {"GHSA-new"}
    feed = db.get(ThreatFeed, "osv:npm")
    assert feed and feed.seeded


def test_old_watching_rows_go_and_matched_ones_stay(db: Session, fake: FakeOsv) -> None:
    installed(db, LODASH)
    add_threat(db, "GHSA-stale", serious=True, first_seen_at=NOW - timedelta(days=91))
    add_threat(db, "GHSA-fresh", serious=True, first_seen_at=NOW - timedelta(days=10))
    kept = add_threat(db, "GHSA-kept", first_seen_at=NOW - timedelta(days=200))
    db.add(
        ThreatMatch(
            threat_id=kept.id,
            source_type="app_sbom",
            source_id=1,
            ecosystem="npm",
            name="lodash",
            version="1",
            state="fixed",
        )
    )
    db.commit()
    sync(db)
    assert {t.ref for t in db.scalars(select(Threat))} == {"GHSA-fresh", "GHSA-kept"}


def test_the_sync_is_queued_hourly_by_the_light_worker(db: Session) -> None:
    assert run.KIND in light.LIGHT_KINDS
    light.housekeeping(db)
    light.housekeeping(db)
    jobs = list(db.scalars(select(Job).where(Job.kind == run.KIND)))
    assert len(jobs) == 1  # one waits at a time


def test_the_next_sync_waits_an_hour_or_ten_minutes_when_behind(db: Session) -> None:
    now = NOW
    installed(db, LODASH)
    db.add(ThreatFeed(name="sync", checked_at=now - timedelta(minutes=30)))
    db.commit()
    run.queue_due_threat_sync(db, now=now)
    assert db.scalar(select(Job).where(Job.kind == run.KIND)) is None
    db.get_one(ThreatFeed, "osv:npm").behind = True
    db.commit()
    run.queue_due_threat_sync(db, now=now)
    assert db.scalar(select(Job).where(Job.kind == run.KIND)) is not None


def test_the_worker_runs_the_job_and_a_crash_cant_requeue_it_at_once(
    db: Session, fake: FakeOsv
) -> None:
    installed(db, LODASH)
    enqueue(db, run.KIND)
    db.commit()
    assert run_one(db, kinds=light.LIGHT_KINDS)
    job = db.scalar(select(Job).where(Job.kind == run.KIND))
    assert job is not None and job.status == "done"
    feed = db.get(ThreatFeed, "sync")
    assert feed and feed.checked_at is not None
    run.queue_due_threat_sync(db)
    waiting = select(Job).where(Job.kind == run.KIND, Job.status == "queued")
    assert db.scalar(waiting) is None
