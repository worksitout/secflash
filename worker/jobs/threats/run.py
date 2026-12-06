"""The threat sync (job threat_sync, light worker, no heavy tool), hourly unless someone set another
timing on the Schedules page: refreshes KEV and EPSS and the site content watch's list of
malware addresses (worker.jobs.site_watch.listed), CISA's Vulnrichment notes for matched CVEs,
reads OSV's changes for the inventory's ecosystems, matches locally, sends alerts. Each feed keeps
its place, so a failure keeps old data and shows. A burst carries over, a first read stays quiet.
Uses: httpx, app.models, app.services.schedules, worker.queue, worker.maintenance,
worker.jobs.threats.
Used by: worker.main, worker.light.
"""

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import InventoryItem, Job, Threat, ThreatFeed, ThreatMatch
from app.services import schedules
from worker.jobs.site_watch import listed
from worker.jobs.threats import intel, inventory, notify, osv
from worker.jobs.threats.inventory import OS, norm_name
from worker.jobs.threats.match import Matcher, Stack
from worker.jobs.threats.osv import Advisory, Affected
from worker.maintenance import refresh_exploit_data
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.threats")

KIND = "threat_sync"
SYNC_ROW = "sync"
SOON = timedelta(minutes=10)  # when a feed is behind
FIRST_READ = timedelta(days=7)
TIME_BUDGET = 100.0  # seconds for reading OSV; the plan keeps hourly work under 2 minutes
COMMIT_EVERY = 100
WATCH_KEPT = timedelta(days=90)
HEADERS = {"User-Agent": "SecFlash (self-hosted)"}


def _feed(db: Session, name: str) -> ThreatFeed:
    row = db.get(ThreatFeed, name)
    if row is None:
        row = ThreatFeed(name=name, status="ok", error="", cursor="", etag="", data={})
        row.behind, row.seeded = False, False
        db.add(row)
        db.flush()
    return row


def _feed_behind(db: Session) -> bool:
    """Whether a feed still in use has changes waiting. A bucket that left the stack is never
    read again, so its old flag would never clear."""
    used = select(InventoryItem.ecosystem).where(InventoryItem.ecosystem != OS).distinct()
    feeds = {f"osv:{ecosystem.split(':')[0]}" for ecosystem in db.scalars(used)}
    waiting = select(ThreatFeed.name).where(ThreatFeed.behind.is_(True), ThreatFeed.name.in_(feeds))
    return db.scalar(waiting.limit(1)) is not None


def queue_due_threat_sync(db: Session, *, now: datetime | None = None) -> None:
    every = schedules.every(db, schedules.THREATS)
    if every is None:
        return
    now = now or utcnow()
    last = db.get(ThreatFeed, SYNC_ROW)
    gap = SOON if _feed_behind(db) else every
    if last is not None and last.checked_at is not None and last.checked_at > now - gap:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, KIND, max_attempts=1)
    db.commit()


def _ok(feed: ThreatFeed, now: datetime) -> None:
    feed.status, feed.error, feed.ok_at = "ok", "", now


def _failed(feed: ThreatFeed, why: str) -> None:
    feed.status, feed.error = "failed", why[:500]


@dataclass
class Clock:
    deadline: float

    def out(self) -> bool:
        return time.monotonic() >= self.deadline


def _take_in(matcher: Matcher, doc: dict[str, Any], *, quiet: bool) -> None:
    """One record. A malformed one is skipped: it must not block its feed every hour from now on."""
    try:
        advisory = osv.parse_record(doc)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        log.warning("skipped an unreadable OSV record: %s", type(exc).__name__)
        return
    matcher.apply(advisory, quiet=quiet)


def _read(db: Session, matcher: Matcher, feed: ThreatFeed, bucket: str, clock: Clock) -> None:
    """Take in one ecosystem's changes. The cursor moves past a timestamp only once every record
    of that timestamp is handled, so a stop anywhere repeats a little and misses nothing."""
    first = not feed.seeded
    since = feed.cursor or (matcher.now - FIRST_READ).strftime("%Y-%m-%dT%H:%M:%S.000000000")
    changes = osv.read_changes(matcher.client, bucket, since=since, etag=feed.etag)
    if changes.unchanged:
        return
    records = osv.fetch_records(matcher.client, bucket, [i for _, i in changes.ids])
    handling = ""  # the timestamp being worked through
    done = 0
    for (when, _), (_, doc) in zip(changes.ids, records, strict=True):
        if clock.out():
            feed.behind = True
            return
        if when != handling:
            feed.cursor = handling or feed.cursor
            handling = when
            if done >= COMMIT_EVERY:  # with its cursor, so a rollback can't lose or repeat much
                db.commit()
                done = 0
        if doc is not None:
            _take_in(matcher, doc, quiet=first)
        done += 1
    feed.cursor = changes.cursor or feed.cursor or since
    feed.behind, feed.seeded = changes.behind, feed.seeded or not changes.behind
    feed.etag = changes.etag


def _sync_bucket(db: Session, matcher: Matcher, bucket: str, clock: Clock) -> None:
    feed = _feed(db, f"osv:{bucket}")
    feed.checked_at = matcher.now
    if clock.out():
        feed.behind = True
        db.commit()
        return
    try:
        _read(db, matcher, feed, bucket, clock)
    except osv.OsvError as exc:
        db.rollback()
        feed.checked_at = matcher.now
        _failed(feed, str(exc))
    else:
        _ok(feed, matcher.now)
    db.commit()


def _as_advisory(threat: Threat) -> Advisory:
    return Advisory(
        id=threat.ref,
        aliases=list(threat.aliases),
        cves=list(threat.cves),
        kind=threat.kind,
        title=threat.title,
        severity=threat.severity,
        packages=[
            Affected(p["ecosystem"], p["name"], list(p.get("fixed") or [])) for p in threat.packages
        ],
    )


def _check_new_items(db: Session, matcher: Matcher, now: datetime) -> None:
    """Packages added since the last sync meet the threats already kept. Fails quietly into the
    next run: new items stay marked as new."""
    pending = list(db.scalars(select(InventoryItem).where(InventoryItem.checked_at.is_(None))))
    if not pending:
        return
    matcher.stack = Stack.load(db)  # the sync's stack is older than what's pending now
    names = {(i.ecosystem, norm_name(i.ecosystem, i.name)) for i in pending}
    for threat in list(db.scalars(select(Threat).where(Threat.kind != "product"))):
        for pkg in threat.packages:
            if (pkg["ecosystem"], norm_name(pkg["ecosystem"], str(pkg["name"]))) in names:
                matcher.apply(_as_advisory(threat))
                break
    for item in pending:
        item.checked_at = now
    db.flush()


def _refresh_exploit_feeds(db: Session, client: httpx.Client, now: datetime) -> None:
    outcome: dict[str, str] = {}
    refresh_exploit_data(client=client, outcome=outcome)
    for name, result in outcome.items():
        feed = _feed(db, name)
        feed.checked_at = now
        if result.startswith("failed"):
            _failed(feed, f"Couldn't be downloaded ({result.removeprefix('failed: ')}).")
        else:
            _ok(feed, now)
    db.commit()


def _refresh_notes(db: Session, client: httpx.Client, now: datetime) -> None:
    """CISA's Vulnrichment notes for the matched CVEs. A failure shows on its row and the scans
    rate without the notes."""
    feed = _feed(db, "vulnrichment")
    feed.checked_at = now
    try:
        intel.refresh_notes(db, client)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        _failed(feed, f"Couldn't be read ({type(exc).__name__}).")
    else:
        _ok(feed, now)
    db.flush()


def _prune(db: Session, now: datetime) -> None:
    """Watching rows nothing ever matched leave after 90 days. A threat that touched you stays."""
    matched = select(ThreatMatch.threat_id)
    db.execute(
        delete(Threat).where(Threat.first_seen_at < now - WATCH_KEPT, Threat.id.not_in(matched))
    )


def _sync(db: Session, client: httpx.Client, now: datetime, clock: Clock) -> None:
    _refresh_exploit_feeds(db, client, now)
    listed.refresh(db, client, now)  # the site content watch's list; a failure shows on its row
    inventory.drop_gone(db)
    inventory.fill_from_stored(db)
    db.commit()
    stack = Stack.load(db)
    matcher = Matcher(db, stack, client, now)
    for bucket in stack.buckets():
        _sync_bucket(db, matcher, bucket, clock)
    try:
        _check_new_items(db, matcher, now)
    except osv.OsvError as exc:
        db.rollback()
        log.warning("new inventory items wait for the next sync: %s", exc)
    kev = _feed(db, "kev")
    intel.sync_kev(matcher, now, quiet=not kev.seeded)
    kev.seeded = True
    intel.apply_scores(db)
    _refresh_notes(db, client, now)
    notify.send_alerts(db, now)
    _prune(db, now)


def run_threat_sync(
    db: Session,
    job: Job,
    *,
    now: datetime | None = None,
    budget: float = TIME_BUDGET,
) -> None:
    now = now or utcnow()
    sync = _feed(db, SYNC_ROW)
    sync.checked_at = now  # before the work: a crash waits for the next hour, not 30 s
    db.commit()
    clock = Clock(time.monotonic() + budget)
    try:
        with httpx.Client(timeout=30, follow_redirects=True, headers=HEADERS) as client:
            _sync(db, client, now, clock)
    except Exception as exc:
        db.rollback()  # the job fails and logs it; the page says the check didn't finish
        _failed(_feed(db, SYNC_ROW), f"The last check didn't finish ({type(exc).__name__}).")
        db.commit()
        raise
    _ok(_feed(db, SYNC_ROW), now)
    db.commit()
