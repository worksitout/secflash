"""The site content watch (job site_watch, light worker, no heavy tool), every 30 minutes unless
someone set another timing on the Schedules page: one look at one app's pages (at most 5 plain
GET requests), compared with each page's baseline, and one local lookup of the app's host in the
downloaded list of malware addresses. What it finds are ordinary issues (source "site_watch"),
so each alerts once, when it starts, and closes by itself when the page is back as it was. A
page's first look is its baseline and stays quiet, and so is a look after a week's gap or after
the app's address changed. A page that doesn't answer is skipped and its issues stay as they are.
queue_due_site_watch queues one app per pass of the light worker, the one waiting longest. The
last look's outcome (pages read, pages that gave no answer, whether the list could be compared)
is kept as the app's one check_results row of this source, for the Security page.

Uses: app.models, app.services (app_gate, check_results, findings, schedules, site_watch),
worker.queue, worker.jobs.site_watch (compare, findings, listed, read).
Used by: worker.main, worker.light.
"""

import logging
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Job, SiteWatch, SiteWatchPage
from app.services import app_gate, schedules, site_watch
from app.services.check_results import latest_good
from app.services.findings import record_results
from core.findings import FindingIn
from worker.jobs.site_watch import findings as say
from worker.jobs.site_watch import listed
from worker.jobs.site_watch.compare import Known, Site, compare, seen_state
from worker.jobs.site_watch.read import look_at, watched_pages
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.site_watch")

KIND = "site_watch"
# A longer gap than this (the watch was off, the app was paused) starts a new baseline.
STALE = timedelta(days=7)
LISTED_STATE = "listed"


def queue_due_site_watch(db: Session, *, now: datetime | None = None) -> None:
    every = schedules.every(db, schedules.SITE_WATCH)
    if every is None:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is not None:
        return
    due = (now or utcnow()) - every
    waiting_longest = db.scalars(
        site_watch.watched()
        .outerjoin(SiteWatch, SiteWatch.app_id == App.id)
        .where(SiteWatch.checked_at.is_(None) | (SiteWatch.checked_at <= due))
        .order_by(SiteWatch.checked_at.asc().nulls_first(), App.id)
    )
    # Asked here and not only in the job: a closed app is never looked at, so it would stay
    # first in line and hold up every other app's look.
    app = next((a for a in waiting_longest if app_gate.is_open(db, a)), None)
    if app is not None:
        enqueue(db, KIND, {"app_id": app.id}, max_attempts=1)
        db.commit()


def _scan_hosts(db: Session, app: App) -> set[str]:
    """The third-party script hosts the last good page visit recorded."""
    visit = latest_good(db, app.id, "page_visit")
    pages = ((visit.data or {}).get("pages") or []) if visit is not None else []
    return {
        str(s.get("host"))
        for p in pages
        for s in p.get("scripts") or []
        if s.get("third_party") and s.get("host")
    }


def _known(db: Session, app: App, pages: dict[str, SiteWatchPage]) -> Known:
    known = Known(hosts=_scan_hosts(db, app))
    for page in pages.values():
        known.forms.update(page.baseline.get("forms") or [])
        known.hosts.update(page.baseline.get("hosts") or [])
    return known


def _list_look(db: Session, app: App, found: list[FindingIn]) -> str:
    """Compare the app's host with the stored list. Returns what the look could do."""
    state, feed = listed.state(db)
    if state != listed.OK or feed is None:
        return state
    name = listed.listed_as(db, app.host or "")
    if not name:
        return state
    read_at = feed.ok_at.isoformat(timespec="minutes") if feed.ok_at else ""
    found.append(say.listed(name, str(feed.data.get("name") or listed.list_name()), read_at))
    return LISTED_STATE


def _note_look(db: Session, app: App, state: dict[str, Any], now: datetime) -> None:
    """What the app's Security page says about the watch: one check_results row per app, kept
    up to date in place (a row per look would be 48 a day)."""
    newest = (
        select(CheckResult)
        .where(CheckResult.app_id == app.id, CheckResult.source == say.SOURCE)
        .order_by(CheckResult.id.desc())
        .limit(1)
    )
    result = db.scalar(newest)
    seen = {k: state[k] for k in ("pages", "unread", "list")}
    if result is None:
        db.add(CheckResult(app_id=app.id, source=say.SOURCE, data=seen, at=now))
    else:
        result.data, result.at = seen, now


def run_site_watch(db: Session, job: Job, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    app = db.get(App, int(job.payload["app_id"]))
    if app is None or not site_watch.is_watched(app) or not app_gate.is_open(db, app):
        return  # gone, paused, or closed since it was queued
    row = db.get(SiteWatch, app.id)
    if row is None:
        row = SiteWatch(app_id=app.id, state={})
        db.add(row)
    stale = row.checked_at is None or now - row.checked_at > STALE
    fresh = stale or row.state.get("url") != app.url
    row.checked_at = now  # before the work: a crash waits for the next turn, not 30 s
    db.commit()
    wanted = watched_pages(app)
    gone = delete(SiteWatchPage).where(SiteWatchPage.app_id == app.id)
    db.execute(gone if fresh else gone.where(SiteWatchPage.url.not_in(wanted)))
    pages = {
        p.url: p for p in db.scalars(select(SiteWatchPage).where(SiteWatchPage.app_id == app.id))
    }
    look = look_at(app)
    site = Site(app.name, (app.host or "").lower())
    known = _known(db, app, pages)
    found: list[FindingIn] = []
    for facts in look.read:
        page = pages.get(facts.page)
        if page is None:
            page = SiteWatchPage(app_id=app.id, url=facts.page, baseline={}, seen={})
            db.add(page)
        page.seen = seen_state(facts, site, page.baseline)
        signals, page.baseline = compare(page.baseline, facts, site, known)
        page.checked_at = now
        found.extend(signals)
    list_state = _list_look(db, app, found)
    # Not seeing proves nothing where the look couldn't see: a page that gave no answer keeps
    # its issues, one unread page keeps the script hosts (they are per app), and a list that
    # couldn't be read keeps "on the list".
    kept = [say.LISTED] if list_state == listed.UNREAD else []
    if look.unread:
        kept.append(say.NEW_SCRIPT_HOST)
    record_results(db, app, say.SOURCE, found, unchecked_pages=look.unread, unchecked_checks=kept)
    row.state = {
        "url": app.url,
        "pages": len(look.read),
        "unread": len(look.unread),
        "list": list_state,
    }
    _note_look(db, app, row.state, now)
    db.commit()
    if look.unread:
        log.info("app %s: %s watched pages gave no page to read", app.id, len(look.unread))
